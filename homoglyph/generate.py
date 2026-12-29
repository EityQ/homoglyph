"""Generation of lookalike variants for defensive monitoring.

Given a brand label (and optionally its domain), generate the variants an
attacker might register or claim - homoglyph substitutions, digit/letter
swaps, typosquat edits, credential-themed affixes, digraph swaps and
common TLD swaps - so the brand owner can monitor them, defensively
register the worst ones, or feed them to a detection rule. Variants are
scored by visual similarity to the original and grouped by technique.

This is the same generation algorithm class used by brand-protection and
phishing-detection tooling (cf. dnstwist-style permutation engines); the
output is a watchlist, not a set of names to impersonate anyone with.
"""

from .analyze import core_label, encode_punycode, is_domain, \
    normalize_target, visual_similarity
from .confusables import CONFUSABLES, DIGRAPH_SWAPS

TECHNIQUES = (
    "homoglyph",
    "digit-swap",
    "digraph",
    "omission",
    "transposition",
    "duplication",
    "keyboard",
    "affix",
    "tld",
)

# QWERTY rows for keyboard-adjacency typosquats.
_KEYBOARD_ROWS = ("qwertyuiop", "asdfghjkl", "zxcvbnm")
_KEYBOARD_NEIGHBORS = {}
for _row in _KEYBOARD_ROWS:
    for _i, _char in enumerate(_row):
        _neighbors = []
        if _i > 0:
            _neighbors.append(_row[_i - 1])
        if _i + 1 < len(_row):
            _neighbors.append(_row[_i + 1])
        _KEYBOARD_NEIGHBORS[_char] = tuple(_neighbors)

# Letter -> digit substitutions (the inverse of analyze.DIGIT_SWAPS,
# plus i -> 1, which renders like a lowercase L in many fonts).
_DIGIT_SUBSTITUTIONS = {"o": "0", "l": "1", "i": "1"}

_AFFIX_PREFIXES = ("login-", "secure-", "verify-", "account-", "support-",
                   "my-", "get-", "official-")
_AFFIX_SUFFIXES = ("-login", "-secure", "-verify", "-account", "-support",
                   "-online", "-official")

_COMMON_TLDS = ("net", "org", "co", "io", "info", "xyz", "online", "site")


def _homoglyph_variants(label):
    variants = []
    for i, char in enumerate(label):
        for confusable, _script in CONFUSABLES.get(char, ()):
            variants.append(label[:i] + confusable + label[i + 1:])
    # All occurrences of one letter replaced (e.g. both o's in google).
    for char in sorted(set(label)):
        for confusable, _script in CONFUSABLES.get(char, ()):
            variants.append(label.replace(char, confusable))
    # The fully substituted form: every substitutable character replaced
    # by its first (usually Cyrillic) confusable. This is the variant
    # most likely to defeat a purely visual check.
    full = "".join(
        CONFUSABLES[char][0][0] if char in CONFUSABLES else char
        for char in label)
    if full != label:
        variants.append(full)
    return variants


def _digit_swap_variants(label):
    variants = []
    for i, char in enumerate(label):
        digit = _DIGIT_SUBSTITUTIONS.get(char.lower())
        if digit:
            variants.append(label[:i] + digit + label[i + 1:])
    for char in sorted(set(label.lower())):
        digit = _DIGIT_SUBSTITUTIONS.get(char)
        if digit:
            variants.append(label.lower().replace(char, digit)
                            if label.islower() else
                            "".join(digit if c.lower() == char else c
                                    for c in label))
    full = "".join(_DIGIT_SUBSTITUTIONS.get(char.lower(), char)
                   for char in label)
    if full != label:
        variants.append(full)
    return variants


def _digraph_variants(label):
    variants = []
    lowered = label.lower()
    for digraph, single in DIGRAPH_SWAPS.items():
        start = 0
        while True:
            index = lowered.find(digraph, start)
            if index < 0:
                break
            variants.append(label[:index] + single
                            + label[index + len(digraph):])
            start = index + 1
        start = 0
        while True:
            index = lowered.find(single, start)
            if index < 0:
                break
            variants.append(label[:index] + digraph + label[index + 1:])
            start = index + 1
    return variants


def _omission_variants(label):
    return [label[:i] + label[i + 1:] for i in range(len(label))]


def _transposition_variants(label):
    return [label[:i] + label[i + 1] + label[i] + label[i + 2:]
            for i in range(len(label) - 1)
            if label[i] != label[i + 1]]


def _duplication_variants(label):
    return [label[:i] + label[i] + label[i:] for i in range(len(label))]


def _keyboard_variants(label):
    variants = []
    for i, char in enumerate(label):
        for neighbor in _KEYBOARD_NEIGHBORS.get(char.lower(), ()):
            variants.append(label[:i] + neighbor + label[i + 1:])
    return variants


def _affix_variants(label):
    return ([prefix + label for prefix in _AFFIX_PREFIXES]
            + [label + suffix for suffix in _AFFIX_SUFFIXES])


_GENERATORS = {
    "homoglyph": _homoglyph_variants,
    "digit-swap": _digit_swap_variants,
    "digraph": _digraph_variants,
    "omission": _omission_variants,
    "transposition": _transposition_variants,
    "duplication": _duplication_variants,
    "keyboard": _keyboard_variants,
    "affix": _affix_variants,
}


def parse_brand(raw, username=False, tld=None):
    """Split user input into (core label, tld or None).

    "paypal.com" -> ("paypal", "com"); "paypal" -> ("paypal", "com") in
    domain mode or ("paypal", None) with username=True. An explicit
    *tld* overrides the parsed one.
    """
    text = normalize_target(raw)
    if username:
        if is_domain(text):
            raise ValueError("--username expects a bare username, "
                             "not a domain")
        return text, None
    if is_domain(text):
        labels = [part for part in text.split(".") if part]
        label = labels[-2] if len(labels) >= 2 else labels[0]
        parsed_tld = labels[-1] if len(labels) >= 2 else None
        return label, (tld or parsed_tld or "com").lstrip(".")
    return text, (tld or "com").lstrip(".")


def generate(raw_brand, username=False, tld=None, techniques=None,
             limit=100, min_score=0.0):
    """Generate scored, grouped lookalike variants for a brand.

    Returns a JSON-serializable dict. *limit* caps the total number of
    variants returned; when truncation is needed, variants are taken
    round-robin across techniques (highest similarity first within each
    technique) so every technique stays represented instead of the cap
    being consumed by whichever technique generates the most strings.
    """
    if limit < 1:
        raise ValueError("limit must be at least 1")
    if not 0.0 <= min_score <= 1.0:
        raise ValueError("min-score must be between 0 and 1")
    selected = list(techniques) if techniques else list(TECHNIQUES)
    unknown = [name for name in selected if name not in TECHNIQUES]
    if unknown:
        raise ValueError("unknown technique(s): %s (choose from %s)"
                         % (", ".join(unknown), ", ".join(TECHNIQUES)))
    label, domain_tld = parse_brand(raw_brand, username=username, tld=tld)
    if len(label) < 2:
        raise ValueError("brand label must be at least 2 characters")
    if username and "tld" in selected:
        selected.remove("tld")

    grouped = {}
    seen = {label.lower()}
    for technique in selected:
        if technique == "tld":
            if domain_tld is None:
                continue
            candidates = [(label, other) for other in _COMMON_TLDS
                          if other != domain_tld]
        else:
            candidates = [(variant, domain_tld)
                          for variant in _GENERATORS[technique](label)]
        entries = []
        for variant_label, variant_tld in candidates:
            if not variant_label or variant_label.startswith("-") \
                    or variant_label.endswith("-"):
                continue
            display = variant_label if variant_tld is None \
                else "%s.%s" % (variant_label, variant_tld)
            key = display.lower()
            if key in seen:
                continue
            seen.add(key)
            score = visual_similarity(variant_label, label)
            if technique == "tld":
                # Same label, different TLD: the label is identical, so
                # discount only for the TLD difference a victim might
                # notice.
                score = 0.9
            if score < min_score:
                continue
            entry = {
                "variant": display,
                "label": variant_label,
                "technique": technique,
                "similarity": score,
                "substitutions": (
                    sum(1 for a, b in zip(variant_label, label) if a != b)
                    if len(variant_label) == len(label) else None),
            }
            if variant_tld is not None:
                puny = encode_punycode(display)
                if puny is not None:
                    entry["punycode"] = puny
            entries.append(entry)
        entries.sort(key=lambda e: (-e["similarity"],
                                    -(e["substitutions"] or 0),
                                    e["variant"]))
        if entries:
            grouped[technique] = entries

    total_generated = sum(len(entries) for entries in grouped.values())
    truncated = total_generated > limit
    if truncated:
        kept = {technique: [] for technique in grouped}
        queues = {technique: list(entries)
                  for technique, entries in grouped.items()}
        remaining = limit
        while remaining > 0:
            progressed = False
            for technique in selected:
                if remaining == 0:
                    break
                queue = queues.get(technique)
                if queue:
                    kept[technique].append(queue.pop(0))
                    remaining -= 1
                    progressed = True
            if not progressed:
                break
        grouped = {technique: entries for technique, entries
                   in kept.items() if entries}

    return {
        "brand": label,
        "tld": domain_tld,
        "mode": "username" if username else "domain",
        "original": label if domain_tld is None
                    else "%s.%s" % (label, domain_tld),
        "techniques": [name for name in selected if name in grouped],
        "total_generated": total_generated,
        "returned": sum(len(entries) for entries in grouped.values()),
        "truncated": truncated,
        "limit": limit,
        "variants": grouped,
    }
