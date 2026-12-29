"""Analysis of a suspicious domain or username.

Given one identifier (a domain, a URL host, or a username), explain
exactly which characters are deceptive and why: mixed-script composition,
known confusable characters with their codepoints, IDNA/punycode
decoding and encoding, digit/letter swaps, credential-themed affixes,
and - when a reference brand is supplied - a visual-similarity score
against that reference.

The risk score is a transparent heuristic (each finding contributes a
documented number of points), not a verdict. A high score means "this
identifier uses techniques associated with impersonation", never "this
identifier is malicious": legitimate internationalized domain names
(IDNs) also contain non-Latin characters.
"""

import re
from urllib.parse import urlparse

from .confusables import (
    DIGIT_SWAPS,
    REVERSE_CONFUSABLES,
    char_name,
    codepoint,
    script_of,
    scripts_in,
    skeleton,
)

# Words that, attached to a brand-like label, are characteristic of
# credential-phishing lures ("paypal-login.example"). Presence alone is
# weak evidence and scored accordingly.
CREDENTIAL_AFFIXES = (
    "login", "signin", "sign-in", "secure", "verify", "verification",
    "account", "update", "confirm", "support", "official", "auth",
    "billing", "recover", "unlock", "alert",
)


def normalize_target(raw):
    """Normalize user input to a bare domain or username.

    Accepts a full URL (the host is extracted), a domain, or a username.
    Raises ValueError with a one-line message for empty or malformed
    input.
    """
    text = (raw or "").strip()
    if not text:
        raise ValueError("target must not be empty")
    if "://" in text:
        host = urlparse(text).hostname
        if not host:
            raise ValueError("could not extract a host from that URL")
        text = host
    text = text.strip().strip("/")
    if not text or any(ch.isspace() for ch in text):
        raise ValueError("target must be a single domain or username "
                         "without spaces")
    if "@" in text:
        # user@host or an email-like string: the host part is what a
        # victim reads as the brand; keep the whole thing visible in
        # output but analyze the host.
        text = text.rsplit("@", 1)[1]
        if not text:
            raise ValueError("target must not end with '@'")
    return text.rstrip(".")


def is_domain(text):
    return "." in text or text.lower().startswith("xn--")


def core_label(text):
    """The label that carries the brand: second-level label for domains.

    For "login.paypal.example.com" this is "example" (the registrable
    label under a naive last-two-labels rule); for "paypal.com" it is
    "paypal"; for a username it is the whole string. Public-suffix
    handling (co.uk etc.) is out of scope and documented as a limit.
    """
    if not is_domain(text):
        return text
    labels = [part for part in text.split(".") if part]
    if len(labels) >= 2:
        return labels[-2]
    return labels[0] if labels else text


def decode_punycode(text):
    """Decode xn-- labels to Unicode; return None if there are none.

    Raises ValueError if an xn-- label is not valid punycode/IDNA.
    """
    labels = text.split(".")
    if not any(label.lower().startswith("xn--") for label in labels):
        return None
    decoded = []
    for label in labels:
        if label.lower().startswith("xn--"):
            try:
                decoded.append(label.encode("ascii").decode("idna"))
            except (UnicodeError, ValueError):
                raise ValueError(
                    "label %r is not valid punycode/IDNA" % label)
        else:
            decoded.append(label)
    return ".".join(decoded)


def encode_punycode(text):
    """Encode a Unicode domain to its ASCII (A-label) IDNA form.

    Returns None when the text is already plain ASCII (no encoding
    needed) or is not a domain. Uses the standard library's IDNA 2003
    codec; see the README for the IDNA2008/UTS #46 caveat.
    """
    if not is_domain(text):
        return None
    try:
        text.encode("ascii")
        return None
    except UnicodeEncodeError:
        pass
    encoded = []
    for label in text.split("."):
        try:
            encoded.append(label.encode("idna").decode("ascii"))
        except (UnicodeError, ValueError):
            raise ValueError(
                "label %r cannot be IDNA-encoded" % label)
    return ".".join(encoded)


def levenshtein(a, b):
    """Classic Levenshtein edit distance (insert/delete/substitute)."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    previous = list(range(len(b) + 1))
    for i, char_a in enumerate(a, 1):
        current = [i]
        for j, char_b in enumerate(b, 1):
            current.append(min(
                previous[j] + 1,                       # deletion
                current[j - 1] + 1,                    # insertion
                previous[j - 1] + (char_a != char_b),  # substitution
            ))
        previous = current
    return previous[-1]


def edit_similarity(a, b):
    """Normalized edit similarity in [0, 1]: 1 - distance / max length."""
    if not a and not b:
        return 1.0
    longest = max(len(a), len(b))
    if longest == 0:
        return 1.0
    return 1.0 - levenshtein(a, b) / longest


def _label_similarity(cand_label, ref_label):
    if cand_label.lower() == ref_label.lower():
        return 1.0
    cand_skel, ref_skel = skeleton(cand_label), skeleton(ref_label)
    if cand_skel == ref_skel:
        return 0.97
    return round(edit_similarity(cand_skel, ref_skel), 4)


def best_match_label(candidate, reference):
    """Candidate label most similar to the reference's core label.

    Every label except the TLD is considered, so a brand imitated in a
    subdomain ("paypal.example.com") or with an affix is still matched
    against the reference instead of only the registrable label.
    """
    ref = core_label(reference)
    if is_domain(candidate):
        labels = [part for part in candidate.split(".") if part][:-1] \
            or [core_label(candidate)]
    else:
        labels = [candidate]
    return max(labels, key=lambda label: _label_similarity(label, ref))


def visual_similarity(candidate, reference):
    """Visual-similarity score of *candidate* against *reference*.

    Identical identifiers score 1.0. A candidate whose best-matching
    label has the same skeleton as the reference core label but
    different codepoints (the classic homoglyph substitution) scores
    0.97: near-identical rendering, held below 1.0 because the
    identifiers are not the same string. A candidate that reuses the
    exact reference label under a different domain or as a subdomain
    scores 0.95. Otherwise the score is the edit similarity of the two
    skeletons, which credits confusable substitutions and digit swaps
    as matches while still penalizing real spelling differences.
    """
    if candidate.lower() == reference.lower():
        return 1.0
    label = best_match_label(candidate, reference)
    score = _label_similarity(label, core_label(reference))
    if score == 1.0:
        return 0.95
    return score


def character_table(text):
    """Per-character breakdown: codepoint, name, script, confusable base."""
    rows = []
    for index, char in enumerate(text):
        base = REVERSE_CONFUSABLES.get(char)
        rows.append({
            "position": index,
            "char": char,
            "codepoint": codepoint(char),
            "name": char_name(char),
            "script": script_of(char),
            "confusable_with": base,
            "digit_swap_for": DIGIT_SWAPS.get(char),
        })
    return rows


def _digit_swap_positions(text):
    """Positions of 0/1 used inside an otherwise alphabetic label.

    A digit only counts as a letter swap when the label also contains
    letters ("paypa1", "g00gle"); a purely numeric label is not
    deceptive in this sense.
    """
    positions = []
    start = 0
    for label in re.split(r"([.\-_])", text):
        if label and label not in ".-_":
            if any(ch.isalpha() for ch in label):
                for i, char in enumerate(label):
                    if char in DIGIT_SWAPS:
                        positions.append(start + i)
        start += len(label)
    return positions


def analyze(raw_target, reference=None):
    """Analyze one domain/username; returns a JSON-serializable dict."""
    target = normalize_target(raw_target)
    decoded = decode_punycode(target)
    # Analyze the form a victim sees: the decoded Unicode form when the
    # input was punycode, otherwise the input as given.
    visible = decoded if decoded is not None else target
    punycode = target if decoded is not None else encode_punycode(visible)
    kind = "domain" if is_domain(target) else "username"
    # Script analysis excludes the TLD, which is always Latin-script
    # ASCII and would otherwise make every IDN look "mixed-script".
    if kind == "domain":
        script_text = ".".join(visible.split(".")[:-1]) or visible
    else:
        script_text = visible
    scripts = scripts_in(script_text)
    rows = character_table(visible)
    confusables = [row for row in rows if row["confusable_with"]]
    digit_swaps = _digit_swap_positions(visible)
    non_ascii = [row for row in rows if ord(row["char"]) > 127]

    findings = []
    score = 0

    if len(scripts) > 1:
        findings.append({
            "type": "mixed-script",
            "detail": "identifier mixes scripts (%s); legitimate brand "
                      "labels "
                      "are almost always single-script"
                      % ", ".join(scripts),
            "points": 40,
        })
        score += 40
    elif scripts and scripts != ["Latin"]:
        findings.append({
            "type": "non-latin-script",
            "detail": "label is written entirely in %s script; check it "
                      "is not imitating a Latin-script brand" % scripts[0],
            "points": 15,
        })
        score += 15

    if confusables:
        points = min(45, 15 * len(confusables))
        listing = ", ".join(
            "%r (%s, %s) imitates Latin %r" % (
                row["char"], row["codepoint"], row["name"],
                row["confusable_with"])
            for row in confusables)
        findings.append({
            "type": "confusable-characters",
            "detail": listing,
            "points": points,
        })
        score += points

    if decoded is not None:
        points = 10 if (confusables or len(scripts) > 1) else 0
        findings.append({
            "type": "punycode",
            "detail": "punycode (A-label) form decodes to %r; the xn-- "
                      "form is what is registered, the decoded form is "
                      "what a victim reads" % decoded,
            "points": points,
        })
        score += points
    elif non_ascii and not confusables and len(scripts) <= 1:
        findings.append({
            "type": "non-ascii",
            "detail": "contains non-ASCII characters but none are known "
                      "Latin confusables; consistent with a legitimate "
                      "internationalized name",
            "points": 0,
        })

    if digit_swaps:
        points = min(30, 15 * len(digit_swaps))
        listing = ", ".join(
            "%r at position %d imitates %r" % (
                visible[pos], pos, DIGIT_SWAPS[visible[pos]])
            for pos in digit_swaps)
        findings.append({
            "type": "digit-letter-swap",
            "detail": listing,
            "points": points,
        })
        score += points

    lowered = visible.lower()
    affixes = [word for word in CREDENTIAL_AFFIXES
               if ("-" + word) in lowered or (word + "-") in lowered
               or ("." + word + ".") in lowered]
    if affixes:
        findings.append({
            "type": "credential-affix",
            "detail": "contains credential-themed affix(es): %s"
                      % ", ".join(sorted(set(affixes))),
            "points": 10,
        })
        score += 10

    similarity = None
    if reference:
        ref = normalize_target(reference)
        # If the reference was given as punycode, compare visible forms.
        ref_decoded = decode_punycode(ref)
        ref_visible = ref_decoded if ref_decoded is not None else ref
        value = visual_similarity(visible, ref_visible)
        identical = visible.lower() == ref_visible.lower()
        similarity = {
            "reference": ref,
            "reference_visible": ref_visible,
            "score": value,
            "identical": identical,
            "matched_label": best_match_label(visible, ref_visible),
            "skeleton_candidate": skeleton(
                best_match_label(visible, ref_visible)),
            "skeleton_reference": skeleton(core_label(ref_visible)),
            "skeletons_match": skeleton(
                best_match_label(visible, ref_visible))
                == skeleton(core_label(ref_visible)),
        }
        if not identical and value >= 0.8:
            points = 25 if value >= 0.95 else 15
            findings.append({
                "type": "reference-similarity",
                "detail": "visual similarity %.2f to reference %r but "
                          "not identical to it" % (value, ref),
                "points": points,
            })
            score += points

    score = min(100, score)
    if score >= 60:
        level = "high"
    elif score >= 30:
        level = "medium"
    elif score > 0:
        level = "low"
    else:
        level = "none"

    return {
        "target": target,
        "kind": kind,
        "visible_form": visible,
        "punycode_form": punycode,
        "core_label": core_label(visible),
        "skeleton": skeleton(core_label(visible)),
        "scripts": scripts,
        "mixed_script": len(scripts) > 1,
        "characters": rows,
        "findings": findings,
        "risk_score": score,
        "risk_level": level,
        "similarity": similarity,
    }
