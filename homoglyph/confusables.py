"""Confusable-character data and script analysis primitives.

The table below is a deliberately small, auditable subset of the Unicode
confusables data (Unicode Technical Standard #39, "Unicode Security
Mechanisms"), restricted to the substitutions most relevant to Latin-script
brand impersonation: Cyrillic and Greek letters that render identically or
near-identically to a Latin letter in common fonts, plus a few Latin-script
lookalikes. It is not the full UTS #39 confusables.txt table; see the
README's limitations section.

Every entry maps a Latin base character to a tuple of
``(confusable_character, script)`` pairs. The reverse mapping
(confusable -> Latin base) is what analysis uses to compute a string's
"skeleton": the canonical form obtained by replacing each confusable with
the Latin character it imitates.
"""

import unicodedata

# Latin base -> ((confusable, script), ...). Lowercase entries are the ones
# that matter for domain labels (DNS is case-insensitive and labels are
# normally rendered lowercase); uppercase entries matter for usernames and
# display names.
CONFUSABLES = {
    "a": (("\u0430", "Cyrillic"), ("\u03b1", "Greek")),
    "c": (("\u0441", "Cyrillic"),),
    "d": (("\u0501", "Cyrillic"),),
    "e": (("\u0435", "Cyrillic"),),
    "h": (("\u04bb", "Cyrillic"),),
    "i": (("\u0456", "Cyrillic"), ("\u03b9", "Greek"), ("\u0131", "Latin")),
    "j": (("\u0458", "Cyrillic"),),
    "k": (("\u03ba", "Greek"),),
    "l": (("\u04cf", "Cyrillic"),),
    "n": (("\u03b7", "Greek"),),
    "o": (("\u043e", "Cyrillic"), ("\u03bf", "Greek")),
    "p": (("\u0440", "Cyrillic"), ("\u03c1", "Greek")),
    "s": (("\u0455", "Cyrillic"),),
    "t": (("\u03c4", "Greek"),),
    "u": (("\u03c5", "Greek"),),
    "v": (("\u03bd", "Greek"), ("\u0475", "Cyrillic")),
    "w": (("\u051d", "Cyrillic"),),
    "x": (("\u0445", "Cyrillic"), ("\u03c7", "Greek")),
    "y": (("\u0443", "Cyrillic"), ("\u03b3", "Greek")),
    "A": (("\u0410", "Cyrillic"), ("\u0391", "Greek")),
    "B": (("\u0412", "Cyrillic"), ("\u0392", "Greek")),
    "C": (("\u0421", "Cyrillic"),),
    "E": (("\u0415", "Cyrillic"), ("\u0395", "Greek")),
    "H": (("\u041d", "Cyrillic"), ("\u0397", "Greek")),
    "I": (("\u0406", "Cyrillic"), ("\u0399", "Greek")),
    "J": (("\u0408", "Cyrillic"),),
    "K": (("\u041a", "Cyrillic"), ("\u039a", "Greek")),
    "M": (("\u041c", "Cyrillic"), ("\u039c", "Greek")),
    "N": (("\u039d", "Greek"),),
    "O": (("\u041e", "Cyrillic"), ("\u039f", "Greek")),
    "P": (("\u0420", "Cyrillic"), ("\u03a1", "Greek")),
    "S": (("\u0405", "Cyrillic"),),
    "T": (("\u0422", "Cyrillic"), ("\u03a4", "Greek")),
    "X": (("\u0425", "Cyrillic"), ("\u03a7", "Greek")),
    "Y": (("\u03a5", "Greek"),),
    "Z": (("\u0396", "Greek"),),
}

# Digit/letter swaps: digits (or letters) that imitate a letter (or digit)
# in most fonts. Kept separate from CONFUSABLES because they are pure ASCII
# and therefore invisible to mixed-script detection; they need their own
# finding type. Maps the deceptive character to what it imitates.
DIGIT_SWAPS = {
    "0": "o",
    "1": "l",
}

# Reverse map: confusable character -> Latin base character it imitates.
# For characters that appear under more than one base (e.g. "l" imitates
# "I" and vice versa), the first base in table order wins, which keeps the
# skeleton deterministic.
REVERSE_CONFUSABLES = {}
for _base, _entries in CONFUSABLES.items():
    for _char, _script in _entries:
        REVERSE_CONFUSABLES.setdefault(_char, _base)

# Multi-character sequences that render like a single different character
# (and vice versa). Used for skeleton normalization and generation.
DIGRAPH_SWAPS = {
    "rn": "m",
    "cl": "d",
    "vv": "w",
}

_SCRIPT_PREFIXES = (
    ("CYRILLIC", "Cyrillic"),
    ("GREEK", "Greek"),
    ("LATIN", "Latin"),
    ("ARABIC", "Arabic"),
    ("HEBREW", "Hebrew"),
    ("ARMENIAN", "Armenian"),
    ("GEORGIAN", "Georgian"),
    ("HIRAGANA", "Hiragana"),
    ("KATAKANA", "Katakana"),
    ("HANGUL", "Hangul"),
    ("CJK", "Han"),
)


def char_name(char):
    """Unicode name of a character, or a placeholder for unnamed ones."""
    return unicodedata.name(char, "UNNAMED CHARACTER")


def codepoint(char):
    """Codepoint in the conventional U+XXXX notation."""
    return "U+%04X" % ord(char)


def script_of(char):
    """Best-effort script classification for one character.

    Derived from the Unicode character name (e.g. "CYRILLIC SMALL LETTER
    A") because the standard library exposes no Script property. Digits,
    punctuation and symbols are reported as Digit/Common; they are
    script-neutral and excluded from mixed-script detection.
    """
    if char.isdigit():
        return "Digit"
    category = unicodedata.category(char)
    if category.startswith(("P", "S", "Z", "C")):
        return "Common"
    name = char_name(char)
    for prefix, script in _SCRIPT_PREFIXES:
        if name.startswith(prefix):
            return script
    if "FULLWIDTH" in name:
        return "Latin"
    return "Other"


def scripts_in(text):
    """Sorted list of alphabetic scripts present in *text*.

    Script-neutral characters (digits, hyphens, dots, underscores) are
    ignored, matching the UTS #39 notion of a mixed-script string.
    """
    found = set()
    for char in text:
        if char.isalpha():
            script = script_of(char)
            if script not in ("Common", "Digit"):
                found.add(script)
    return sorted(found)


def skeleton(text):
    """Canonical skeleton of *text* for confusable comparison.

    Lowercases, replaces each known confusable with the Latin character it
    imitates, folds digit/letter swaps (0 -> o, 1 -> l), and collapses
    the digraphs rn/cl/vv to m/d/w. Two strings with the same skeleton
    render near-identically even if their codepoints differ entirely.
    """
    folded = []
    for char in text:
        base = REVERSE_CONFUSABLES.get(char)
        if base is not None:
            folded.append(base.lower())
        elif char in DIGIT_SWAPS:
            folded.append(DIGIT_SWAPS[char])
        else:
            folded.append(char)
    result = "".join(folded).lower()
    for digraph, single in DIGRAPH_SWAPS.items():
        result = result.replace(digraph, single)
    return result
