<div align="center">

# homoglyph

**Detect homoglyph and mixed-script impersonation in domains and usernames, and generate the lookalike variants of your own brand that attackers might register — so you can monitor them first.**

![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/Dependencies-none-2EA44F?style=flat-square)
![Tests](https://img.shields.io/badge/Tests-70%2F70%20passing-2EA44F?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-58A6FF?style=flat-square)

</div>

A homoglyph attack (IDN homograph attack) registers a name that *renders*
like a legitimate brand but is a different string at the codepoint level:
`pаypal.com` with a Cyrillic `а` (U+0430) instead of Latin `a` (U+0061)
is visually indistinguishable from `paypal.com` in most fonts, yet it is
a completely different domain, registered and controlled by someone
else. The same technique impersonates usernames on social platforms,
package registries, and code-hosting services.

homoglyph is a defensive brand-protection and phishing-triage tool with
two modes. `analyze` takes one suspicious domain, URL, or username and
explains exactly which characters are deceptive and why. `generate`
takes your own brand and enumerates the lookalike variants an attacker
might register or claim, grouped by technique and scored by visual
similarity, so you can monitor them, defensively register the worst
ones, or feed them into a detection rule. Pure Python standard library,
nothing to install, and no network access unless you explicitly ask for
DNS checks.

## Overview

- **Analyze** — mixed-script detection, confusable-character
  identification with codepoints and Unicode names, punycode/IDNA
  decoding (`xn--…` → the form a victim reads) and encoding, digit/letter
  swaps (`paypa1`, `g00gle`), credential-themed affixes
  (`paypal-login`), a transparent heuristic risk score, and a
  visual-similarity score against a reference brand you supply.
- **Generate** — homoglyph substitution (Cyrillic/Greek confusables),
  digit/letter swaps, digraph swaps (`rn` → `m`), typosquat edits
  (omission, transposition, duplication, QWERTY keyboard adjacency),
  credential-themed affixes, and common TLD swaps. Every variant is
  scored, homoglyph variants include their registrable punycode
  (A-label) form, and output is capped with round-robin truncation so
  every technique stays represented.
- **Optional DNS check** — `--check-dns` (off by default) checks whether
  generated variants currently resolve, sequentially and rate-limited.
  A variant that resolves is registered and answering DNS; a variant
  with no DNS record is *not* thereby available for registration.

## Methodology

### Confusable detection and skeletons

Detection is built on a confusables table in the sense of Unicode
Technical Standard #39 (Unicode Security Mechanisms): pairs of
characters that render identically or near-identically in common fonts.
homoglyph ships a deliberately small, auditable subset of the UTS #39
data, restricted to the substitutions relevant to Latin-script brand
impersonation — Cyrillic and Greek letters that imitate a Latin letter
(e.g. Cyrillic `а` U+0430 → `a`, `р` U+0440 → `p`; Greek `ο` U+03BF →
`o`, `ρ` U+03C1 → `p`), plus Latin-script cases such as dotless `ı`
(U+0131) imitating `i`. Run `homoglyph confusables` to print the exact
table the tool uses; nothing is hidden in a data file you cannot read.

From that table the tool computes a string's **skeleton**: the canonical
form obtained by replacing each known confusable with the Latin
character it imitates, folding digit/letter swaps (`0` → `o`, `1` →
`l`), collapsing the digraphs `rn`/`cl`/`vv` to `m`/`d`/`w`, and
lowercasing. Two identifiers with the same skeleton render
near-identically even if their codepoints differ entirely — skeleton
equality is the core signal that one name is imitating another.

### Script analysis

Each character is classified by script (Latin, Cyrillic, Greek, …)
derived from its Unicode character name, since the standard library
exposes no Script property. Digits, hyphens, dots, and underscores are
script-neutral and ignored, matching the UTS #39 notion of a
mixed-script string. The TLD is excluded from script analysis: it is
always Latin-script ASCII and would otherwise make every legitimate
internationalized domain name (IDN) look mixed-script. A label that
mixes scripts — Latin letters with one Cyrillic lookalike slipped in —
is the classic homograph-attack signature, because legitimate brand
labels are almost always single-script. A label written entirely in a
non-Latin script is reported separately and scored lower: it may be a
legitimate IDN, but it can also imitate a Latin brand letter-for-letter.

### IDNA and punycode

Internationalized domain names are registered in an ASCII encoding
called an A-label (`xn--pypal-4ve.com`); the Unicode form a victim
reads is the U-label (`pаypal.com`). `analyze` decodes A-labels so the
deceptive characters become visible, and encodes Unicode domains so you
can see the exact registrable form of a lookalike. Encoding and decoding
use the standard library's IDNA codec (IDNA 2003 nameprep rules). That
differs in edge cases from IDNA2008/UTS #46 processing used by modern
browsers and registries — see Limitations.

### Digit/letter swaps and credential affixes

Pure-ASCII deception is invisible to script analysis, so it is detected
separately: a `0` or `1` inside an otherwise alphabetic label
(`g00gle`, `paypa1`) is flagged as imitating `o` or `l`, while a purely
numeric label is not flagged. Credential-themed affixes (`login-`,
`-secure`, `-verify`, `account-`, …) attached to a brand-like label are
reported as a weak indicator characteristic of credential-phishing
lures.

### Similarity scoring

Visual similarity against a reference brand is computed on the
candidate label that best matches the reference's core label (every
label except the TLD is considered, so a brand imitated in a subdomain
is still matched). Identical identifiers score 1.00. Identifiers whose
skeletons match but whose codepoints differ — the classic homoglyph
substitution — score 0.97: near-identical rendering, held below 1.00
because the strings are not the same. Reusing the exact reference label
under a different domain or as a subdomain (`paypal.example.com` vs
`paypal.com`) scores 0.95. All other cases score the normalized
Levenshtein edit similarity of the two skeletons
(`1 − distance / max length`), which credits confusable substitutions
and digit swaps as matches while still penalizing genuine spelling
differences.

### Risk score

The risk score is a transparent heuristic, not a verdict: each finding
contributes a documented number of points (mixed-script +40; each
confusable character +15, capped at +45; punycode decoding to a
mixed-script/confusable form +10; each digit swap +15, capped at +30;
credential affix +10; similarity ≥ 0.95 to a non-identical reference
+25, ≥ 0.80 +15), capped at 100 and banded as none/low/medium/high.
Every point is itemized in the output. A high score means "this
identifier uses techniques associated with impersonation" — never "this
identifier is malicious". Legitimate IDNs contain non-Latin characters;
`münchen.de` correctly scores 0.

### Generation algorithm classes

`generate` enumerates variants by technique, mirroring the permutation
classes used by brand-protection monitoring:

| Technique | What it generates |
| --- | --- |
| `homoglyph` | Single-character Cyrillic/Greek confusable substitutions, all-occurrences substitutions, and the fully substituted form; each with its punycode A-label |
| `digit-swap` | `o`→`0`, `l`→`1`, `i`→`1`, singly, per-letter, and fully |
| `digraph` | `rn`↔`m`, `cl`↔`d`, `vv`↔`w` |
| `omission` | One character deleted (typosquat) |
| `transposition` | Adjacent characters swapped (typosquat) |
| `duplication` | One character doubled (typosquat) |
| `keyboard` | One character replaced by a QWERTY neighbor |
| `affix` | Credential-themed prefixes/suffixes (`login-`, `-secure`, …) |
| `tld` | Same label under common alternative TLDs (scored 0.90) |

Variants are deduplicated across techniques, scored with the same
similarity function used by `analyze`, sorted by similarity within each
technique (fully substituted homoglyphs first), and capped by
`--limit` (default 100, maximum 1000). Truncation is round-robin across
techniques so the cap is never consumed by whichever technique happens
to generate the most strings. `--min-score` drops low-similarity
variants before capping.

### DNS resolution checks

With `--check-dns`, each generated domain is resolved sequentially with
a configurable delay between queries (`--dns-delay`, default 0.2s) as a
rate limit, querying the ASCII A-label form for homoglyph variants.
Resolution is evidence a name is registered and answering DNS — worth a
closer look. Non-resolution proves nothing about availability: a name
can be registered without DNS records, reserved, or premium-priced.
Availability requires a registrar/WHOIS/RDAP lookup, which this tool
deliberately does not perform.

## Quick start

```bash
git clone https://github.com/EityQ/homoglyph
cd homoglyph

# Analyze a suspicious punycode domain against the real brand
python3 -m homoglyph analyze xn--pypal-4ve.com --reference paypal.com

# Analyze a digit-swap lookalike, or a username
python3 -m homoglyph analyze paypa1.com --reference paypal.com
python3 -m homoglyph analyze someuser --reference realuser

# Generate lookalikes of your own brand to monitor
python3 -m homoglyph generate paypal.com --limit 50

# Username variants, only the highest-similarity techniques
python3 -m homoglyph generate mybrand --username \
    --techniques homoglyph,digit-swap,affix

# Check which generated variants already resolve (opt-in, rate-limited)
python3 -m homoglyph generate paypal.com --check-dns --json

# See the confusable table the tool uses
python3 -m homoglyph confusables a
```

## Example output

Real captured output. First, analysis of a Cyrillic-lookalike domain in
its registered punycode form:

```text
$ python3 -m homoglyph analyze xn--pypal-4ve.com --reference paypal.com
target        : xn--pypal-4ve.com (domain)
visible form  : pаypal.com
core label    : pаypal
skeleton      : paypal
scripts       : Cyrillic, Latin  (mixed-script)

characters:
   0  p  U+0070   Latin     LATIN SMALL LETTER P
   1  а  U+0430   Cyrillic  CYRILLIC SMALL LETTER A  [confusable with Latin 'a']
   2  y  U+0079   Latin     LATIN SMALL LETTER Y
   3  p  U+0070   Latin     LATIN SMALL LETTER P
   4  a  U+0061   Latin     LATIN SMALL LETTER A
   5  l  U+006C   Latin     LATIN SMALL LETTER L
   6  .  U+002E   Common    FULL STOP
   7  c  U+0063   Latin     LATIN SMALL LETTER C
   8  o  U+006F   Latin     LATIN SMALL LETTER O
   9  m  U+006D   Latin     LATIN SMALL LETTER M

findings:
  [mixed-script] (+40) identifier mixes scripts (Cyrillic, Latin); legitimate brand labels are almost always single-script
  [confusable-characters] (+15) 'а' (U+0430, CYRILLIC SMALL LETTER A) imitates Latin 'a'
  [punycode] (+10) punycode (A-label) form decodes to 'pаypal.com'; the xn-- form is what is registered, the decoded form is what a victim reads
  [reference-similarity] (+25) visual similarity 0.97 to reference 'paypal.com' but not identical to it

similarity to 'paypal.com': 0.97 (skeletons match)

risk score    : 90/100 (high) - heuristic indicator, not a verdict
```

Then variant generation for the same brand:

```text
$ python3 -m homoglyph generate paypal.com --limit 24
brand         : paypal.com (domain mode)
variants      : 24 returned of 64 generated (truncated at --limit 24, round-robin across techniques)

homoglyph (4):
  раураӏ.com                               similarity 0.97  punycode xn--80aa0cbo65f.com
  pαypαl.com                               similarity 0.97  punycode xn--pypl-0ldc.com
  pаypаl.com                               similarity 0.97  punycode xn--pypl-53dc.com
  ρayρal.com                               similarity 0.97  punycode xn--ayal-9ndc.com

digit-swap (1):
  paypa1.com                               similarity 0.97

omission (4):
  aypal.com                                similarity 0.83
  papal.com                                similarity 0.83
  payal.com                                similarity 0.83
  paypa.com                                similarity 0.83

transposition (3):
  apypal.com                               similarity 0.67
  papyal.com                               similarity 0.67
  payapl.com                               similarity 0.67

duplication (3):
  paaypal.com                              similarity 0.86
  paypaal.com                              similarity 0.86
  paypall.com                              similarity 0.86

keyboard (3):
  oaypal.com                               similarity 0.83
  patpal.com                               similarity 0.83
  paupal.com                               similarity 0.83

affix (3):
  my-paypal.com                            similarity 0.67
  get-paypal.com                           similarity 0.60
  login-paypal.com                         similarity 0.50

tld (3):
  paypal.co                                similarity 0.90
  paypal.info                              similarity 0.90
  paypal.io                                similarity 0.90
```

## Commands and flags

| Command / flag | What it does |
| --- | --- |
| `homoglyph analyze TARGET` | Analyze one domain, URL, or username |
| `--reference BRAND` | Legitimate brand/domain to score similarity against |
| `homoglyph generate BRAND` | Generate lookalike variants to monitor |
| `--username` | Treat the brand as a username (no TLD appended) |
| `--tld TLD` | TLD for generated domains (default: parsed, or `com`) |
| `--limit N` | Maximum variants returned, 1–1000 (default 100) |
| `--min-score S` | Drop variants below this similarity, 0–1 (default 0) |
| `--techniques LIST` | Comma-separated subset of techniques (default: all) |
| `--check-dns` | Also check whether variants resolve (off by default) |
| `--dns-delay S` | Seconds between DNS queries, 0–5 (default 0.2) |
| `-o, --output FILE` | Also write variants to a file, one per line (punycode form where applicable) |
| `homoglyph confusables [CHAR]` | Print the confusable-character table |
| `--json` | Full result as JSON (all commands) |
| `--version` | Print version |

Exit codes: `0` success, `1` runtime error (e.g. output file cannot be
written), `2` usage error (bad flags or malformed target). User errors
print a one-line message, never a traceback.

## Defensive use and honest limits

Generated variants are a **watchlist**: names to monitor, defensively
register, or alert on — not names to impersonate anyone with.
Registering or using a lookalike of someone else's brand to deceive
people is phishing/fraud, and this tool's output does not make it
anything else.

Known limitations, stated plainly:

- **The confusables table is a subset.** It covers Cyrillic, Greek, and
  a few Latin lookalikes relevant to Latin-script brands. It is not the
  full UTS #39 confusables data: Armenian, Cherokee, fullwidth forms,
  mathematical alphanumeric symbols, and other scripts are not covered,
  so a clean result is not proof a name is safe.
- **Script detection is name-derived.** The standard library has no
  Unicode Script property, so scripts are inferred from character
  names. This is accurate for Latin/Cyrillic/Greek letters and
  best-effort elsewhere.
- **IDNA 2003, not IDNA2008/UTS #46.** The standard library codec
  applies older nameprep rules; edge cases (e.g. `ß`, ZWJ/ZWNJ,
  disallowed codepoints) can differ from what a browser or registry
  accepts. Treat the punycode output as the registrable form for
  ordinary cases, and verify exotic ones with the registry.
- **No public-suffix list.** The core label is taken as the
  second-level label, so `brand.co.uk` is read as core label `co`.
  Similarity matching still considers every non-TLD label, which
  mitigates this for detection, but generation expects a plain
  `brand.tld` input.
- **Similarity is a model, not perception.** The 0.97/0.95 anchors and
  skeleton edit similarity approximate how alike two names render;
  actual confusability depends on font and context.
- **DNS ≠ availability, and ≠ malice.** A resolving variant may be a
  legitimate unrelated registration; a non-resolving one may still be
  registered. Investigate before acting on either.

## Tests

Full list of every test case: [TESTS.md](TESTS.md)

```bash
python3 -m unittest discover -s tests -t .
```

70/70 tests passing. Tests run fully offline; the DNS resolver is
mocked, so no test depends on the live internet.

## Project layout

```text
homoglyph/
  confusables.py   confusable table, script classification, skeletons
  analyze.py       mixed-script/confusable/punycode analysis, scoring
  generate.py      lookalike variant generation by technique
  dnscheck.py      optional rate-limited DNS resolution checks
  cli.py           analyze / generate / confusables commands
tests/
  test_analyze.py
  test_generate.py
  test_cli.py
```

## Roadmap

- Full UTS #39 confusables coverage (Armenian, Cherokee, fullwidth,
  mathematical alphanumerics) with the data table generated from
  confusables.txt
- Public-suffix-aware core-label extraction (co.uk and friends)
- Watchlist diffing: save a generated baseline and report only newly
  resolving variants on re-check

Found a bug? DM `80qo` on Discord.

---

Built by EityQ. Discord: `80qo`
