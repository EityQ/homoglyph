"""homoglyph command line interface.

analyze:   explain which characters of a suspicious domain/username are
           deceptive (mixed script, confusables, punycode, digit swaps)
           and score it against an optional reference brand.
generate:  list lookalike variants of your own brand/domain, grouped by
           technique and scored by visual similarity, so you can monitor
           or defensively register them. DNS checks are opt-in.
confusables: print the confusable-character table the tool uses.
"""

import argparse
import json
import sys

from . import __version__
from .analyze import analyze
from .confusables import CONFUSABLES, char_name, codepoint
from .dnscheck import check_variants
from .generate import TECHNIQUES, generate

MAX_LIMIT = 1000


def _bounded_int(low, high, name):
    def parse(value):
        try:
            number = int(value)
        except ValueError:
            raise argparse.ArgumentTypeError("%s must be an integer" % name)
        if not low <= number <= high:
            raise argparse.ArgumentTypeError(
                "%s must be between %d and %d" % (name, low, high))
        return number
    return parse


def _bounded_float(low, high, name):
    def parse(value):
        try:
            number = float(value)
        except ValueError:
            raise argparse.ArgumentTypeError("%s must be a number" % name)
        if not low <= number <= high:
            raise argparse.ArgumentTypeError(
                "%s must be between %s and %s" % (name, low, high))
        return number
    return parse


def _techniques(value):
    names = [part.strip() for part in value.split(",") if part.strip()]
    unknown = [name for name in names if name not in TECHNIQUES]
    if unknown:
        raise argparse.ArgumentTypeError(
            "unknown technique(s): %s (choose from %s)"
            % (", ".join(unknown), ", ".join(TECHNIQUES)))
    if not names:
        raise argparse.ArgumentTypeError("at least one technique is required")
    return names


def build_parser():
    parser = argparse.ArgumentParser(
        prog="homoglyph",
        description="Analyze suspicious domains/usernames for homoglyph "
                    "and mixed-script impersonation, and generate "
                    "lookalike variants of your own brand to monitor "
                    "defensively.",
        epilog="examples:\n"
               "  homoglyph analyze xn--pypal-4ve.com --reference paypal.com\n"
               "  homoglyph analyze paypa1.com --reference paypal.com\n"
               "  homoglyph generate paypal.com --limit 50\n"
               "  homoglyph generate mybrand --username --techniques homoglyph,affix\n"
               "  homoglyph generate paypal.com --check-dns --json\n"
               "  homoglyph confusables a",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", action="version",
                        version="homoglyph %s" % __version__)
    sub = parser.add_subparsers(dest="command", required=True)

    analyze_cmd = sub.add_parser(
        "analyze", help="explain what is deceptive about one "
                        "domain/username",
        description="Analyze one suspicious domain, URL, or username: "
                    "script composition, confusable characters with "
                    "codepoints, punycode/IDNA forms, digit/letter "
                    "swaps, and similarity to an optional reference.")
    analyze_cmd.add_argument("target",
                             help="domain, URL, or username to analyze")
    analyze_cmd.add_argument(
        "--reference", metavar="BRAND",
        help="legitimate brand/domain to score visual similarity against")
    analyze_cmd.add_argument("--json", action="store_true",
                             help="print the full analysis as JSON")

    generate_cmd = sub.add_parser(
        "generate", help="generate lookalike variants of your brand "
                         "to monitor",
        description="Generate lookalike variants an attacker might "
                    "register or claim, grouped by technique and scored "
                    "by visual similarity, for monitoring and defensive "
                    "registration.")
    generate_cmd.add_argument("brand",
                              help="brand label, domain, or username")
    generate_cmd.add_argument(
        "--username", action="store_true",
        help="treat the brand as a username (no TLD is appended)")
    generate_cmd.add_argument(
        "--tld", metavar="TLD",
        help="TLD for generated domains (default: parsed from the "
             "brand, or com)")
    generate_cmd.add_argument(
        "--limit", type=_bounded_int(1, MAX_LIMIT, "limit"), default=100,
        help="maximum variants to return, 1-%d (default: 100)"
             % MAX_LIMIT)
    generate_cmd.add_argument(
        "--min-score", type=_bounded_float(0.0, 1.0, "min-score"),
        default=0.0,
        help="drop variants below this visual-similarity score, 0-1 "
             "(default: 0)")
    generate_cmd.add_argument(
        "--techniques", type=_techniques, metavar="LIST",
        help="comma-separated techniques to use (default: all of %s)"
             % ",".join(TECHNIQUES))
    generate_cmd.add_argument(
        "--check-dns", action="store_true",
        help="also check whether each generated domain resolves in DNS "
             "(off by default; sequential and rate-limited)")
    generate_cmd.add_argument(
        "--dns-delay", type=_bounded_float(0.0, 5.0, "dns-delay"),
        default=0.2,
        help="seconds to wait between DNS queries, 0-5 (default: 0.2)")
    generate_cmd.add_argument(
        "-o", "--output", metavar="FILE",
        help="also write the variant list to FILE, one per line")
    generate_cmd.add_argument("--json", action="store_true",
                              help="print the full result as JSON")

    confusables_cmd = sub.add_parser(
        "confusables", help="print the confusable-character table",
        description="Print the Latin -> confusable mappings used for "
                    "detection and generation, optionally for one "
                    "character.")
    confusables_cmd.add_argument("char", nargs="?",
                                 help="only show mappings for this "
                                      "character")
    confusables_cmd.add_argument("--json", action="store_true",
                                 help="print the table as JSON")
    return parser


def _print_analysis(result):
    print("target        : %s (%s)" % (result["target"], result["kind"]))
    if result["visible_form"] != result["target"]:
        print("visible form  : %s" % result["visible_form"])
    if result["punycode_form"] and \
            result["punycode_form"] != result["target"]:
        print("punycode form : %s" % result["punycode_form"])
    print("core label    : %s" % result["core_label"])
    print("skeleton      : %s" % result["skeleton"])
    print("scripts       : %s%s" % (
        ", ".join(result["scripts"]) or "none",
        "  (mixed-script)" if result["mixed_script"] else ""))
    print()
    print("characters:")
    for row in result["characters"]:
        notes = []
        if row["confusable_with"]:
            notes.append("confusable with Latin %r" % row["confusable_with"])
        if row["digit_swap_for"]:
            notes.append("digit imitating %r" % row["digit_swap_for"])
        print("  %2d  %s  %-8s %-9s %s%s" % (
            row["position"], row["char"], row["codepoint"], row["script"],
            row["name"],
            ("  [%s]" % "; ".join(notes)) if notes else ""))
    print()
    if result["findings"]:
        print("findings:")
        for finding in result["findings"]:
            print("  [%s] (+%d) %s" % (finding["type"], finding["points"],
                                       finding["detail"]))
    else:
        print("findings: none - no impersonation indicators detected")
    similarity = result["similarity"]
    if similarity:
        print()
        print("similarity to %r: %.2f (%s)" % (
            similarity["reference"], similarity["score"],
            "identical" if similarity["identical"]
            else "skeletons match" if similarity["skeletons_match"]
            else "skeletons differ"))
    print()
    print("risk score    : %d/100 (%s) - heuristic indicator, not a "
          "verdict" % (result["risk_score"], result["risk_level"]))


def _print_generation(result, dns_checked):
    print("brand         : %s (%s mode)" % (result["original"],
                                            result["mode"]))
    print("variants      : %d returned of %d generated%s" % (
        result["returned"], result["total_generated"],
        " (truncated at --limit %d, round-robin across techniques)"
        % result["limit"] if result["truncated"] else ""))
    if dns_checked:
        summary = result["dns_check"]
        print("dns check     : %d checked, %d resolving (no DNS record "
              "does not mean available for registration)"
              % (summary["checked"], summary["resolving"]))
    for technique in result["techniques"]:
        entries = result["variants"][technique]
        print()
        print("%s (%d):" % (technique, len(entries)))
        for entry in entries:
            line = "  %-40s similarity %.2f" % (entry["variant"],
                                                entry["similarity"])
            if entry.get("punycode"):
                line += "  punycode %s" % entry["punycode"]
            if "dns" in entry:
                if entry["dns"]["resolves"]:
                    line += "  DNS: resolves (%s)" % ", ".join(
                        entry["dns"]["addresses"])
                else:
                    line += "  DNS: no record"
            print(line)


def _confusables_data(char=None):
    data = {}
    for base, entries in CONFUSABLES.items():
        if char is not None and base != char:
            continue
        data[base] = [{
            "char": confusable,
            "codepoint": codepoint(confusable),
            "name": char_name(confusable),
            "script": script,
        } for confusable, script in entries]
    return data


def _print_confusables(char=None):
    data = _confusables_data(char)
    if not data:
        print("no confusables recorded for %r" % char)
        return
    for base, entries in data.items():
        for entry in entries:
            print("%s -> %s  %-8s %-9s %s" % (
                base, entry["char"], entry["codepoint"], entry["script"],
                entry["name"]))


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "analyze":
            result = analyze(args.target, reference=args.reference)
            if args.json:
                print(json.dumps(result, indent=2, ensure_ascii=False))
            else:
                _print_analysis(result)
            return 0
        if args.command == "generate":
            if args.check_dns and args.username:
                parser.error("--check-dns needs domains; it cannot be "
                             "combined with --username")
            result = generate(args.brand, username=args.username,
                              tld=args.tld, techniques=args.techniques,
                              limit=args.limit, min_score=args.min_score)
            if args.check_dns:
                check_variants(result, delay=args.dns_delay)
            if args.output:
                lines = []
                for technique in result["techniques"]:
                    for entry in result["variants"][technique]:
                        lines.append(entry.get("punycode",
                                               entry["variant"]))
                try:
                    with open(args.output, "w", encoding="utf-8") as handle:
                        handle.write("\n".join(lines) + "\n")
                except OSError as exc:
                    print("error: cannot write %s: %s"
                          % (args.output, exc.strerror or exc),
                          file=sys.stderr)
                    return 1
            if args.json:
                print(json.dumps(result, indent=2, ensure_ascii=False))
            else:
                _print_generation(result, dns_checked=args.check_dns)
                if args.output:
                    print()
                    print("saved to      : %s" % args.output)
            return 0
        if args.command == "confusables":
            if args.char is not None and len(args.char) != 1:
                parser.error("confusables takes a single character")
            if args.json:
                print(json.dumps(_confusables_data(args.char), indent=2,
                                 ensure_ascii=False))
            else:
                _print_confusables(args.char)
            return 0
    except ValueError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    return 2
