import unittest

from homoglyph.dnscheck import check_variants
from homoglyph.generate import generate, parse_brand


def variants_of(result, technique):
    return [entry["variant"]
            for entry in result["variants"].get(technique, [])]


class TestParseBrand(unittest.TestCase):
    def test_domain_split(self):
        self.assertEqual(parse_brand("paypal.com"), ("paypal", "com"))

    def test_bare_label_defaults_to_com(self):
        self.assertEqual(parse_brand("paypal"), ("paypal", "com"))

    def test_username_has_no_tld(self):
        self.assertEqual(parse_brand("paypal", username=True),
                         ("paypal", None))

    def test_username_rejects_domain(self):
        with self.assertRaises(ValueError):
            parse_brand("paypal.com", username=True)

    def test_explicit_tld_overrides(self):
        self.assertEqual(parse_brand("paypal.com", tld="net"),
                         ("paypal", "net"))


class TestGenerate(unittest.TestCase):
    def test_homoglyph_variants_include_cyrillic_and_punycode(self):
        result = generate("paypal.com", techniques=["homoglyph"],
                          limit=100)
        entries = result["variants"]["homoglyph"]
        self.assertTrue(any("\u0430" in e["variant"] for e in entries))
        self.assertTrue(all(e["punycode"].startswith("xn--")
                            for e in entries))
        self.assertTrue(all(e["similarity"] == 0.97 for e in entries))

    def test_fully_substituted_variant_ranked_first(self):
        result = generate("paypal.com", techniques=["homoglyph"],
                          limit=100)
        first = result["variants"]["homoglyph"][0]
        self.assertEqual(first["substitutions"], len("paypal"))

    def test_digit_swap_variant(self):
        result = generate("paypal.com", techniques=["digit-swap"])
        self.assertIn("paypa1.com", variants_of(result, "digit-swap"))
        result = generate("google.com", techniques=["digit-swap"],
                          limit=100)
        self.assertIn("g00gle.com", variants_of(result, "digit-swap"))

    def test_typosquat_techniques(self):
        result = generate("paypal.com", limit=1000)
        self.assertIn("paypa.com", variants_of(result, "omission"))
        self.assertIn("payapl.com", variants_of(result, "transposition"))
        self.assertIn("paypall.com", variants_of(result, "duplication"))
        self.assertIn("oaypal.com", variants_of(result, "keyboard"))

    def test_affix_variants(self):
        result = generate("paypal.com", techniques=["affix"], limit=100)
        names = variants_of(result, "affix")
        self.assertIn("login-paypal.com", names)
        self.assertIn("paypal-secure.com", names)

    def test_tld_variants_exclude_original_tld(self):
        result = generate("paypal.com", techniques=["tld"], limit=100)
        names = variants_of(result, "tld")
        self.assertIn("paypal.net", names)
        self.assertNotIn("paypal.com", names)

    def test_digraph_variants(self):
        result = generate("microsoft.com", techniques=["digraph"],
                          limit=100)
        self.assertIn("rnicrosoft.com", variants_of(result, "digraph"))

    def test_original_never_generated(self):
        result = generate("paypal.com", limit=1000)
        all_variants = [name for technique in result["techniques"]
                        for name in variants_of(result, technique)]
        self.assertNotIn("paypal.com", all_variants)
        self.assertEqual(len(all_variants), len(set(all_variants)))

    def test_limit_caps_and_keeps_techniques_represented(self):
        result = generate("paypal.com", limit=16)
        self.assertEqual(result["returned"], 16)
        self.assertTrue(result["truncated"])
        self.assertGreaterEqual(len(result["techniques"]), 6)

    def test_min_score_filters(self):
        result = generate("paypal.com", limit=1000, min_score=0.9)
        for entries in result["variants"].values():
            for entry in entries:
                self.assertGreaterEqual(entry["similarity"], 0.9)
        self.assertNotIn("affix", result["variants"])

    def test_username_mode_has_no_tld(self):
        result = generate("paypal", username=True, limit=1000)
        self.assertEqual(result["mode"], "username")
        self.assertNotIn("tld", result["variants"])
        for technique in result["techniques"]:
            for name in variants_of(result, technique):
                self.assertNotIn(".com", name)

    def test_unknown_technique_rejected(self):
        with self.assertRaises(ValueError):
            generate("paypal.com", techniques=["bogus"])

    def test_short_brand_rejected(self):
        with self.assertRaises(ValueError):
            generate("a.com")

    def test_invalid_limit_rejected(self):
        with self.assertRaises(ValueError):
            generate("paypal.com", limit=0)


class TestDnsCheck(unittest.TestCase):
    def test_mock_resolver_annotates_variants(self):
        result = generate("paypal.com", techniques=["affix"], limit=4)
        calls = []

        def fake_resolver(hostname):
            calls.append(hostname)
            return ["192.0.2.1"] if hostname.startswith("login-") else []

        sleeps = []
        check_variants(result, resolver=fake_resolver, delay=0.2,
                       sleep=sleeps.append)
        self.assertEqual(result["dns_check"]["checked"], 4)
        self.assertEqual(result["dns_check"]["resolving"], 1)
        # Rate limit: one sleep between queries, none before the first.
        self.assertEqual(sleeps, [0.2, 0.2, 0.2])
        resolving = [e for e in result["variants"]["affix"]
                     if e["dns"]["resolves"]]
        self.assertEqual(resolving[0]["dns"]["addresses"], ["192.0.2.1"])

    def test_punycode_form_is_queried(self):
        result = generate("paypal.com", techniques=["homoglyph"], limit=2)
        queried = []
        check_variants(result,
                       resolver=lambda host: queried.append(host) or [],
                       delay=0)
        self.assertTrue(all(host.startswith("xn--") for host in queried))

    def test_no_dns_data_without_check(self):
        result = generate("paypal.com", limit=5)
        self.assertNotIn("dns_check", result)
        for entries in result["variants"].values():
            for entry in entries:
                self.assertNotIn("dns", entry)


if __name__ == "__main__":
    unittest.main()
