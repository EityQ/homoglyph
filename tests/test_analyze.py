import unittest

from homoglyph.analyze import (
    analyze,
    core_label,
    decode_punycode,
    encode_punycode,
    levenshtein,
    normalize_target,
    visual_similarity,
)
from homoglyph.confusables import script_of, scripts_in, skeleton

CYRILLIC_A = "\u0430"
GREEK_OMICRON = "\u03bf"


class TestConfusables(unittest.TestCase):
    def test_script_of_latin_cyrillic_greek(self):
        self.assertEqual(script_of("a"), "Latin")
        self.assertEqual(script_of(CYRILLIC_A), "Cyrillic")
        self.assertEqual(script_of(GREEK_OMICRON), "Greek")

    def test_script_of_digit_and_punctuation_are_neutral(self):
        self.assertEqual(script_of("1"), "Digit")
        self.assertEqual(script_of("-"), "Common")
        self.assertEqual(scripts_in("paypal-1.com"), ["Latin"])

    def test_skeleton_folds_cyrillic_confusable(self):
        self.assertEqual(skeleton("p" + CYRILLIC_A + "ypal"), "paypal")

    def test_skeleton_folds_digit_swaps(self):
        self.assertEqual(skeleton("g00gle"), "google")
        self.assertEqual(skeleton("paypa1"), "paypal")

    def test_skeleton_folds_digraph(self):
        self.assertEqual(skeleton("rnicrosoft"), "microsoft")

    def test_skeleton_is_case_insensitive(self):
        self.assertEqual(skeleton("PAYPAL"), "paypal")
        self.assertEqual(skeleton("\u0420AYPAL"), "paypal")  # Cyrillic Er


class TestNormalize(unittest.TestCase):
    def test_url_host_extracted(self):
        self.assertEqual(
            normalize_target("https://paypa1.com/login?next=/"),
            "paypa1.com")

    def test_trailing_dot_stripped(self):
        self.assertEqual(normalize_target("paypal.com."), "paypal.com")

    def test_empty_rejected(self):
        with self.assertRaises(ValueError):
            normalize_target("   ")

    def test_spaces_rejected(self):
        with self.assertRaises(ValueError):
            normalize_target("pay pal.com")

    def test_core_label_domain_and_username(self):
        self.assertEqual(core_label("paypal.com"), "paypal")
        self.assertEqual(core_label("someuser"), "someuser")


class TestPunycode(unittest.TestCase):
    def test_decode_xn_label(self):
        self.assertEqual(decode_punycode("xn--pypal-4ve.com"),
                         "p" + CYRILLIC_A + "ypal.com")

    def test_decode_plain_returns_none(self):
        self.assertIsNone(decode_punycode("paypal.com"))

    def test_decode_invalid_raises(self):
        with self.assertRaises(ValueError):
            decode_punycode("xn--!!!.com")

    def test_encode_unicode_domain(self):
        self.assertEqual(encode_punycode("münchen.de"),
                         "xn--mnchen-3ya.de")

    def test_encode_ascii_returns_none(self):
        self.assertIsNone(encode_punycode("paypal.com"))

    def test_encode_username_returns_none(self):
        self.assertIsNone(encode_punycode("münchen"))


class TestSimilarity(unittest.TestCase):
    def test_levenshtein(self):
        self.assertEqual(levenshtein("paypal", "paypal"), 0)
        self.assertEqual(levenshtein("paypal", "paypa"), 1)
        self.assertEqual(levenshtein("ab", "ba"), 2)

    def test_identical_scores_one(self):
        self.assertEqual(visual_similarity("paypal.com", "paypal.com"), 1.0)

    def test_homoglyph_scores_097(self):
        self.assertEqual(
            visual_similarity("p" + CYRILLIC_A + "ypal.com", "paypal.com"),
            0.97)

    def test_digit_swap_scores_097(self):
        self.assertEqual(visual_similarity("paypa1.com", "paypal.com"), 0.97)

    def test_brand_as_subdomain_scores_095(self):
        self.assertEqual(
            visual_similarity("paypal.example.com", "paypal.com"), 0.95)

    def test_unrelated_scores_low(self):
        self.assertLess(visual_similarity("example.com", "paypal.com"), 0.5)


class TestAnalyze(unittest.TestCase):
    def test_cyrillic_lookalike_is_high_risk(self):
        result = analyze("xn--pypal-4ve.com", reference="paypal.com")
        self.assertTrue(result["mixed_script"])
        self.assertEqual(result["scripts"], ["Cyrillic", "Latin"])
        self.assertEqual(result["skeleton"], "paypal")
        self.assertEqual(result["risk_level"], "high")
        types = [f["type"] for f in result["findings"]]
        self.assertIn("mixed-script", types)
        self.assertIn("confusable-characters", types)
        self.assertIn("punycode", types)
        self.assertIn("reference-similarity", types)
        self.assertEqual(result["similarity"]["score"], 0.97)

    def test_confusable_character_identified_with_codepoint(self):
        result = analyze("p" + CYRILLIC_A + "ypal.com")
        rows = [r for r in result["characters"] if r["confusable_with"]]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["codepoint"], "U+0430")
        self.assertEqual(rows[0]["confusable_with"], "a")
        self.assertEqual(rows[0]["script"], "Cyrillic")
        self.assertEqual(result["punycode_form"], "xn--pypal-4ve.com")

    def test_legitimate_domain_no_findings(self):
        result = analyze("paypal.com", reference="paypal.com")
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["risk_score"], 0)
        self.assertTrue(result["similarity"]["identical"])

    def test_legitimate_idn_not_flagged_as_confusable(self):
        result = analyze("münchen.de")
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual([f["type"] for f in result["findings"]],
                         ["non-ascii"])
        self.assertEqual(result["punycode_form"], "xn--mnchen-3ya.de")

    def test_digit_swap_detected(self):
        result = analyze("paypa1.com", reference="paypal.com")
        types = [f["type"] for f in result["findings"]]
        self.assertIn("digit-letter-swap", types)
        self.assertEqual(result["risk_level"], "medium")

    def test_purely_numeric_label_not_digit_swap(self):
        result = analyze("12345.com")
        types = [f["type"] for f in result["findings"]]
        self.assertNotIn("digit-letter-swap", types)

    def test_credential_affix_detected(self):
        result = analyze("paypal-login.com")
        types = [f["type"] for f in result["findings"]]
        self.assertIn("credential-affix", types)

    def test_username_analysis(self):
        result = analyze("p" + CYRILLIC_A + "ypal_support")
        self.assertEqual(result["kind"], "username")
        self.assertTrue(result["mixed_script"])

    def test_all_cyrillic_label_flagged_non_latin(self):
        # Every letter Cyrillic, imitating "paypal" letter for letter
        # where a confusable exists.
        result = analyze("\u0440\u0430\u0443\u0440\u0430\u04cf.com")
        self.assertEqual(result["scripts"], ["Cyrillic"])
        types = [f["type"] for f in result["findings"]]
        self.assertIn("non-latin-script", types)
        self.assertIn("confusable-characters", types)

    def test_invalid_punycode_raises_value_error(self):
        with self.assertRaises(ValueError):
            analyze("xn--!!!.com")


if __name__ == "__main__":
    unittest.main()
