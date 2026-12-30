# Tests — homoglyph

Every test case in this repository, listed so anyone can see exactly what is verified. No test uses personal data: fixtures are synthetic or generated locally.

Run them yourself:

```bash
python3 -m unittest discover -s tests -t .
```

**70 tests total.**

## tests.test_analyze.TestAnalyze

- `test_all_cyrillic_label_flagged_non_latin`
- `test_confusable_character_identified_with_codepoint`
- `test_credential_affix_detected`
- `test_cyrillic_lookalike_is_high_risk`
- `test_digit_swap_detected`
- `test_invalid_punycode_raises_value_error`
- `test_legitimate_domain_no_findings`
- `test_legitimate_idn_not_flagged_as_confusable`
- `test_purely_numeric_label_not_digit_swap`
- `test_username_analysis`

## tests.test_analyze.TestConfusables

- `test_script_of_digit_and_punctuation_are_neutral`
- `test_script_of_latin_cyrillic_greek`
- `test_skeleton_folds_cyrillic_confusable`
- `test_skeleton_folds_digit_swaps`
- `test_skeleton_folds_digraph`
- `test_skeleton_is_case_insensitive`

## tests.test_analyze.TestNormalize

- `test_core_label_domain_and_username`
- `test_empty_rejected`
- `test_spaces_rejected`
- `test_trailing_dot_stripped`
- `test_url_host_extracted`

## tests.test_analyze.TestPunycode

- `test_decode_invalid_raises`
- `test_decode_plain_returns_none`
- `test_decode_xn_label`
- `test_encode_ascii_returns_none`
- `test_encode_unicode_domain`
- `test_encode_username_returns_none`

## tests.test_analyze.TestSimilarity

- `test_brand_as_subdomain_scores_095`
- `test_digit_swap_scores_097`
- `test_homoglyph_scores_097`
- `test_identical_scores_one`
- `test_levenshtein`
- `test_unrelated_scores_low`

## tests.test_cli.TestCliAnalyze

- `test_analyze_invalid_input_is_usage_error`
- `test_analyze_json_output`
- `test_analyze_text_output`

## tests.test_cli.TestCliGenerate

- `test_check_dns_uses_mocked_resolver`
- `test_check_dns_with_username_is_usage_error`
- `test_generate_bad_technique_is_usage_error`
- `test_generate_json_output`
- `test_generate_limit_out_of_range_is_usage_error`
- `test_generate_output_file`
- `test_generate_text_output_grouped`

## tests.test_cli.TestCliMisc

- `test_confusables_json`
- `test_confusables_multi_char_is_usage_error`
- `test_confusables_single_char`
- `test_no_command_is_usage_error`
- `test_version`

## tests.test_generate.TestDnsCheck

- `test_mock_resolver_annotates_variants`
- `test_no_dns_data_without_check`
- `test_punycode_form_is_queried`

## tests.test_generate.TestGenerate

- `test_affix_variants`
- `test_digit_swap_variant`
- `test_digraph_variants`
- `test_fully_substituted_variant_ranked_first`
- `test_homoglyph_variants_include_cyrillic_and_punycode`
- `test_invalid_limit_rejected`
- `test_limit_caps_and_keeps_techniques_represented`
- `test_min_score_filters`
- `test_original_never_generated`
- `test_short_brand_rejected`
- `test_tld_variants_exclude_original_tld`
- `test_typosquat_techniques`
- `test_unknown_technique_rejected`
- `test_username_mode_has_no_tld`

## tests.test_generate.TestParseBrand

- `test_bare_label_defaults_to_com`
- `test_domain_split`
- `test_explicit_tld_overrides`
- `test_username_has_no_tld`
- `test_username_rejects_domain`
