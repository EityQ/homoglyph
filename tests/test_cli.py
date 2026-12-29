import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from homoglyph import cli


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(argv)
    return code, out.getvalue(), err.getvalue()


class TestCliAnalyze(unittest.TestCase):
    def test_analyze_text_output(self):
        code, out, _ = run_cli(
            ["analyze", "xn--pypal-4ve.com", "--reference", "paypal.com"])
        self.assertEqual(code, 0)
        self.assertIn("mixed-script", out)
        self.assertIn("U+0430", out)
        self.assertIn("risk score", out)

    def test_analyze_json_output(self):
        code, out, _ = run_cli(["analyze", "paypa1.com", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["target"], "paypa1.com")
        self.assertEqual(data["skeleton"], "paypa1".replace("1", "l"))

    def test_analyze_invalid_input_is_usage_error(self):
        code, _, err = run_cli(["analyze", "pay pal.com"])
        self.assertEqual(code, 2)
        self.assertIn("error:", err)
        self.assertNotIn("Traceback", err)


class TestCliGenerate(unittest.TestCase):
    def test_generate_text_output_grouped(self):
        code, out, _ = run_cli(["generate", "paypal.com", "--limit", "20"])
        self.assertEqual(code, 0)
        self.assertIn("homoglyph (", out)
        self.assertIn("affix (", out)

    def test_generate_json_output(self):
        code, out, _ = run_cli(
            ["generate", "paypal.com", "--limit", "10", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["returned"], 10)
        self.assertNotIn("dns_check", data)

    def test_generate_output_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "variants.txt")
            code, out, _ = run_cli(
                ["generate", "paypal.com", "--limit", "5", "-o", path])
            self.assertEqual(code, 0)
            with open(path, encoding="utf-8") as handle:
                lines = [line for line in handle.read().splitlines()
                         if line]
            self.assertEqual(len(lines), 5)

    def test_generate_bad_technique_is_usage_error(self):
        with self.assertRaises(SystemExit) as ctx:
            run_cli(["generate", "paypal.com", "--techniques", "bogus"])
        self.assertEqual(ctx.exception.code, 2)

    def test_generate_limit_out_of_range_is_usage_error(self):
        with self.assertRaises(SystemExit) as ctx:
            run_cli(["generate", "paypal.com", "--limit", "0"])
        self.assertEqual(ctx.exception.code, 2)

    def test_check_dns_with_username_is_usage_error(self):
        with self.assertRaises(SystemExit) as ctx:
            run_cli(["generate", "paypal", "--username", "--check-dns"])
        self.assertEqual(ctx.exception.code, 2)

    def test_check_dns_uses_mocked_resolver(self):
        fake = lambda hostname: ["192.0.2.1"]  # noqa: E731
        with mock.patch("homoglyph.dnscheck.resolve", fake):
            code, out, _ = run_cli(
                ["generate", "paypal.com", "--limit", "3",
                 "--check-dns", "--dns-delay", "0"])
        self.assertEqual(code, 0)
        self.assertIn("DNS: resolves", out)
        self.assertIn("does not mean available", out)


class TestCliMisc(unittest.TestCase):
    def test_confusables_single_char(self):
        code, out, _ = run_cli(["confusables", "a"])
        self.assertEqual(code, 0)
        self.assertIn("U+0430", out)

    def test_confusables_json(self):
        code, out, _ = run_cli(["confusables", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertIn("a", data)
        self.assertIn("o", data)

    def test_confusables_multi_char_is_usage_error(self):
        with self.assertRaises(SystemExit) as ctx:
            run_cli(["confusables", "ab"])
        self.assertEqual(ctx.exception.code, 2)

    def test_no_command_is_usage_error(self):
        with self.assertRaises(SystemExit) as ctx:
            run_cli([])
        self.assertEqual(ctx.exception.code, 2)

    def test_version(self):
        with self.assertRaises(SystemExit) as ctx:
            run_cli(["--version"])
        self.assertEqual(ctx.exception.code, 0)


if __name__ == "__main__":
    unittest.main()
