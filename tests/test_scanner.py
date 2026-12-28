from __future__ import annotations

import io
import subprocess
import tempfile
import unittest
from pathlib import Path

from secret_shield.ignore import IgnoreMatcher
from secret_shield.reporter import report_findings
from secret_shield.scanner import (
    mask_secret,
    parse_staged_diff,
    scan_path,
    scan_staged,
    scan_text,
    shannon_entropy,
)


class ScannerTests(unittest.TestCase):
    def test_provider_patterns(self) -> None:
        cases = (
            ("AWS access key", "aws_access_key_id = " + "AKIA" + "1234567890ABCDEF"),
            ("OpenAI API key", "OPENAI_API_KEY=" + "sk-proj-" + "12345678901234567890abcd"),
            ("Anthropic API key", "ANTHROPIC_KEY=" + "sk-ant-" + "12345678901234567890abcd"),
            ("Google API key", "GOOGLE_API_KEY=AIza" + "A" * 35),
            ("GitHub token", "TOKEN=ghp_" + "A" * 36),
            ("Stripe secret key", "STRIPE_KEY=sk_live_" + "a" * 24),
            ("Slack token", "SLACK_TOKEN=xoxb-" + "1234567890abcdef-" * 2),
            ("Database URL password", "DATABASE_URL=postgres://user:" + "supersecret" + "@db.example.com/app"),
            ("Private key", "-----BEGIN " + "RSA " + "PRIVATE KEY-----"),
            ("JWT", "JWT=" + ".".join(["eyJabcdefghijk"] * 3)),
            ("High-risk assignment", 'password = "' + "sensitive-passphrase-123" + '"'),
        )
        for rule, line in cases:
            with self.subTest(rule=rule):
                findings = scan_text(line)
                self.assertTrue(any(finding.rule == rule for finding in findings))

    def test_entropy_detection_and_entropy_measure(self) -> None:
        token = "".join(("aB3_dE5-", "fG7_hI9-", "jK2_mN4pQ6"))
        findings = scan_text(f"opaque_value = {token}")
        self.assertTrue(any(finding.rule == "High-entropy value" for finding in findings))
        self.assertGreater(shannon_entropy(token), 3.5)
        self.assertEqual(shannon_entropy("aaaa"), 0.0)

    def test_every_entropy_match_on_a_line_is_redacted(self) -> None:
        first = "".join(("aB3_dE5-fG7_", "hI9-jK2_mN4pQ6"))
        second = "".join(("zX8_cV2-bN6_", "mA4-pQ9_rT3k"))
        findings = scan_text(f"value = {first} and {second}")
        self.assertEqual(
            {finding.secret for finding in findings}, {first, second}
        )
        for finding in findings:
            self.assertNotIn(first, finding.line)
            self.assertNotIn(second, finding.line)

    def test_masking_never_exposes_full_secret_in_report(self) -> None:
        secret = "sk-proj-" + "12345678901234567890abcd"
        findings = scan_text(f"OPENAI_API_KEY={secret}", "config.env")
        stream = io.StringIO()
        report_findings(findings, stream)
        output = stream.getvalue()
        self.assertNotIn(secret, output)
        self.assertIn(mask_secret(secret), output)

    def test_inline_ignore_and_glob_ignore(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".secretshieldignore").write_text("fixtures/**\n*.example\n", encoding="utf-8")
            matcher = IgnoreMatcher(root)
            secret_line = "OPENAI_API_KEY=" + "sk-proj-" + "12345678901234567890abcd"
            self.assertTrue(scan_text(secret_line, "config.env", matcher))
            self.assertEqual(
                scan_text(secret_line + " # secret-shield: ignore", "config.env"), ()
            )
            self.assertEqual(scan_text(secret_line, "fixtures/key.env", matcher), ())
            self.assertEqual(scan_text(secret_line, "example.example", matcher), ())

    def test_false_positives(self) -> None:
        text = """
        API_KEY = "your-api-key"
        password = "changeme"
        greeting = "hello world"
        """
        self.assertEqual(scan_text(text), ())

    def test_full_scan_skips_binary_and_git_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".git").mkdir()
            (root / ".git" / "config").write_text(
                "TOKEN=ghp_" + "A" * 36, encoding="utf-8"
            )
            (root / "binary.dat").write_bytes(b"hello\0" + b"A" * 50)
            (root / "config.txt").write_text(
                "TOKEN=ghp_" + "A" * 36, encoding="utf-8"
            )
            result = scan_path(root)
            self.assertEqual(result.files_scanned, 1)
            self.assertEqual(len(result.findings), 1)

    def test_staged_diff_only_scans_added_lines_and_tracks_line_numbers(self) -> None:
        secret = "sk-proj-" + "12345678901234567890abcd"
        diff = f"""diff --git a/settings.env b/settings.env
index 1111111..2222222 100644
--- a/settings.env
+++ b/settings.env
@@ -1,2 +1,2 @@
-removed={secret}
+OPENAI_API_KEY={secret}
 context
"""
        result = parse_staged_diff(diff)
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].line_number, 1)
        self.assertEqual(result.findings[0].path, "settings.env")

    def test_staged_command_scans_real_index_additions(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            token = "sk-proj-" + "12345678901234567890abcd"
            (root / "config.env").write_text(f"OPENAI_API_KEY={token}\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "config.env"], check=True)
            result = scan_staged(root)
            self.assertEqual(len(result.findings), 1)
            self.assertEqual(result.findings[0].path, "config.env")


if __name__ == "__main__":
    unittest.main()
