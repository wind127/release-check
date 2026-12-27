"""Behavioral checks of read-only privacy integration."""

import contextlib
import io
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent / "skills/github-preflight/scripts"))
from privacy_tools import PrivacyRules, review


class IntegrityChecks(unittest.TestCase):
    def test_unconfigured_is_not_clean(self):
        with self.assertRaisesRegex(ValueError, "^privacy-tools-unavailable$"):
            PrivacyRules({})
        self.assertEqual(review({}, Path.cwd()), ["privacy-review-incomplete"])

    def test_untrusted_bytes_are_not_run(self):
        with tempfile.TemporaryDirectory() as folder:
            script = Path(folder, "unexpected.py")
            script.write_text("print('untrusted module ran')", encoding="utf-8")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                with self.assertRaisesRegex(ValueError, "^privacy-tools-unavailable$"):
                    PrivacyRules({"guardian": script, "guard": script})
            self.assertEqual(output.getvalue(), "")


@unittest.skipUnless(os.getenv("PREFLIGHT_GUARDIAN") and os.getenv("PREFLIGHT_GUARD"),
                     "Set PREFLIGHT_GUARDIAN and PREFLIGHT_GUARD to the two pinned rule sources")
class RealRules(unittest.TestCase):
    def setUp(self):
        self.tools = {k: Path(os.environ["PREFLIGHT_" + k.upper()]) for k in ("guardian", "guard")}
        self.rules = PrivacyRules(self.tools)

    def test_detects_and_redacts(self):
        address = "synthetic-" + "observer" + chr(64) + "unit.demo-domain.dev"
        directory = "Z" + chr(58) + "/SyntheticRoot/demo"
        payload = "\n".join((address, directory))
        result = self.rules.check(payload, "test_example.py")
        self.assertIn("guard-contact", result)
        self.assertIn("guard-path", result)
        self.assertNotIn(address, str(result))
        self.assertNotIn(directory, str(result))

    def test_file_names_and_metadata(self):
        self.assertIn("guardian-sensitive-file", self.rules.check("", "config/.env"))
        private = "demo" + chr(64) + "users.noreply.github.com"
        self.assertEqual(self.rules.check("tagger Demo <" + private + "> 1712345678 +0000"), [])

    def test_review_reaches_a_removed_blob_and_an_annotated_tag(self):
        with patch("git_scope.Git") as git:
            git.return_value.refs.return_value = {"refs/tags/v1": "a" * 40}
            git.return_value.history.return_value = [
                ("tag", "a" * 40, "", b"tagger Demo <observer" + b"@" + b"unit.demo-domain.dev>"),
                ("blob", "b" * 40, "config/.env", b"old"),
            ]
            result = review(self.tools, Path.cwd())
        self.assertIn("guard-contact", result)
        self.assertIn("guardian-sensitive-file", result)

    def test_rule_errors_do_not_disclose_input(self):
        with patch.object(self.rules.guard, "secret_matches", side_effect=ValueError("sensitive")):
            with self.assertRaisesRegex(ValueError, "^privacy-tools-failed$"):
                self.rules.check("content")


if __name__ == "__main__":
    unittest.main()
