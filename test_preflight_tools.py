"""Synthetic CLI contracts. No third-party binaries, network or local credentials required."""
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).parent / "skills" / "github-preflight" / "scripts" / "checks.py"
spec = importlib.util.spec_from_file_location("preflight_checks", SCRIPT)
checks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checks)


class ToolsTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.exe = self.root / "tool"
        self.exe.touch()
        self.tools = dict.fromkeys(("gitleaks", "lychee", "actionlint", "zizmor"), self.exe)
        runner = patch.object(checks.subprocess, "run")
        self.run = runner.start()
        self.addCleanup(runner.stop)
        self.run.return_value = self.result()

    @staticmethod
    def result(code=0, err=b""):
        return subprocess.CompletedProcess([], code, b"sensitive diagnostic", err)

    def test_staged_uses_isolated_policy_and_git_index(self):
        custom = self.root / "alternate.index"
        with patch.dict(os.environ, {"GIT_INDEX_FILE": str(custom), "GIT_DIR": "elsewhere",
                                     "GITLEAKS_CONFIG_TOML": "untrusted", "GITHUB_ENV": "dummy"}):
            self.assertEqual(checks.run_gitleaks(self.tools, self.root, "staged"), [])
        args, kwargs = self.run.call_args
        self.assertTrue({"--staged", "--redact=100", "--exit-code=17", "--ignore-gitleaks-allow",
                         "--config", "--gitleaks-ignore-path"}.issubset(args[0]))
        self.assertEqual(kwargs["env"]["GIT_INDEX_FILE"], str(custom))
        self.assertFalse({"GITHUB_ENV", "GITLEAKS_CONFIG_TOML", "GIT_DIR"} & kwargs["env"].keys())
        self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
        self.assertNotEqual(kwargs["cwd"], self.root)

    def test_history_accepts_only_object_ids_ranges_and_all(self):
        a, b = "1" * 40, "b" * 40
        for opts in ("", "--all", a, a + ".." + b, a + " " + b):
            self.assertEqual(checks.run_gitleaks(self.tools, self.root, "history", opts), [])
            self.assertTrue(any(v.startswith("--log-opts=" + (opts or "--all"))
                                for v in self.run.call_args.args[0]))
        self.run.reset_mock()
        for opts in ("--no-patch", "HEAD", a + " --output=ignore"):
            self.assertEqual(checks.run_gitleaks(self.tools, self.root, "history", opts), ["gitleaks:error"])
        self.run.assert_not_called()

    def test_leak_and_incomplete_scan_are_distinct_and_redacted(self):
        for status, diag, expected in [(17, b"sample", "hit"), (1, b"sample", "error"),
                                       (0, b"9:31AM ERR [git] sample", "error")]:
            self.run.return_value = self.result(status, diag)
            self.assertEqual(checks.run_gitleaks(self.tools, self.root, "dir"), ["gitleaks:" + expected])
        self.run.side_effect = subprocess.TimeoutExpired("sample", 10)
        self.assertEqual(checks.run_gitleaks(self.tools, self.root, "history"), ["gitleaks:error"])
        self.assertEqual(checks.run_gitleaks({}, self.root, "staged"), ["gitleaks:error"])

    def test_snapshot_targets_only_changed_files_and_disables_remote_checks(self):
        (self.root / "README.zh-CN.md").touch()
        self.assertEqual(checks.check_snapshot(self.tools, self.root, ["other.py"]), [])
        self.run.assert_not_called()
        self.run.return_value = self.result(2)
        self.assertEqual(checks.check_snapshot(self.tools, self.root, None), ["lychee:broken"])
        args = self.run.call_args.args[0]
        self.assertIn("--offline", args)
        self.assertIn("--include-fragments", args)
        self.assertIn("--config", args)
        self.assertEqual(checks.check_snapshot(self.tools, self.root, ["../outside.md"]), ["snapshot:error"])

    def test_workflow_lint_findings_and_errors(self):
        file = self.root / ".github" / "workflows" / "ci.yml"
        file.parent.mkdir(parents=True)
        file.touch()
        for status, expected in [(13, "note:zizmor:review"), (14, "zizmor:high"), (1, "zizmor:error")]:
            self.run.side_effect = [self.result(1), self.result(status)]
            self.assertEqual(checks.check_snapshot(self.tools, self.root, None), ["actionlint:invalid", expected])
            self.assertTrue({"--no-ignores", "--no-config", "--offline", "--pedantic",
                             "--strict-collection"}.issubset(self.run.call_args.args[0]))
        self.assertEqual(checks.check_snapshot({}, self.root, None), ["actionlint:error", "zizmor:error"])


if __name__ == "__main__":
    unittest.main()
