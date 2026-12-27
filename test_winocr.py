"""Test the Windows OCR pipe protocol without opening any process or image."""
import base64
import os
import subprocess
import unittest
from unittest.mock import patch

import winocr


def finished(output, code=0):
    return subprocess.CompletedProcess([], code, output)


class WinOcrTests(unittest.TestCase):
    def setUp(self):
        self.run = self.mocked(subprocess, "run")
        self.mocked(subprocess, "CREATE_NO_WINDOW", 0x08000000, create=True)
        self.mocked(winocr, "_command", return_value=["synthetic"])

    def mocked(self, *args, **kwargs):
        context = patch.object(*args, **kwargs)
        self.addCleanup(context.stop)
        return context.start()

    def test_empty_and_unavailable(self):
        self.assertEqual(winocr.recognize([]), [])
        winocr._command.return_value = None
        self.assertEqual(winocr.recognize([b"1", b"2"]), [None, None])
        self.run.assert_not_called()

    def test_protocol(self):
        word = "测试\r\ntext"
        self.run.return_value = finished(b"+" + base64.b64encode(word.encode()) + b"\r\n-\r\n+\r\n")
        self.assertEqual(winocr.recognize([b"1", b"2", b""]), [word, None, ""])
        options = self.run.call_args.kwargs
        self.assertEqual(options["input"], b"MQ==\nMg==\n\n")
        self.assertEqual(options["stdout"], subprocess.PIPE)
        self.assertEqual(options["stderr"], subprocess.DEVNULL)
        self.assertEqual(options["creationflags"], 0x08000000)
        self.assertGreater(options["timeout"], 0)
        self.assertTrue(options["close_fds"])
        self.assertFalse(options.get("shell"))

    def test_bad_response(self):
        for output in (b"+\n", b"+\n+\n+\n", b"+\n+", b"+!\n+/w==\n"):
            self.run.return_value = finished(output)
            self.assertEqual(winocr.recognize([b"x", b"y"]), [None, None])

    def test_helper_failure(self):
        for failure in (FileNotFoundError(), subprocess.TimeoutExpired("mock", 1), finished(b"+\n", 2)):
            self.run.side_effect = [failure]
            self.assertEqual(winocr.recognize([b"x"] * 17), [None] * 17)

    def test_batch_size_and_order(self):
        self.run.side_effect = [finished(b"+\n" * 16), finished(b"-\n")]
        self.assertEqual(winocr.recognize([b"a"] * 17), [""] * 16 + [None])
        self.run.side_effect = [finished(b"-\n+\n"), finished(b"+\n"), finished(b"-\n")]
        with patch.object(winocr, "_MAX_BYTES", 3):
            self.assertEqual(winocr.recognize([b"a", b"bb", b"cccc", b"d"]), [None, "", "", None])


class CommandTests(unittest.TestCase):
    def test_windows_command(self):
        with patch.dict(os.environ, SystemRoot="X:\\Windows"), patch.object(os, "name", "nt"):
            # Avoid dispatch to a native WindowsPath on a non-Windows test host.
            with patch.object(winocr, "Path") as path:
                path.return_value.resolve.return_value.with_name.return_value = "ocr.ps1"
                command = winocr._command()
        self.assertEqual(command, [r"X:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                                   "-NoLogo", "-NoProfile", "-NonInteractive", "-File", "ocr.ps1"])

    def test_no_path_fallback(self):
        with patch.object(os, "name", "nt"):
            for value in ("", "relative", r"\\server\share"):
                with patch.dict(os.environ, SystemRoot=value):
                    self.assertIsNone(winocr._command())


if __name__ == "__main__":
    unittest.main()
