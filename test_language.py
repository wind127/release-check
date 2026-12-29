import contextlib
import io
import unittest
from collections import Counter
from pathlib import Path
from unittest.mock import patch

import check


class LanguageTests(unittest.TestCase):
    def test_english_guidance_keeps_exit_status(self):
        cases = [
            ([], 0, 'No risks detected'),
            (['review'], 1, 'Review the flagged'),
            (['stop', 'gap'], 2, 'Pause sharing'),
            (['gap', 'review'], 3, 'not fully checked'),
        ]
        for levels, code, text in cases:
            with self.subTest(levels=levels):
                out = io.StringIO()
                report = {'packages': [{}], 'levels': Counter(levels)}
                with patch('sys.argv', ['check.py', 'example.txt']), \
                     patch.object(check, 'build_report', return_value=report), \
                     patch.object(check, 'new_folder', return_value=Path('.')), \
                     patch.object(check, 'save', return_value=check.BASE / 'example.html'), \
                     contextlib.redirect_stdout(out):
                    self.assertEqual(check.main(), code)
                self.assertIn(text, out.getvalue())
                self.assertIn('已读入', out.getvalue())

    def test_json_summary_omits_paths_and_keeps_status(self):
        import json
        out = io.StringIO()
        report = {'packages': [{'name': 'private.txt'}], 'levels': Counter(['gap', 'review'])}
        with (patch('sys.argv', ['check.py', '--json', 'private.txt']),
              patch.object(check, 'build_report', return_value=report),
              patch.object(check, 'new_folder', return_value=Path('.')),
              patch.object(check, 'save', return_value=check.BASE / 'reports/demo/report.html'),
              contextlib.redirect_stdout(out)):
            self.assertEqual(check.main(), 3)
        self.assertEqual(json.loads(out.getvalue()), {
            'inputs': 1, 'stop': 0, 'review': 1, 'gap': 1, 'exit_code': 3,
            'report': 'reports/demo/report.html',
        })

    def test_invalid_arguments(self):
        err = io.StringIO()
        with patch('sys.argv', ['check.py']), contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as exc:
                check.main()
        self.assertEqual(exc.exception.code, 4)
        self.assertIn('Invalid arguments', err.getvalue())
