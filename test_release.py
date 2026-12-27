"""End-to-end checks using synthetic in-memory files and the real report template."""
from collections import Counter
from unittest import TestCase
from unittest.mock import patch

from check import build_report, render, status
from demo import examples
from test_audit_edges import _Input


class ReleaseTests(TestCase):
    def test_nested_demo_and_anonymous_normal_scan(self):
        inputs = [_Input(name, data) for name, data in examples()]
        report = build_report(inputs, ocr=False)
        self.assertEqual(status(report), 1)
        self.assertEqual(report['levels'], {'review': 1})
        row, = report['groups']
        self.assertEqual((row['code'], row['lines']), ('local_path', [2]))
        self.assertEqual(row['locations'], [('P01', '#1 ZIP › #1 TOML')])
        page = render(report)
        self.assertNotIn('DemoWorkspace', page)
        self.assertNotIn('before.zip', page)
        self.assertNotIn('settings.toml', page)
        self.assertNotIn('@@REPORT@@', page)
        self.assertIn("connect-src 'none'", page)

    def test_exit_priority(self):
        for keys, expected in [([],0), (['note'],0), (['review'],1),
                               (['review','gap'],3), (['review','gap','stop'],2)]:
            self.assertEqual(status({'levels': Counter(keys)}), expected)

    def test_html_payload_cannot_close_data_element(self):
        html = render({'title': '</script><script>privateExample()</script>'})
        self.assertNotIn('<script>privateExample()', html)
        self.assertIn(r'\u003c/script\u003e', html)

    def test_no_network_when_scanning(self):
        with patch('socket.socket', side_effect=AssertionError('unexpected network call')) as sock:
            report = build_report([_Input(name, data) for name, data in examples()])
            self.assertEqual(status(report), 1)
            sock.assert_not_called()
