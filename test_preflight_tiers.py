"""Exercise the public gate with synthetic byte streams. Never execute a fixture."""
import io
import json
import unittest
from unittest.mock import patch
import zipfile

import test_preflight_gate as setup
from test_preflight_media import png
from test_preflight_pe import make_pe, packed_file

import publish


def zipped(name, raw):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as file:
        file.writestr(name, raw)
    return buf.getvalue()


class TierTests(unittest.TestCase):
    def setUp(self):
        self.context = setup.GateTests()
        self.addCleanup(self.context.doCleanups)
        self.context.setUp()
        self.email = 'person' + chr(64) + 'unit-fixture.zz'
        self.home = 'C' + ':' + '/Users/' + '私人用户/Documents/code.pdb'

    def check(self, name, raw, expected):
        gate = self.context.gate()
        gate.file(name, raw, artifact=True)
        report = gate.finish()
        self.assertEqual(report['result'], expected, report)
        self.assertNotIn(self.email, json.dumps(report))
        self.assertNotIn(self.home, json.dumps(report, ensure_ascii=False))
        if expected != 'PASS':
            self.assertFalse(any(i['reviewable'] for i in report['issues']))
            self.assertGreater(report['levels'][expected], 0)
        return report

    def test_zip_time_field_cannot_disguise_a_contact(self):
        from struct import pack
        for data, expected in ((pack('<BI', 1, 1700000000), 'PASS'), (self.email.encode(), 'BLOCK')):
            output = io.BytesIO()
            info = zipfile.ZipInfo('plain.txt')
            info.extra = pack('<HH', 0x5455, len(data)) + data
            with zipfile.ZipFile(output, 'w') as z:
                z.writestr(info, b'ok')
            self.check('data.zip', output.getvalue(), expected)

    def test_graphics(self):
        self.check('ok.svg', b'<svg><circle r="3"/></svg>', 'PASS')
        self.check('image.png', png(bytes(18)), 'PASS')
        self.check('complex.svg', b'<svg><script/></svg>', 'REVIEW')
        self.check('complex.svg', ('<svg><text>' + self.email + '</text></svg>').encode(), 'BLOCK')
        self.check('bundle.zip', zipped('ok.svg', b'<svg><circle r="3"/></svg>'), 'PASS')

    def test_pe_privacy_overrides_review_and_uses_tool_input(self):
        self.check('clean.exe', make_pe(b'hello'), 'PASS')
        self.check('truncated.exe', b'MZ' + bytes(80), 'REVIEW')
        self.check('unknown.exe', make_pe(overlay=b'opaque payload'), 'REVIEW')
        for item in (self.email, self.home, 'gh' + 'p_' + 'Z' * 36):
            for encoding in ('utf8', 'utf-16-le'):
                body = make_pe(b'\x01' + item.encode(encoding), overlay=b'opaque payload')
                report = self.check('a.bin', body, 'BLOCK')
                self.assertGreater(report['levels']['REVIEW'], 0)
        gate = self.context.gate()
        gate.file('demo.exe', make_pe(self.email.encode('utf-16-le')), artifact=True)
        with patch('checks.run_gitleaks', return_value=['gitleaks:hit']) as tools:
            report = gate.finish()
            self.assertIn('gitleaks:hit', [i['code'] for i in report['issues']])
            self.assertEqual(tools.call_args[0][2], 'dir')
            self.assertTrue(any(self.email.encode() in f.read_bytes() for f in gate.expanded.iterdir()))

    def test_nested_executable_and_package(self):
        body = self.email.encode()
        self.check('files.zip', zipped('bin/app.exe', make_pe(body)), 'BLOCK')
        self.check('release.exe', make_pe(overlay=zipped('nested.txt', body)), 'BLOCK')
        self.check('installer.exe', make_pe(overlay=packed_file(body)), 'BLOCK')
        self.check('installer.exe', make_pe(overlay=packed_file(b'opaque', b'z')), 'REVIEW')
        self.check('demo.exe', make_pe(overlay=zipped('ok.txt', b'fine')), 'PASS')
        tree = make_pe()
        for _ in range(5):
            tree = make_pe(overlay=tree)
        self.check('deep.exe', tree, 'BLOCK')

    def test_build_evidence_does_not_override_findings(self):
        from hashlib import sha256
        source = 'd' * 40
        for body, state in [(make_pe(), 'PASS'), (make_pe(self.email.encode()), 'BLOCK')]:
            for evidence in ('absent', 'exact', 'different-commit', 'different-bytes'):
                gate = self.context.gate()
                payload = zipped('app.exe', body)
                gate.file('portable.zip', payload, artifact=True)
                receipt = self.context.root / 'build.json'
                receipt.write_text(json.dumps({
                    'commit': 'a' * 40 if evidence == 'different-commit' else source,
                    'sha256': [sha256(payload if evidence != 'different-bytes' else body).hexdigest()]
                }), encoding='utf8')
                gate.build_source(source, None if evidence == 'absent' else receipt)
                report = gate.finish()
                expected = 'BLOCK' if state == 'BLOCK' or evidence.startswith('different') else (
                    'REVIEW' if evidence == 'absent' else state)
                self.assertEqual(report['result'], expected)

    def test_binary_fragments_are_also_checked(self):
        self.check('data.bin', b'\0\xff\0' + self.email.encode('utf-16-le'), 'BLOCK')
        self.check('other.bin', b'\x01\0\x03\0', 'REVIEW')

    def test_unknown_codes_fail_closed(self):
        gate = self.context.gate()
        gate.add('svg')
        gate.add('unexpected')
        self.assertEqual(gate.finish()['result'], 'BLOCK')

    def test_review_never_publishes(self):
        from types import SimpleNamespace
        args = SimpleNamespace(repo='example/demo', mode='public', apply=True, reviewed='same', deep=True)
        report = {'result': 'REVIEW', 'scope': 'same'}
        with patch.object(publish, 'baseline', return_value=b'{}'), \
                patch.object(publish, 'run', return_value=report), \
                patch.object(publish, 'capture') as send, patch('builtins.print'):
            self.assertNotEqual(publish.prepare(self.context.repo, args, self.context.root), 0)
            send.assert_not_called()


if __name__ == '__main__':
    unittest.main()
