"""No live credentials, accounts, releases or uploads in this test suite."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent / 'skills/github-preflight/scripts'))
import publish
import preflight
import scanner


class GateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for what, value in [('scanner.PrivacyRules', None), ('checks.run_gitleaks', []),
                            ('checks.check_snapshot', [])]:
            m = patch(what)
            stub = m.start()
            self.addCleanup(m.stop)
            if value is None:
                stub.return_value.check.return_value = []
            else:
                stub.return_value = value
        self.repo = SimpleNamespace(refs=lambda: {'refs/heads/main': 'a' * 40},
                                    root=self.root, snapshot=lambda ref: [],
                                    history_many=lambda tips: [])
        self.next = 0

    def gate(self):
        self.next += 1
        folder = self.root / str(self.next)
        folder.mkdir()
        return scanner.Gate({}, set(), folder)

    def test_remote_names_and_distinct_snapshots(self):
        gate = self.gate()
        used = []
        self.repo.snapshot = lambda ref: used.append(ref) or []
        preflight.expose(self.repo, gate, {'refs/tags/also': 'a' * 40, 'refs/heads/old': 'b' * 40})
        self.assertEqual(gate.counts['ref'], 3)
        self.assertEqual(set(used), {'a' * 40, 'b' * 40})

    def test_default_checks_binary_scope_without_loading_deep_tools(self):
        def check(gate):
            gate.file('clip.gif', b'GIF89a\0')
            gate.file('clip.mp4', bytes(4) + b'ftypisom')
            preflight.artifact(gate, asset)

        asset = self.root / 'app.exe'
        with patch('preflight.configuration', return_value=({}, set())), \
                patch.dict(sys.modules, scanner=None, media_gate=None, media_store=None, pe_review=None):
            asset.write_bytes(b'MZ' + bytes(8))
            report = preflight.run(self.repo, check)
            self.assertEqual(report['result'], 'PASS')
            self.assertEqual(report['notes']['binary-content-not-inspected'], 3)
            asset.write_bytes(b'MZ' + bytes(9))
            self.assertNotEqual(report['scope'], preflight.run(self.repo, check)['scope'])

    def test_core_checks_text_regardless_of_suffix_and_rejects_unsafe_identity(self):
        address = 'sample' + chr(64) + 'unit-fixture.zz'
        identity = ('tagger Demo <' + address + '> 10 +0000\n').encode()
        inputs = [(address.encode(codec), 'email') for codec in ('utf8', 'utf-16-le', 'utf-16-be')]
        inputs.extend([(address.encode() + b'\0', 'email'),
                       (b'gh' + b'p_' + b'Z' * 36, 'service_token')])
        with patch('preflight.configuration', return_value=({}, set())):
            for raw, expected in inputs:
                report = preflight.run(self.repo, lambda g: g.file('demo.mp4', raw))
                self.assertEqual(report['result'], 'BLOCK')
                self.assertIn(expected, [i['code'] for i in report['issues']])
                self.assertNotIn(address, json.dumps(report))
            report = preflight.run(self.repo, lambda g: g.metadata('tag', identity))
            self.assertIn('identity-tagger', [i['code'] for i in report['issues']])

    def test_checksum_siblings_and_pointer(self):
        for valid in (True, False):
            gate = self.gate()
            body = b'hello\n'
            expected = hashlib.sha256(body).hexdigest() if valid else '0' * 64
            gate.file('asset.txt', body, artifact=True)
            gate.file('SHA256SUMS', (expected + '  asset.txt\n').encode(), artifact=True)
            result = gate.finish()
            self.assertEqual(result['result'], 'PASS' if valid else 'BLOCK')
            self.assertTrue(all(not issue['reviewable'] for issue in result['issues']))
        gate = self.gate()
        gate.file('image', b'version https://git-lfs.github.com/spec/v1\n')
        self.assertEqual(gate.finish()['result'], 'BLOCK')

    def test_review_cannot_be_reused_after_change(self):
        body = ('E' + ':' + '/Workspace/SampleProject/internal').encode()
        gate = self.gate()
        gate.file('demo.txt', body)
        issues = gate.finish()['issues']
        self.assertTrue(issues)
        later = self.gate()
        later.reviewed = {x['id'] for x in issues}
        later.file('demo.txt', body + b'2')
        self.assertEqual(later.finish()['result'], 'BLOCK')

    def test_apply_needs_exact_passing_input(self):
        args = SimpleNamespace(repo='example/demo', mode='public', apply=True, reviewed='a', deep=False)
        for status, token, expected in [('BLOCK', 'a', 0), ('PASS', 'b', 0), ('PASS', 'a', 1)]:
            with patch.object(publish, 'baseline', return_value=b'{}'), \
                    patch.object(publish, 'run', return_value={'result': status, 'scope': token}), \
                    patch.object(publish, 'capture') as send, \
                    patch.object(publish, 'api', return_value={'visibility': 'public'}), \
                    patch('builtins.print'):
                if token != args.reviewed:
                    with self.assertRaises(ValueError):
                        publish.prepare(self.repo, args, self.root)
                else:
                    publish.prepare(self.repo, args, self.root)
                self.assertEqual(send.call_count, expected)


if __name__ == '__main__':
    unittest.main()
