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
        args = SimpleNamespace(repo='example/demo', mode='public', apply=True, reviewed='a')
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
