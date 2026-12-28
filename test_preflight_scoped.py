"""Synthetic source tests for both review modes. No repository or workstation state."""
from pathlib import Path
import json
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent
SCRIPTS = ROOT / 'skills/github-preflight/scripts'
sys.path.insert(0, str(SCRIPTS))
from core_gate import CoreGate
import scanner
import script_review
import text_review


def harness(body):
    return '\n'.join(["import test from 'node:test'", "import assert from 'node:assert'",
        "test('example', () => {", "const api = createServer().listen(0, '127.0.0.1')",
        body, "assert.ok(api)", "})"])


class ScopedTest(unittest.TestCase):
    name = 'tests/client.test.ts'
    slug = 'example/widget'

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        (self.root / 'local.json').write_text('{}')
        (self.root / 'scripts').mkdir()
        (self.root / 'engine').mkdir()
        shutil.copyfile(ROOT / 'rules.py', self.root / 'engine/rules.py')
        for file in ('text_review', 'script_review', 'fixture_review', 'core_gate', 'benign_syntax'):
            shutil.copyfile(SCRIPTS / (file + '.py'), self.root / 'scripts' / (file + '.py'))
        self.store = self.root / text_review.STORE
        self.number = 0
        self.sample = "const row = { session" + "Id: 'alpha-5' };"
        self.body = harness(self.sample)

    def gate(self, deep=False, slug=None, confirmations=()):
        self.number += 1
        scratch = self.root / str(self.number)
        scratch.mkdir()
        if deep:
            with patch('scanner.PrivacyRules') as privacy:
                privacy.return_value.check.return_value = []
                gate = scanner.Gate({}, set(), scratch)
            gate.bind_reviews(self.root, slug or self.slug, confirmations)
        else:
            gate = CoreGate({}, set(), scratch)
            gate.bind(self.root, slug or self.slug, confirmations)
        return gate

    def report(self, gate, body=None, name=None):
        gate.file(name or self.name, (body or self.body).encode())
        return gate.finish()

    def ticket(self, report):
        self.assertEqual(report['result'], 'REVIEW')
        row, = report['issues']
        self.assertTrue(row['reviewable'])
        return [row['reason'] + ':' + row['id']]

    def test_review_in_both_directions(self):
        for deep in (True, False):
            with self.subTest(deep=deep):
                check = self.ticket(self.report(self.gate(deep)))
                g = self.gate(deep, confirmations=check)
                r = self.report(g)
                if deep:
                    self.assertFalse(self.store.exists())
                    g.confirm_text(r)
                self.assertEqual(r['result'], 'PASS')
                self.assertEqual(self.report(self.gate(not deep))['result'], 'PASS')
                self.assertEqual(self.report(self.gate(slug='example/second'))['result'], 'REVIEW')
                self.assertEqual(self.report(self.gate(), name='tests/copy.test.ts')['result'], 'REVIEW')
                self.assertEqual(self.report(self.gate(), body=self.body + '\n// revised')['result'], 'REVIEW')
                self.assertNotIn('alpha-5', self.store.read_text())
                self.store.unlink()

    def test_mixed_assignments_fail_closed(self):
        for field in ('password', 'token', 'pwd', 'access_key'):
            for label in (field, '"' + field + '"'):
                line = self.sample.replace(' };', ', ' + label + ': "unapproved-string-99" };')
                self.assertEqual(self.report(self.gate(), harness(line))['result'], 'BLOCK')
        self.assertEqual(self.report(self.gate(), name='src/client.ts')['result'], 'BLOCK')
        self.assertEqual(self.report(self.gate(), self.body.replace('127.0.0.1', 'remote'))['result'], 'BLOCK')
        self.assertFalse(self.store.exists())

    def test_same_line_headers_and_cookies(self):
        key = 'mock' + '-token'
        field = 'cookie'
        credentials = "assert.equal(response.authorization, 'Bear" + "er " + key + "');"
        cookie = "const headers = { " + field + ": 'sid=x' };"
        for code, line, extra in [
                ('auth_header', credentials, 'authorization: "Bas' + 'ic "'),
                ('cookie', cookie, 'Cookie: "session' + '=more-data"'),
                ('cookie', cookie, '"cookie": "session' + '=more-data"')]:
            for changed in (False, True):
                item = line + (extra if changed else '')
                body = harness(item + "\nassert.ok('" + key + "')")
                lines = body.splitlines()
                reason = script_review.reason(self.name, lines, lines.index(item), code, body)
                self.assertEqual(reason, None if changed else 'loopback-test')

    def test_duplicate_detectors_share_display_only(self):
        def scan(confirm=()):
            g = self.gate(True, confirmations=confirm)
            g.privacy.check.side_effect = lambda text, path='': (
                ['guard-secret'] if self.sample in text else [])
            return g, self.report(g)

        g, report = scan()
        ticket = self.ticket(report)
        self.assertEqual(set(report['issues'][0]['codes']), {'secret_value', 'guard-secret'})
        self.assertEqual(self.report(self.gate(confirmations=ticket))['result'], 'BLOCK')
        self.assertFalse(self.store.exists())
        g, report = scan(ticket)
        g.confirm_text(report)
        self.assertEqual(len(text_review.policy_rows(self.root, self.slug)), 2)
        self.assertEqual(scan()[1]['result'], 'PASS')
        self.assertEqual(self.report(self.gate())['result'], 'PASS')
        g = self.gate(True)
        g.file(self.name, self.body.encode(), artifact=True)
        self.assertEqual(g.finish()['result'], 'BLOCK')

    def test_other_issues_never_authorize_a_partial_review(self):
        ticket = self.ticket(self.report(self.gate(True)))
        for other in ('gitleaks:hit', 'gitleaks:error', 'identity-author', 'limited', 'media_partial'):
            g = self.gate(True, confirmations=ticket)
            g.add(other)
            result = self.report(g)
            with self.assertRaises(ValueError):
                g.confirm_text(result)
            self.assertFalse(self.store.exists())
        with self.assertRaises(ValueError):
            self.gate(confirmations=ticket * 2)

    def test_policy_and_absent_context(self):
        ticket = self.ticket(self.report(self.gate()))
        self.assertEqual(self.report(self.gate(confirmations=ticket))['result'], 'PASS')
        for module in ('script_review', 'fixture_review'):
            path = self.root / 'scripts' / (module + '.py')
            path.write_text('# new policy')
            self.assertEqual(self.report(self.gate())['result'], 'REVIEW')
            shutil.copyfile(SCRIPTS / path.name, path)
        self.assertEqual(len(json.loads(self.store.read_bytes())['repositories']), 1)


if __name__ == '__main__':
    unittest.main()
