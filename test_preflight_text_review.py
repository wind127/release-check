"""Replay eleven synthetic file-version findings. No external tools or Git data."""
from collections import Counter
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent
SCRIPTS = ROOT / 'skills/github-preflight/scripts'
sys.path.insert(0, str(SCRIPTS))
from core_gate import CoreGate
from rules import scan_text
import text_review


NOTICE = 'docs/third-party/lib.txt'
CREDIT = 'author' + chr(64) + 'fixture.tld'
LICENSE = ('Copyright (c) 2002 Demo Name <' + CREDIT + '>\n\n'
           'Permission to use, copy, modify and distribute this software is granted.\n')


def fixtures():
    fake = 'fixture-something'
    auth = "assert.equal(req.headers.authorization, 'Bear" + "er " + fake + "')"
    mock = '\n'.join(['const server = http.createServer((req, res) => {', auth, '})',
                       "server.listen(0, '127.0.0.1')", "await input.fill('" + fake + "')",
                       "assert.ok(!contents.includes('" + fake + "'))"])
    field = 'const sec' + "ret = reset ? '' : input.trim() || (same ? undefined : '')"
    host = 'http://' + '192.' + '168.0.1'
    example = 'https://' + 'user:' + 'secret' + chr(64) + 'example.org'
    reject = '\n'.join(['for (const url of [', "  '" + host + "',", "  '" + example + "',",
                        '])', '  assert.throws(() => endpointFor(url), /HTTPS/)'])
    extended = reject + "\n\nawait assert.rejects(lookup('" + host + "'), /HTTPS/)"
    serialized = json.dumps({'snippet': 'import pytest\n' + chr(64) + 'pytest.mark.parametrize("n", [9])'})
    font = "const folder = process.env.WINDIR || '" + 'C' + ':' + "/Windows'"
    path = "$oldVersion = '" + 'Z' + ':' + r"\fixture\App.exe'" + "\nAssert-SampleFailure { & $setup }"
    settings = ('const tok' + "en = 'fictional-secret'\nawait save({ key: token })\n"
                'assert.doesNotMatch(output, /fictional-secret/)')
    return [('scripts/smoke.cjs', mock), ('src/options.tsx', field),
            ('tests/network.test.ts', reject), ('tests/network.test.ts', extended),
            (NOTICE, LICENSE), ('samples.json', serialized), ('scripts/font.cjs', font),
            ('tests/install.ps1', path), ('tests/storage.test.ts', settings)]


class TextReviewTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / 'scripts').mkdir()
        (self.root / 'engine').mkdir()
        (self.root / 'local.json').write_text('{}', encoding='utf-8')
        for name in ('text_review.py', 'benign_syntax.py', 'core_gate.py', 'fixture_review.py', 'script_review.py'):
            shutil.copyfile(SCRIPTS / name, self.root / 'scripts' / name)
        shutil.copyfile(ROOT / 'rules.py', self.root / 'engine/rules.py')
        self.store = self.root / 'text-reviews.json'
        leaks = patch('checks.run_gitleaks', return_value=[])
        self.leaks = leaks.start()
        self.addCleanup(leaks.stop)

    def gate(self, slug='demo/widget', confirmations=()):
        gate = CoreGate({}, set(), self.root)
        gate.bind(self.root, slug, confirmations=confirmations)
        return gate

    def inspect(self, entries, **options):
        gate = self.gate(**options)
        for name, text in entries:
            gate.file(name, text.encode())
        return gate.finish()

    def tickets(self, entries):
        report = self.inspect(entries)
        self.assertEqual(report['result'], 'REVIEW')
        self.assertNotIn(CREDIT, json.dumps(report))
        self.assertFalse(self.store.exists())
        for item in report['issues']:
            self.assertTrue(item['reviewable'] and item['object'] and item['line'])
        return [i['reason'] + ':' + i['id'] for i in report['issues']]

    def test_eleven_original_categories_and_explicit_review(self):
        entries = fixtures()
        raw = Counter(code for _, text in entries
                      for code in {c for c, _ in scan_text(text)} if code != 'example')
        self.assertEqual(raw, {'auth_header': 1, 'secret_value': 2, 'private_ip': 2,
                               'credential_url': 2, 'email': 2, 'local_path': 2})
        for index in (1, 5, 6):
            self.assertEqual(self.inspect([entries[index]])['result'], 'PASS')
        checked = self.tickets(entries)
        self.assertEqual({ticket.partition(':')[0] for ticket in checked},
                         {'rejection-case', 'mock-authorization', 'mock-install',
                          'synthetic-secret', 'upstream-notice'})
        self.assertEqual(self.inspect(entries, confirmations=checked)['result'], 'PASS')
        self.assertEqual(self.inspect(entries)['result'], 'PASS')
        saved = self.store.read_text('utf-8')
        for value in (CREDIT, NOTICE, 'demo/widget', 'fixture-something'):
            self.assertNotIn(value, saved)

    def test_context_and_repository_boundaries(self):
        entries = [(NOTICE, LICENSE)]
        self.inspect(entries, confirmations=self.tickets(entries))
        self.assertEqual(self.inspect([(NOTICE, LICENSE + '\nUnrelated heading')])['result'], 'PASS')
        self.assertNotEqual(self.inspect(entries, slug='demo/other')['result'], 'PASS')
        for name, text in [('docs/third-party/other.txt', LICENSE),
                           (NOTICE, LICENSE.replace('2002', '2020')),
                           (NOTICE, LICENSE.replace('author', 'other')),
                           (NOTICE, LICENSE.replace('Permission', 'No permission'))]:
            self.assertNotEqual(self.inspect([(name, text)])['result'], 'PASS')
        private = 'private' + chr(64) + 'fixture.tld'
        for text in (LICENSE + '\n\n' + private, LICENSE.replace('>', '> ' + private)):
            self.assertEqual(self.inspect([(NOTICE, text)])['result'], 'BLOCK')

    def test_ticket_requires_exact_blob_reason_scope_and_complete_batch(self):
        entries = [(NOTICE, LICENSE)]
        checked = self.tickets(entries)
        wrong_reason = ['mock-install:' + checked[0].partition(':')[2]]
        for inputs, slug, approvals in (
                (entries, 'demo/other', checked),
                (entries, 'demo/widget', wrong_reason),
                ([(NOTICE, LICENSE + '\nNew title')], 'demo/widget', checked),
                (entries + [('licenses/other.txt', LICENSE)], 'demo/widget', checked)):
            report = self.inspect(inputs, slug=slug, confirmations=approvals)
            self.assertEqual(report['result'], 'BLOCK')
            self.assertFalse(self.store.exists())

    def test_repeated_context_requires_per_occurrence_evidence(self):
        section = '\n\n' + LICENSE + '\n\n'
        entries = [(NOTICE, section * 2)]
        first = self.inspect(entries)
        lines = first['issues'][0]['lines']
        self.assertEqual(lines, [3, 3 + section.count('\n')])
        self.inspect(entries, confirmations=self.tickets(entries))
        report = self.inspect([(NOTICE, section * 3)])
        self.assertEqual(report['result'], 'REVIEW')
        self.assertEqual(report['issues'][0]['lines'], [3 + 2 * section.count('\n')])

    def test_blocking_evidence_cannot_be_recorded(self):
        confirmations = self.tickets([(NOTICE, LICENSE)])
        for code in ('gitleaks:hit', 'gitleaks:error', 'identity', 'service_token'):
            gate = self.gate(confirmations=confirmations)
            gate.file(NOTICE, LICENSE.encode())
            if code == 'identity':
                gate.metadata('tag', ('tagger Demo <' + CREDIT + '> 10 +0000\n').encode())
            elif code == 'service_token':
                gate.file('tests/sample.ts', b'gh' + b'p_' + b'Z' * 36)
            else:
                gate.external([code])
            self.assertEqual(gate.finish()['result'], 'BLOCK')
            self.assertFalse(self.store.exists())

    def test_malformed_store_does_not_grant_approval(self):
        self.store.write_text('{', encoding='utf-8')
        try:
            report = self.inspect([(NOTICE, LICENSE)])
        except ValueError:
            return
        self.assertNotEqual(report['result'], 'PASS')

    def test_concurrent_updates_preserve_newer_decision_and_release_lock(self):
        slug = 'demo/widget'
        first, second = {'a' * 64}, {'b' * 64}
        text_review.record(self.root, slug, set(), first)
        with self.assertRaises(ValueError):
            text_review.record(self.root, slug, set(), second)
        self.assertEqual(text_review.policy_rows(self.root, slug), first)
        text_review.record(self.root, slug, first, second)
        self.assertEqual(text_review.policy_rows(self.root, slug), first | second)

    def test_existing_lock_belongs_to_another_writer(self):
        lock = self.root / '.preflight-text.lock'
        lock.write_bytes(b'other writer')
        with self.assertRaises(FileExistsError):
            text_review.record(self.root, 'demo/widget', set(), {'a' * 64})
        self.assertEqual(lock.read_bytes(), b'other writer')
        self.assertFalse(self.store.exists())


if __name__ == '__main__':
    unittest.main()
