"""Public history reuse with real Git graphs, no real GitHub API or credentials."""
from functools import partial
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import test_preflight_scope as fixtures

sys.path.insert(0, str(Path(__file__).resolve().parent / 'skills/github-preflight/scripts'))
import preflight
import public_history as history
import text_review


class AdvertisementTests(unittest.TestCase):
    def test_exact_head_and_branch_required(self):
        def packet(body):
            return b'%04x' % (len(body) + 4) + body

        preamble = b'001e# service=git-upload-pack\n0000'
        first = b'b' * 40
        start = preamble + packet(first + b' HEAD\0symref=HEAD:refs/heads/main\n')
        main = packet(first + b' refs/heads/main\n')
        full = start + main + b'0000'
        self.assertEqual(history._head(full)[1], first.decode())
        for broken in [full[:-2], start + b'0000', start + main + main + b'0000',
                       start + main.replace(first, b'c' * 40) + b'0000']:
            with self.assertRaises(ValueError):
                history._head(broken)


class PublicHistoryTests(unittest.TestCase):
    def stub(self, name, value):
        p = patch(name, return_value=value) if value is not None else patch(name)
        self.addCleanup(p.stop)
        return p.start()

    def setUp(self):
        self.git = fixtures.GitScopeTests()
        self.addCleanup(self.git.doCleanups)
        self.git.setUp()
        self.url = 'https://github.com/example/demo.git'
        self.git.git('remote', 'add', 'origin', self.url)
        self.head = self.git.commit('ok.txt', b'hello')
        self.repo = preflight.Git(self.git.root)
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.install = Path(work.name).resolve()
        for name in ('engine/audit.py', 'engine/rules.py', 'scripts/preflight.py', 'scripts/core_gate.py',
                     'scripts/git_scope.py', 'scripts/public_history.py', 'scripts/checks.py',
                     'scripts/text_review.py', 'scripts/benign_syntax.py',
                     'scripts/fixture_review.py', 'scripts/script_review.py',
                     'rulesets/guard.py', 'local.json'):
            path = self.install / name
            path.parent.mkdir(exist_ok=True)
            path.write_text('{}', encoding='utf8')
        self.config = self.install / 'local.json'
        self.config.write_text(json.dumps({'tools': {'gitleaks': {'sha256': 'a' * 64}}}))
        root = patch.object(history, 'ROOT', self.install)
        root.start()
        self.addCleanup(root.stop)
        self.stub('preflight.configuration', ({}, set()))
        self.stub('scanner.configuration', ({}, set()))
        self.stub('scanner.PrivacyRules', None).return_value.check.return_value = []
        self.leaks = self.stub('checks.run_gitleaks', [])
        self.stub('checks.check_snapshot', [])
        self.head_api = self.stub('public_history.public_head', (123, self.head))
        self.notes = self.install / 'notes.txt'
        self.notes.write_bytes(b'Normal notes')
        self.cache = self.install / history.STORE

    def enroll(self, *, core=False):
        return history.enroll(self.repo, 'example/demo', partial(preflight.run, deep=not core),
                              preflight.scan_history, core=core)

    def release(self, assets=(), allow=True, *, deep=True):
        return preflight.run(self.repo, lambda gate: preflight.release(
            self.repo, gate, 'v1', self.notes, assets, None, allow_history=allow), deep=deep)

    def test_core_and_deep_baselines_are_separate(self):
        self.assertEqual(self.enroll(core=True)['result'], 'PASS')
        self.assertIsNone(history.reusable(self.repo, self.head))
        self.assertEqual(self.enroll()['counts']['commit'], 1)
        self.assertEqual(history.reusable(self.repo, self.head), self.head)
        text_review.record(self.install, 'example/other', set(), {'a' * 64})
        self.assertEqual(history.reusable(self.repo, self.head), self.head)
        (self.install / 'visual-reviews.json').write_text('{}')
        self.assertIsNone(history.reusable(self.repo, self.head))
        self.assertEqual(history.reusable(self.repo, self.head, core=True), self.head)
        (self.install / 'engine/rules.py').write_text('changed')
        self.assertIsNone(history.reusable(self.repo, self.head, core=True))

    def test_core_policy_uses_only_relevant_configuration(self):
        original = history.policy('example/demo', core=True)
        cfg = json.loads(self.config.read_bytes())
        cfg['reviewed'] = ['a' * 64]
        cfg['tools']['lychee'] = {'sha256': 'c' * 64}
        self.config.write_text(json.dumps(cfg))
        self.assertEqual(history.policy('example/demo', core=True), original)
        for name in ('scripts/benign_syntax.py', 'scripts/text_review.py'):
            path = self.install / name
            path.write_text('updated')
            self.assertNotEqual(history.policy('example/demo', core=True), original)
            path.write_text('{}')
        cfg['tools']['gitleaks']['sha256'] = 'b' * 64
        self.config.write_text(json.dumps(cfg))
        self.assertNotEqual(history.policy('example/demo', core=True), original)

    def test_review_additions_reuse_history_but_revocation_rescans(self):
        text_review.record(self.install, 'example/demo', set(), {'a' * 64})
        self.assertEqual(self.enroll(core=True)['counts']['commit'], 1)
        text_review.record(self.install, 'example/demo', {'a' * 64}, {'b' * 64})
        self.assertEqual(history.reusable(self.repo, self.head, core=True), self.head)
        store = self.install / text_review.STORE
        store.rename(self.install / 'revoked.json')
        text_review.record(self.install, 'example/demo', set(), {'b' * 64})
        self.assertIsNone(history.reusable(self.repo, self.head, core=True))
        self.assertEqual(self.enroll(core=True)['counts']['commit'], 1)
        store.rename(self.install / 'removed.json')
        self.assertIsNone(history.reusable(self.repo, self.head, core=True))

    def test_changed_or_invalid_review_evidence_does_not_authorize_reuse(self):
        text_review.record(self.install, 'example/demo', set(), {'a' * 64})
        self.enroll(core=True)
        original = self.cache.read_bytes()
        rows = json.loads(original)
        rows[history._key('example/demo', True)]['reviews'] = []
        self.cache.write_text(json.dumps(rows))
        self.assertIsNone(history.reusable(self.repo, self.head, core=True))
        self.cache.write_bytes(original)
        store = self.install / text_review.STORE
        saved = store.read_bytes()
        store.write_text('{}')
        self.assertIsNone(history.reusable(self.repo, self.head, core=True))
        store.write_bytes(saved)

        def change_during_scan(repo, check):
            result = preflight.run(repo, check)
            store.rename(self.install / 'revoked.json')
            return result

        with self.assertRaises(ValueError):
            history.enroll(self.repo, 'example/demo', change_during_scan,
                           preflight.scan_history, core=True)
        self.assertEqual(self.cache.read_bytes(), original)

    def test_build_capture(self):
        from hashlib import sha256
        output = self.install / 'record.json'
        report = preflight.receipt(self.repo, [self.notes], output)
        self.assertEqual(report['result'], 'PASS')
        self.assertEqual(json.loads(output.read_bytes()), {
            'commit': self.head, 'sha256': [sha256(self.notes.read_bytes()).hexdigest()]})
        with self.assertRaises(FileExistsError):
            preflight.receipt(self.repo, [self.notes], output)
        with self.assertRaises(ValueError):
            preflight.receipt(self.repo, [self.notes], self.git.root / 'record.json')
        (self.git.root / 'ok.txt').write_text('changed', encoding='utf8')
        with self.assertRaises(ValueError):
            preflight.receipt(self.repo, [self.notes], self.install / 'new.json')

    def test_enrollment_and_release(self):
        self.assertIsNone(history.reusable(self.repo, self.head))
        self.head_api.assert_not_called()
        self.assertEqual(self.enroll()['counts']['commit'], 1)
        self.assertNotIn('example/demo', self.cache.read_text())
        self.git.git('tag', '-a', 'v1', '-m', 'Demo')
        result = self.release()
        self.assertEqual(result['result'], 'PASS')
        self.assertEqual(result['notes']['public-history-reused'], 1)
        self.assertNotIn('commit', result['counts'])
        self.assertEqual(result['counts']['tag'], 1)
        self.assertEqual(result['counts']['file'], 1)
        self.assertEqual(result['counts']['asset'], 1)
        self.assertIn('dir', [call.args[2] for call in self.leaks.call_args_list])
        asset = self.install / 'asset.txt'
        asset.write_bytes(('E' + ':' + '/Workspace/SampleProject/internal').encode())
        self.assertEqual(self.release([asset])['result'], 'BLOCK')
        self.assertEqual(self.release(allow=False)['counts']['commit'], 1)
        self.assertEqual(preflight.run(self.repo, lambda g: preflight.expose(
            self.repo, g))['counts']['commit'], 1)

    def test_new_commits_and_tags_cannot_hide_leaks(self):
        self.enroll()
        self.enroll(core=True)
        self.git.commit('extra.txt', ('E' + ':' + '/Workspace/SampleProject/internal').encode())
        tip = self.git.commit('extra.txt', b'cleaned')
        updates = [('HEAD', tip, 'refs/heads/feature', '0' * 40)]
        for deep in (False, True):
            result = preflight.run(self.repo, lambda gate: preflight.push(
                self.repo, gate, updates, self.url.encode()), deep=deep)
            self.assertEqual(result['counts']['commit'], 2)
            self.assertEqual(result['result'], 'BLOCK')
        self.head_api.return_value = (123, tip)
        self.assertEqual(self.enroll()['result'], 'BLOCK')
        self.assertEqual(history.reusable(self.repo, tip), self.head)
        email = 'local' + chr(64) + 'personal.invalid'
        with patch.dict('os.environ', GIT_COMMITTER_EMAIL=email):
            self.git.git('tag', '-am', 'Demo', 'v1', self.head)
        for deep in (False, True):
            result = self.release(deep=deep)
            self.assertIn('identity-tagger', [x['code'] for x in result['issues']])

    def test_increment_and_policy_change(self):
        self.enroll()
        tip = self.git.commit('second.txt', b'ok')
        self.head_api.return_value = (123, tip)
        self.assertEqual(self.enroll()['counts']['commit'], 1)
        self.assertEqual(history.reusable(self.repo, tip), tip)
        self.assertIsNone(history.reusable(self.repo, self.head))
        for relative in ['engine/audit.py', 'local.json', 'rulesets/guard.py',
                         'scripts/preflight.py', 'visual-reviews.json']:
            path = self.install / relative
            path.write_text('[]')
            self.assertIsNone(history.reusable(self.repo, tip))
            path.write_text('{}')
        self.assertEqual(self.enroll()['counts']['commit'], 2)

    def test_rewritten_public_history_replace_shallow_and_grafts(self):
        later = self.git.commit('change.txt', b'updated')
        self.head_api.return_value = (123, later)
        self.enroll()
        self.head_api.return_value = (123, self.head)
        self.assertIsNone(history.reusable(self.repo, later))
        self.head_api.return_value = (123, later)
        self.git.git('checkout', '-qb', 'other', self.head)
        fork = self.git.commit('other.txt', b'alternative')
        self.git.git('replace', fork, later)
        self.assertIsNone(history.reusable(self.repo, fork))
        info = self.repo.root / '.git' / 'info'
        info.mkdir(exist_ok=True)
        (info / 'grafts').write_text(fork + ' ' + later + '\n')
        self.assertIsNone(history.reusable(self.repo, fork))
        (info / 'grafts').rename(info / 'inactive-grafts')
        (info.parent / 'shallow').write_text(later + '\n')
        self.assertIsNone(history.reusable(self.repo, later))

    def test_bad_evidence_wrong_target_or_no_public_proof(self):
        self.leaks.return_value = ['gitleaks:hit']
        self.assertEqual(self.enroll()['result'], 'BLOCK')
        self.assertFalse(self.cache.exists())
        self.leaks.return_value = []
        self.enroll()
        self.assertIsNone(history.reusable(self.repo, self.head, b'other'))
        self.head_api.return_value = (456, self.head)
        self.assertIsNone(history.reusable(self.repo, self.head))
        self.head_api.side_effect = TimeoutError
        self.assertIsNone(history.reusable(self.repo, self.head))
        self.head_api.side_effect = None
        self.head_api.return_value = (123, self.head)
        self.assertEqual(history.reusable(self.repo, self.head), self.head)
        self.cache.write_text(json.dumps({'bad': 1}))
        self.assertIsNone(history.reusable(self.repo, self.head))
        self.git.git('remote', 'set-url', '--push', 'origin', self.url + '-fork')
        with self.assertRaises(ValueError):
            self.enroll()


if __name__ == '__main__':
    unittest.main()
