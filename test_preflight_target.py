"""No live GitHub access. Visibility is never taken from the checkout."""
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent / 'skills/github-preflight/scripts'))
import target_scope as gate


class Repository:
    url = b'https://github.com/Example/App.git'
    oid = '1' * 40
    branch = 'refs/heads/main'

    def __init__(self):
        self.outputs = {
            ('remote',): b'origin\n',
            ('remote', 'get-url', '--all', 'origin'): self.url + b'\n',
            ('remote', 'get-url', '--push', '--all', 'origin'): self.url + b'\n',
            ('symbolic-ref', '--quiet', 'HEAD'): self.branch.encode() + b'\n',
            ('check-ref-format', self.branch): b'',
            ('show-ref', '--hash', '--verify', self.branch): self.oid.encode() + b'\n',
            ('cat-file', '-t', self.oid): b'commit\n',
            ('merge-base', '--is-ancestor', '2' * 40, self.oid): b'',
        }

    def _run(self, *args):
        if args not in self.outputs:
            raise RuntimeError('unavailable')
        return self.outputs[args]

    def resolve(self, tip):
        if tip not in (self.branch, 'HEAD'):
            raise RuntimeError('not found')
        return self.oid


class TargetTests(unittest.TestCase):
    def setUp(self):
        self.repo = Repository()
        self.main = self.repo.branch
        self.slug = 'example/app'
        self.update = (self.main, self.repo.oid, self.main, '2' * 40)

    def hook(self, *rows, remote='origin', url=Repository.url):
        return gate.candidate(self.repo, 'hook-push', list(rows), remote, url)

    def test_local_selection_is_offline(self):
        with patch.object(gate, 'confirmed_private') as api:
            self.assertEqual(gate.canonical(self.repo), self.slug)
            for mode in ('commit', 'hook-commit'):
                self.assertEqual(gate.candidate(self.repo, mode), self.slug)
            for ref in ('HEAD', self.main):
                self.assertEqual(gate.candidate(self.repo, 'push', tip=ref), self.slug)
                row = (ref, self.repo.oid, self.main, '0' * 40)
                self.assertEqual(self.hook(row, url=self.repo.url.decode()), self.slug)
            self.assertEqual(self.hook(self.update), self.slug)
            api.assert_not_called()

    def test_no_implicit_private_status(self):
        for mode in ('public', 'release', 'baseline', 'files', 'receipt', 'hook-message', 'private'):
            self.assertFalse(gate.candidate(self.repo, mode, tip=self.main))
        for tip in (None, 'main', self.repo.oid, 'refs/tags/main', 'HEAD~', 'main:refs/heads/new'):
            self.assertFalse(gate.candidate(self.repo, 'push', tip=tip))
        del self.repo.outputs['symbolic-ref', '--quiet', 'HEAD']
        self.assertFalse(gate.candidate(self.repo, 'hook-commit'))
        self.assertFalse(gate.candidate(self.repo, 'push', tip='HEAD'))

    def test_target_must_be_unambiguous(self):
        key = ('remote', 'get-url', '--push', '--all', 'origin')
        for url in (b'https://github.com/example/fork', self.repo.url + b'\n' + self.repo.url,
                    b'https://github.com.example/Example/App', b'https://github.com/example/app?x',
                    b'file:///project', b'https://github.com/example/..'):
            self.repo.outputs[key] = url
            self.assertFalse(gate.canonical(self.repo))
            self.assertFalse(gate.candidate(self.repo, 'commit'))
        self.repo.outputs[key] = b'git' + bytes([64]) + b'github.com:Example/App.git'
        self.assertEqual(gate.canonical(self.repo), self.slug)
        self.assertFalse(self.hook(self.update))
        self.repo.outputs['remote',] = b'origin\nupstream\n'
        self.assertFalse(gate.canonical(self.repo))

    def test_transaction_must_match(self):
        self.assertFalse(self.hook())
        self.assertFalse(self.hook(self.update, self.update))
        self.assertFalse(self.hook(self.update, remote='other'))
        self.assertFalse(self.hook(self.update, url=self.repo.url + b'/'))
        for idx, value in ((0, 'refs/tags/v1'), (0, '(delete)'), (1, '3' * 40),
                           (2, 'refs/tags/v1'), (2, 'refs/pull/1/head'), (3, '4' * 40)):
            changed = list(self.update)
            changed[idx] = value
            self.assertFalse(self.hook(tuple(changed)))
        self.repo.outputs['cat-file', '-t', self.repo.oid] = b'tag'
        self.assertFalse(self.hook(self.update))

    def test_authoritative_visibility_only(self):
        valid = dict(full_name='Example/App', visibility='private', private=True)
        with patch.object(gate, '_client', return_value=(Path(sys.executable), {})), \
                patch.object(gate.subprocess, 'run') as call:
            for slug in ('example/app?other', 'example/../repo', 'example/.', 'bad', None):
                self.assertFalse(gate.confirmed_private(slug))
            call.assert_not_called()
            for answer, expected in ((valid, True), (dict(valid, full_name='Example/Other'), False),
                                     (dict(valid, visibility='internal'), False),
                                     (dict(valid, private=False), False), (dict(valid, private=1), False),
                                     ({}, False), (None, False)):
                call.return_value = subprocess.CompletedProcess([], 0, json.dumps(answer).encode())
                self.assertEqual(gate.confirmed_private(self.slug), expected)
            args = call.call_args.args[0]
            self.assertEqual(args[1:7], ['api', '--hostname', 'github.com', '--method', 'GET',
                                         'repos/' + self.slug])
            self.assertEqual(call.call_args.kwargs['stderr'], subprocess.DEVNULL)
            call.return_value = subprocess.CompletedProcess([], 0, b'not-json')
            self.assertFalse(gate.confirmed_private(self.slug))
            call.return_value = subprocess.CompletedProcess([], 1, json.dumps(valid).encode())
            self.assertFalse(gate.confirmed_private(self.slug))
            call.side_effect = subprocess.TimeoutExpired([], 12)
            self.assertFalse(gate.confirmed_private(self.slug))

    def test_cli_environment_isolated(self):
        poisoned = ('GH_CONFIG_DIR', 'GH_TOKEN', 'GITHUB_API_URL', 'GH_DEBUG', 'HTTPS_PROXY',
                    'GIT_CONFIG_GLOBAL', 'PATH', 'PYTHONPATH', 'SSL_CERT_FILE')
        with patch.dict(os.environ, dict.fromkeys(poisoned, 'bogus')), \
                patch.object(Path, 'is_file', return_value=True):
            cli, environment = gate._client()
        self.assertTrue(cli.is_absolute())
        self.assertFalse(set(poisoned) & environment.keys())
        self.assertEqual(environment['GH_HOST'], 'github.com')


if __name__ == '__main__':
    unittest.main()
