"""Exercise the Git selection layer against an isolated repository."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent / 'skills' / 'github-preflight' / 'scripts'))
import git_scope


class GitScopeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith('GIT_')}
        env.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull,
                   GIT_AUTHOR_NAME='Demo', GIT_COMMITTER_NAME='Demo',
                   GIT_AUTHOR_EMAIL='demo' + '@users.noreply.github.com',
                   GIT_COMMITTER_EMAIL='demo' + '@users.noreply.github.com')
        isolated = patch.dict(os.environ, env, clear=True)
        isolated.start()
        self.addCleanup(isolated.stop)
        self.git('init', '-q', '--initial-branch=main', '--template=')

    def git(self, *args):
        return subprocess.check_output(
            ['git', '-c', 'core.hooksPath=' + os.devnull, *args], cwd=self.root,
            stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL).strip().decode('ascii')

    def commit(self, name, contents):
        (self.root / name).write_bytes(contents)
        self.git('add', '--', name)
        self.git('commit', '-qm', 'Update demo')
        return self.git('rev-parse', 'HEAD')

    def test_index_diff_snapshot_and_multiple_paths_per_blob(self):
        g = git_scope.Git(self.root)
        demo = self.root / '示例 文档.md'
        demo.write_bytes(b'staged')
        self.git('add', '--', demo.name)
        demo.write_bytes(b'not staged')
        self.assertEqual(dict(g.staged()), {demo.name: b'staged'})
        self.assertEqual(dict(g.snapshot(None)), {demo.name: b'staged'})
        self.git('commit', '-qm', 'Start')
        first = self.git('rev-parse', 'HEAD')
        second = self.commit('dup.txt', b'staged')
        self.assertEqual(dict(g.snapshot('HEAD')), {demo.name: b'staged', 'dup.txt': b'staged'})
        self.assertEqual(dict(g.staged()), {})
        self.git('mv', 'dup.txt', 'alias.txt')
        self.assertEqual(dict(g.staged()), {'alias.txt': b'staged'})
        self.git('commit', '-qm', 'Rename')
        history = list(g.history('HEAD'))
        self.assertEqual({p for t, _, p, _ in history if t == 'blob'},
                         {demo.name, 'dup.txt', 'alias.txt'})
        outgoing = list(g.history('HEAD', second))
        self.assertEqual([p for t, _, p, _ in outgoing if t == 'blob'], ['alias.txt'])
        self.assertFalse(any(oid in {first, second} for _, oid, _, _ in outgoing))

    def test_refs_metadata_tag_and_deleted_history(self):
        g = git_scope.Git(self.root)
        first = self.commit('demo.md', b'draft')
        self.git('tag', '-am', 'Annotated', 'version')
        self.git('tag', 'light')
        self.git('update-ref', 'refs/pull/3/head', first)
        self.git('update-ref', 'refs/remotes/origin/main', first)
        self.git('rm', 'demo.md')
        self.git('commit', '-qm', 'Remove')
        refs = g.refs()
        self.assertEqual(refs['refs/pull/3/head'], first)
        self.assertEqual(refs['refs/remotes/origin/main'], first)
        self.assertEqual(refs['refs/tags/light'], first)
        self.assertEqual(refs['refs/tags/version'], g.resolve('version'))
        combined = list(g.history_many(refs.values()))
        self.assertEqual(sorted(t for t, *_ in combined), ['blob', 'commit', 'commit', 'tag'])
        only_tag = list(g.history('version', first))
        self.assertEqual(len(only_tag), 1)
        self.assertEqual(only_tag[0][0], 'tag')
        self.assertIn(b'tagger Demo', only_tag[0][3])
        self.assertIn(b'Annotated', only_tag[0][3])
        entries = list(g.history('HEAD'))
        self.assertEqual([v for kind, _, _, v in entries if kind == 'blob'], [b'draft'])
        self.assertEqual(dict(g.snapshot(None)), {})
        self.assertEqual(dict(g.snapshot('HEAD')), {})
        self.assertEqual(dict(g.snapshot('light')), {'demo.md': b'draft'})
        commit = next(d for _, oid, _, d in entries if oid == first)
        identities = g.identity().splitlines()
        self.assertEqual(len(identities), 2)
        for line in identities:
            self.assertIn(line.split(b'>')[0] + b'>', commit)
        with self.assertRaises((RuntimeError, ValueError)):
            list(g.history('HEAD', 'not-a-commit'))
        (self.root / '.git' / 'shallow').write_text(first + '\n', encoding='ascii')
        with self.assertRaises(ValueError):
            list(git_scope.Git(self.root).history('HEAD'))

    def test_special_entries_never_read_targets(self):
        g = git_scope.Git(self.root)
        head = self.commit('ordinary', b'original')
        self.git('update-index', '--add', '--cacheinfo', '160000,' + head + ',sub')
        with self.assertRaises(ValueError):
            list(g.staged())
        self.git('update-index', '--force-remove', 'sub')
        blob = self.git('rev-parse', 'HEAD:ordinary')
        self.git('update-index', '--add', '--cacheinfo', '120000,' + blob + ',link')
        with self.assertRaises(ValueError):
            list(g.snapshot(None))
        self.git('commit', '-qm', 'Link')
        with self.assertRaises(ValueError):
            list(g.history('HEAD'))

    def test_parse_updates(self):
        for length in (40, 64):
            old, new, null = ('a' * length, 'b' * length, '0' * length)
            lines = [('HEAD', new, 'refs/heads/main', old),
                     ('refs/tags/v1', new, 'refs/tags/v1', null),
                     ('(delete)', null, 'refs/heads/tmp', old)]
            raw = ''.join(' '.join(row) + '\n' for row in lines).encode()
            self.assertEqual(git_scope.parse_updates(raw), lines)
            for bad in (b'broken', b'\n', raw.replace(b'/tmp', b'/../tmp'),
                        raw.replace(b'(delete)', b'HEAD'), raw.replace(b'aaaa', b'xlsx')):
                with self.assertRaises(ValueError):
                    git_scope.parse_updates(bad)
        self.assertEqual(git_scope.parse_updates(b''), [])


if __name__ == '__main__':
    unittest.main()
