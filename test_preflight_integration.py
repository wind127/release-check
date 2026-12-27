"""Integration smoke test using a disposable local server and a separate Git config."""
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile


@unittest.skipUnless(os.environ.get('PREFLIGHT_TRIAL'), 'requires an isolated installation')
class Workflow(unittest.TestCase):
    def setUp(self):
        self.home = Path(os.environ['PREFLIGHT_TRIAL']).resolve()
        self.cli = self.home / 'trial/scripts/preflight.py'
        self.directory = tempfile.TemporaryDirectory(dir=self.home)
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.env = {k:v for k,v in os.environ.items() if not k.upper().startswith('GIT_')}
        self.env.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=str(self.home / 'trial-gitconfig'),
                        GIT_TERMINAL_PROMPT='0', GIT_ALLOW_PROTOCOL='file', HOME=str(self.root))
        self.remote = self.root / 'upstream.git'
        self.git('init', '--bare', str(self.remote))
        self.root = self.root / 'project'
        self.root.mkdir()
        self.git('init', '-b', 'main')
        self.git('config', 'user.name', 'Sample')
        self.git('config', 'core.autocrlf', 'false')
        self.git('config', 'user.email', '42+dummy' + '@users.noreply.github.com')
        self.mail = 'fixture' + chr(64) + 'personal.invalid'
        self.path = 'E' + ':' + '/Workspace/SampleProject/internal'
        self.doc = self.root / 'file.txt'

    def command(self, *args, fail=False):
        p = subprocess.run(args, cwd=self.root, env=self.env, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, timeout=360)
        log = p.stdout + p.stderr
        if fail:
            self.assertNotEqual(p.returncode, 0, 'expected rejection')
            self.assertTrue(b'BLOCK' in log, 'expected gate diagnostics')
            self.assertFalse(self.mail.encode() in log or self.path.encode() in log, 'raw value printed')
        elif p.returncode:
            import re
            errors = re.findall(rb'"(?:code|error)"\s*:\s*"([a-zA-Z0-9:_-]+)"', log)
            self.fail('Rejected clean input, exit %s, codes %r' % (p.returncode, errors[:6]))
        return p.stdout

    def git(self, *args, **kw):
        return self.command('git', *args, **kw)

    def check(self, *args, **kw):
        return self.command(sys.executable, '-I', '-B', '-X', 'utf8', str(self.cli), *args, **kw)

    def test_hooks_and_artifacts(self):
        self.doc.write_text(self.path)
        self.git('add', 'file.txt')
        self.doc.write_bytes(b'safe\n')
        self.git('commit', '-m', 'test index isolation', fail=True)
        print('staged private data blocked', flush=True)
        self.git('add', 'file.txt')
        self.git('-c', 'user.email=' + self.mail, 'commit', '-m', 'identity', fail=True)
        self.git('commit', '-m', 'review ' + self.path, fail=True)
        self.git('commit', '-m', 'initial')
        self.git('tag', '-a', 'v1', '-m', 'Release')
        self.git('push', str(self.remote), 'main', 'refs/tags/v1')
        print('clean commit and two-ref push passed', flush=True)
        self.check('public')
        self.check('release', '--tag', 'v1', '--notes', 'file.txt', '--source-only')
        self.git('-c', 'user.email=' + self.mail, 'tag', '-a', 'v2', '-m', 'Demo')
        self.git('push', str(self.remote), 'refs/tags/v2', fail=True)
        self.assertFalse(self.git('ls-remote', str(self.remote), 'refs/tags/v2').strip())
        self.check('public', fail=True)
        print('old tag blocked locally and on public review', flush=True)
        nested = io.BytesIO()
        with zipfile.ZipFile(nested, 'w') as z:
            z.writestr('data.txt', self.path)
        with zipfile.ZipFile(self.root / 'demo.zip', 'w') as z:
            z.writestr('build.zip', nested.getvalue())
        release = ('release', '--tag', 'v1', '--notes', 'file.txt', '--asset', 'demo.zip')
        report = json.loads(self.check(*release))
        self.assertEqual(report['mode'], 'core')
        self.assertEqual(report['notes']['binary-content-not-inspected'], 1)
        deep = self.check('--deep', *release, fail=True)
        if (self.home / 'trial/engine/audit.py').is_file():
            self.assertIn('local_path', [issue['code'] for issue in json.loads(deep)['issues']])
        print('nested archive requires explicit deep inspection', flush=True)


if __name__ == '__main__':
    unittest.main()
