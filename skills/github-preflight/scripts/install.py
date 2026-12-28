"""Install from a reviewed Release Check checkout. Never install into a target repo."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import urllib.request

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE / 'scripts'))
from privacy_tools import SOURCES
from git_scope import executable

EVENTS = {'pre-commit': 'hook-commit', 'commit-msg': 'hook-message', 'pre-push': 'hook-push'}
CORE = ('preflight.py', 'publish.py', 'git_scope.py', 'core_gate.py', 'checks.py', 'public_history.py',
        'benign_syntax.py', 'text_review.py', 'fixture_review.py', 'script_review.py')
MODULES = CORE + ('scanner.py', 'privacy_tools.py',
           'verified_sites.py', 'evidence.py', 'pe_review.py', 'media_review.py',
           'target_scope.py', 'media_gate.py', 'media_store.py', 'motion_worker.py',
           'mp4_scan.py', 'gif_scan.py')
ENGINE = ('audit.py', 'archives.py', 'bundle.py', 'media.py', 'rules.py', 'winocr.py', 'ocr.ps1',
          'icon_frames.py', 'strict_png.py', 'gif_lzw.py')


def git(*args, optional=False):
    p = subprocess.run([executable('git'), *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
    if p.returncode and not (optional and p.returncode == 1):
        raise RuntimeError('Git configuration failed')
    return p.stdout.decode().strip()


def hooks(dest):
    version = re.search(r'(\d+)\.(\d+)', git('--version'))
    if not version or tuple(map(int, version.groups())) < (2, 54):
        raise RuntimeError('Git with config-based hooks is required')
    for event, mode in EVENTS.items():
        key = 'hook.github-preflight-' + event
        command = shlex.join([Path(sys.executable).as_posix(), '-I', '-B', '-X', 'utf8',
                              (dest / 'scripts' / 'preflight.py').as_posix(), mode])
        for field, expected in [('command', command), ('event', event)]:
            if git('config', '--global', '--get-all', key + '.' + field, optional=True) not in ('', expected):
                raise RuntimeError('existing hook conflict')
        git('config', '--global', key + '.command', command)
        git('config', '--global', key + '.event', event)
        if 'github-preflight-' + event not in git('hook', 'list', event):
            raise RuntimeError('hook registration failed')


def checked_tools(manifest):
    items = json.loads(manifest.read_text('utf-8-sig'))
    tools = {}
    for item in items:
        name = item['file']
        if not re.fullmatch(r'(?:gitleaks|actionlint|zizmor|lychee)(?:\.exe)?', name):
            raise ValueError('unexpected tool')
        path = (manifest.parent / name).resolve(strict=True)
        if sha256(path.read_bytes()).hexdigest() != item['sha256']:
            raise ValueError('tool hash mismatch')
        tools[Path(name).stem] = {'path': str(path), 'sha256': item['sha256']}
    if len(tools) != 4:
        raise ValueError('incomplete tool set')
    return tools


def archive_legacy(dest, rows):
    """Keep old IDs locally for recovery only, outside the active evidence stores."""
    if not isinstance(rows, list) or not all(
            isinstance(i, str) and re.fullmatch('[0-9a-f]{64}', i) for i in rows):
        raise ValueError('invalid legacy review list')
    if not rows:
        return
    data = (json.dumps(rows, indent=2) + '\n').encode()
    path = dest / ('.preflight-retired-' + sha256(data).hexdigest() + '.json')
    if not path.exists():
        with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    if (path.is_symlink() or path.resolve() != path or not path.is_file()
            or path.stat().st_size != len(data) or path.read_bytes() != data):
        raise ValueError('legacy review archive conflict')


def install(args):
    dest = args.to.expanduser().resolve()
    scratch = args.scratch.expanduser().resolve()
    if dest.is_relative_to(HERE.parents[1]) or HERE.is_relative_to(dest):
        raise ValueError('installation must be outside the checkout')
    config = dest / 'local.json'
    prior = {}
    original = None
    if dest.exists():
        if not args.update or config.is_symlink() or config.resolve() != config or not config.is_file():
            raise ValueError('destination exists, use --update for a prior installation')
        original = config.read_bytes()
        prior = json.loads(original)
        if prior.get('skill') != 'github-preflight':
            raise ValueError('unknown installation')
    binary = getattr(args, 'gitleaks', None)
    if binary:
        if args.fetch_rules or args.guard or args.guardian:
            raise ValueError('extended rules require --tools')
        # The operator selects an already verified executable. Pin its exact
        # bytes for subsequent runs, preserving existing extended tool pins.
        path = binary.expanduser().resolve(strict=True)
        if not path.is_file() or not os.access(path, os.X_OK):
            raise ValueError('expected an executable')
        tools = dict(prior.get('tools', {}))
        tools['gitleaks'] = {'path': str(path), 'sha256': sha256(path.read_bytes()).hexdigest()}
    else:
        tools = checked_tools(args.tools.resolve(strict=True))
    modules = CORE if binary else MODULES
    engine = ('rules.py',) if binary else ENGINE
    files = {Path('scripts', name): (HERE / 'scripts' / name).read_bytes() for name in modules}
    files.update({Path('engine', name): (HERE.parents[1] / name).read_bytes() for name in engine})
    docs = ['agents/openai.yaml', 'references/workflow.md', 'SKILL.md']
    if not binary:
        docs.append('tests/test_visual_evidence.py')
    for name in docs:
        files[Path(name)] = (HERE / name).read_bytes()
    sources = {} if binary else SOURCES
    for key, (repo, revision, path, digest) in sources.items():
        target = Path('rulesets', key + '.py')
        local = getattr(args, key)
        if local:
            content = local.read_bytes()
        elif args.fetch_rules:
            url = f'https://raw.githubusercontent.com/{repo}/{revision}/{path}'
            with urllib.request.urlopen(url, timeout=30) as response:
                content = response.read(262145)
        else:
            content = (dest / target).read_bytes()
        if sha256(content).hexdigest() != digest:
            raise ValueError('rule hash mismatch')
        files[target] = content
        tools[key] = {'path': str(dest / target), 'sha256': digest}
    scratch.mkdir(mode=0o700, parents=True, exist_ok=True)
    archive_legacy(dest, prior.pop('reviewed', []))
    settings = dict(prior, skill='github-preflight', scratch=str(scratch), tools=tools)
    files[Path('local.json')] = (json.dumps(settings, indent=2) + '\n').encode()
    for name, content in files.items():
        path = dest / name
        if path.is_symlink() or not path.resolve().is_relative_to(dest):
            raise ValueError('unsafe installation path')
        if path == config and (path.read_bytes() if path.exists() else None) != original:
            raise ValueError('configuration changed during update')
        path.parent.mkdir(parents=True, exist_ok=True)
        temp = path.with_name('.' + path.name + '.part')
        with temp.open('xb') as stream:
            stream.write(content)
        temp.replace(path)
        if content != path.read_bytes():
            raise RuntimeError('install verification failed')
    if args.git_hooks:
        hooks(dest)
    print('Installed github-preflight. Gitleaks pinned.' if binary else
          'Installed github-preflight with extended checks. CLI hashes and rule pins verified.')


if __name__ == '__main__':
    home = Path(os.getenv('CODEX_HOME') or Path.home() / '.codex')
    p = argparse.ArgumentParser(description=__doc__)
    tools = p.add_mutually_exclusive_group(required=True)
    tools.add_argument('--gitleaks', type=Path, help='Core only. Pin a trusted local Gitleaks executable.')
    tools.add_argument('--tools', type=Path, help='Full installation. Supply the verified tool manifest.')
    p.add_argument('--scratch', type=Path, required=True)
    p.add_argument('--guardian', type=Path)
    p.add_argument('--guard', type=Path)
    p.add_argument('--fetch-rules', action='store_true')
    p.add_argument('--to', type=Path, default=home / 'skills' / 'github-preflight')
    p.add_argument('--git-hooks', action='store_true')
    p.add_argument('--update', action='store_true')
    install(p.parse_args())
