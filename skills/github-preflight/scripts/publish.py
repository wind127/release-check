"""Two-pass GitHub publication. A dry run never changes visibility or uploads files."""
import argparse
import json
import os
from pathlib import Path
from urllib.parse import urlsplit
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from git_scope import executable
from preflight import Git, expose, release, require_deep, run, safe_main, show
from core_gate import copy_input, configuration


def capture(*command):
    env = dict(os.environ, GH_HOST='github.com', GH_PROMPT_DISABLED='1', GIT_TERMINAL_PROMPT='0')
    proc = subprocess.run([executable(command[0]), *command[1:]], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, timeout=300, env=env)
    if proc.returncode:
        raise RuntimeError('remote operation failed')
    return proc.stdout


def api(endpoint):
    return json.loads(capture('gh', 'api', '--hostname', 'github.com', endpoint))


def account(repo, slug, mode):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+', slug) or slug.endswith(('/.', '/..')):
        raise ValueError('invalid target')
    remote = repo._run('remote', 'get-url', 'origin').decode().strip()
    scp = re.fullmatch(r'git@([^:]+):(.+)', remote)
    if scp:
        host, target = scp.groups()
    else:
        parsed = urlsplit(remote)
        if (parsed.scheme not in ('ssh', 'https') or parsed.password or parsed.query
                or parsed.fragment or parsed.port or parsed.username not in (None, 'git')):
            raise ValueError('unrecognized remote')
        host, target = parsed.hostname or '', parsed.path.removeprefix('/')
    if host.lower() != 'github.com' or target.removesuffix('.git').lower() != slug.lower():
        raise ValueError('target mismatch')
    ident = api('user')
    metadata = api('repos/' + slug)
    permission = 'admin' if mode == 'public' else 'push'
    if (metadata['full_name'].lower() != slug.lower() or metadata['archived']
            or not metadata['permissions'][permission]
            or (mode == 'public' and metadata['visibility'] != 'private')):
        raise ValueError('permissions or visibility mismatch')
    return [ident['id'], metadata['id'], metadata['visibility'], metadata['default_branch'],
            metadata.get('description'), metadata.get('homepage'), metadata.get('topics')]


def baseline(repo, args):
    identity = account(repo, args.repo, args.mode)
    raw = capture('git', 'ls-remote', '--refs', 'origin')
    refs = {ref: oid for oid, ref in (line.split('\t') for line in raw.decode().splitlines())}
    if args.mode == 'public':
        local = set(repo.refs().values())
        if not refs or not set(refs.values()) <= local:
            raise ValueError('fetch all remote references including PR heads before checking')
    else:
        ref = 'refs/tags/' + args.tag
        if refs.get(ref) != repo.resolve(ref):
            raise ValueError('release requires the same existing tag locally and remotely')
        refs = {ref: refs[ref]}
    return json.dumps([args.mode, args.repo, identity, refs], sort_keys=True).encode()


def prepare(repo, args, folder):
    start = baseline(repo, args)
    assets, notes = [], None
    if args.mode == 'release':
        notes = copy_input(args.notes, folder / 'notes')
        for source in args.assets or []:
            if '#' in source.name:
                raise ValueError('ambiguous asset name')
            assets.append(copy_input(source, folder / 'uploads'))

    def check(gate):
        gate.scope.update(start)
        if args.mode == 'public':
            info = json.loads(start)
            for text in (info[2][4], info[2][5], *(info[2][6] or [])):
                if text:
                    gate.metadata('about', text.encode())
            expose(repo, gate, info[3])
        else:
            release(repo, gate, args.tag, notes, assets, args.title,
                    allow_history=json.loads(start)[2][2] == 'public')
            if gate.deep and (gate.pe_assets or getattr(args, 'build_record', None)):
                commit = repo.resolve('refs/tags/' + args.tag + '^{commit}')
                gate.build_source(commit, getattr(args, 'build_record', None))

    report = run(repo, check, deep=args.deep)
    if report['result'] != 'PASS' or not args.apply:
        return show(report)
    if args.reviewed != report['scope'] or baseline(repo, args) != start:
        raise ValueError('input changed, repeat the review')
    # Bind actions to a named repository. Never create or move a tag implicitly.
    if args.mode == 'public':
        capture('gh', 'repo', 'edit', args.repo, '--visibility', 'public',
                '--accept-visibility-change-consequences')
        if api('repos/' + args.repo)['visibility'] != 'public':
            raise RuntimeError('verify visibility')
    else:
        capture('gh', 'release', 'create', '--repo', args.repo, '--verify-tag',
                '--title', args.title or args.tag, '--notes-file', str(notes),
                '--', args.tag, *(str(a) for a in assets))
    print('Publication command completed. Verify public surfaces and uploaded bytes.')
    return 0


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--deep', action='store_true', help='Opt in to extended release checks')
    p.add_argument('--repo', required=True)
    p.add_argument('--apply', action='store_true')
    p.add_argument('--reviewed', help='scope from a clean dry run, after release checklist review')
    modes = p.add_subparsers(dest='mode', required=True)
    modes.add_parser('public')
    rel = modes.add_parser('release')
    rel.add_argument('--tag', required=True)
    rel.add_argument('--notes', required=True, type=Path)
    rel.add_argument('--title')
    rel.add_argument('--build-record', type=Path,
                     help='Trusted local build receipt for PE assets. Never uploaded.')
    group = rel.add_mutually_exclusive_group(required=True)
    group.add_argument('--asset', dest='assets', type=Path, action='append')
    group.add_argument('--source-only', action='store_true')
    args = p.parse_args()
    if args.apply and not args.reviewed:
        raise ValueError('review required')
    if args.deep:
        require_deep()
        from scanner import configuration as deep_config
        deep_config()
    else:
        if getattr(args, 'build_record', None):
            raise ValueError('build record requires --deep')
        configuration()
    with tempfile.TemporaryDirectory(prefix='publish-') as directory:
        return prepare(Git(Path.cwd()), args, Path(directory))


if __name__ == '__main__':
    sys.exit(safe_main(main))
