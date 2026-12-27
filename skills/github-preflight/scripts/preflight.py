"""Never publish from this entry point. Exit 0 only after all selected checks pass."""
import argparse
import json
from pathlib import Path
import re
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import checks
from git_scope import Git, parse_updates
from scanner import Gate, configuration, plain


def github(url):
    return bool(re.match(r'(?i)^(?:(?:git|ssh|https?)://(?:[^/@]+@)?|[^/@]+@)?github\.com[:/]', url))


def target(repo):
    names = repo._run('remote').decode().splitlines()
    if not names:
        return True  # also protect the first commit, before a remote exists
    return any(github(url) for name in names for url in
               repo._run('remote', 'get-url', '--push', '--all', name).decode().splitlines())


def commit(repo, gate):
    try:
        repo._run('diff', '--cached', '--check', '--no-ext-diff', '--no-textconv', '--')
    except RuntimeError:
        gate.add('index-diff-check')
    gate.metadata('identity', repo.identity())
    gate.external(checks.run_gitleaks(gate.tools, repo.root, 'staged'))
    changed = []
    for name, raw in repo.staged():
        gate.file(name, raw)
        changed.append(name)
    if any(p.lower().endswith(('.md', '.markdown', '.mdx', '.html', '.htm', '.yml', '.yaml'))
           for p in changed):
        gate.snapshot(repo.snapshot(None), changed)


def scan_history(repo, gate, tip, base=None, snapshot=True):
    if base:
        try:
            repo.resolve(base)
        except RuntimeError:
            base = None  # new remote, or unknown baseline: include every ancestor
    log = base + '..' + tip if base else tip
    gate.external(checks.run_gitleaks(gate.tools, repo.root, 'history', log))
    gate.history(repo.history(tip, base))
    if snapshot:
        gate.snapshot(repo.snapshot(tip))


def push(repo, gate, updates):
    seen = set()
    for _, new, dest, old in updates:
        if not new.strip('0'):
            continue
        gate.metadata('ref', dest.encode())
        if (new, old) in seen:
            continue
        seen.add((new, old))
        scan_history(repo, gate, new, old if old.strip('0') else None)


def expose(repo, gate, remote=None):
    refs = repo.refs()
    if not refs:
        raise ValueError('empty-scope')
    for name in sorted(set(refs) | set(remote or {})):
        gate.metadata('ref', name.encode())
    gate.external(checks.run_gitleaks(gate.tools, repo.root, 'history'))
    gate.history(repo.history_many(refs.values()))
    for tip in sorted(set((remote or refs).values())):
        gate.snapshot(repo.snapshot(tip), directory_scan=True)
    if refs != repo.refs():
        raise ValueError('scope-changed')


def release(repo, gate, tag, notes, assets, title):
    repo._run('check-ref-format', 'refs/tags/' + tag)
    ref = 'refs/tags/' + tag
    oid = repo.resolve(ref)
    gate.metadata('ref', ref.encode())
    gate.metadata('title', (title or tag).encode())
    scan_history(repo, gate, oid)
    if notes is None:
        raise ValueError('release-notes-required')
    gate.file(notes.name, plain(notes), artifact=True)
    names = set()
    for path in assets:
        if path.name.casefold() in names:
            raise ValueError('duplicate-release-name')
        names.add(path.name.casefold())
        gate.file(path.name, plain(path), artifact=True)
    if repo.resolve(ref) != oid:
        raise ValueError('scope-changed')


def run(repo, fn):
    tools, reviewed = configuration()
    with tempfile.TemporaryDirectory(prefix='preflight-') as directory:
        gate = Gate(tools, reviewed, directory)
        fn(gate)
        return gate.finish()


def show(report):
    print(json.dumps(report, ensure_ascii=True, separators=(',', ':')), flush=True)
    return 0 if report['result'] == 'PASS' else 1


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root', type=Path, default=Path.cwd())
    modes = p.add_subparsers(dest='mode', required=True)
    for name in ('commit', 'public', 'hook-commit'):
        modes.add_parser(name)
    modes.add_parser('hook-message').add_argument('message', type=Path)
    h = modes.add_parser('hook-push')
    h.add_argument('remote')
    h.add_argument('url')
    push_cli = modes.add_parser('push')
    push_cli.add_argument('--tip', required=True)
    push_cli.add_argument('--base')
    rel = modes.add_parser('release')
    rel.add_argument('--tag', required=True)
    rel.add_argument('--title')
    rel.add_argument('--notes', required=True, type=Path)
    group = rel.add_mutually_exclusive_group(required=True)
    group.add_argument('--asset', dest='assets', type=Path, action='append')
    group.add_argument('--source-only', action='store_true')
    modes.add_parser('files').add_argument('paths', type=Path, nargs='+')
    return p


def main():
    args = parser().parse_args()
    repo = Git(args.root)
    mode = args.mode
    if mode == 'hook-push':
        if not github(args.url) and not target(repo):
            return 0
        updates = parse_updates(sys.stdin.buffer.read())
        if not updates:
            return 0  # Git supplies no lines for an up-to-date push
    elif mode.startswith('hook-') and not target(repo):
        return 0

    def check(gate):
        if mode in ('commit', 'hook-commit'):
            commit(repo, gate)
        elif mode == 'hook-message':
            gate.metadata('message', plain(args.message))
        elif mode == 'hook-push':
            push(repo, gate, updates)
        elif mode == 'push':
            gate.metadata('ref', args.tip.encode())
            scan_history(repo, gate, repo.resolve(args.tip),
                         repo.resolve(args.base) if args.base else None)
        elif mode == 'public':
            expose(repo, gate)
        elif mode == 'release':
            release(repo, gate, args.tag, args.notes, args.assets or [], args.title)
        elif mode == 'files':
            for path in args.paths:
                gate.file(path.name, plain(path), artifact=True)
        else:
            raise ValueError('mode')

    report = run(repo, check)
    if mode.startswith('hook-') and report['result'] == 'PASS':
        return 0
    return show(report)


def safe_main(entry):
    try:
        return entry()
    except (Exception, KeyboardInterrupt) as exc:
        # Keep exceptions, commands, input values and private filenames out of logs.
        print(json.dumps({'result': 'BLOCK', 'error': type(exc).__name__,
                          'reason': 'incomplete-check'}), file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(safe_main(main))
