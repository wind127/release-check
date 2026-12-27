"""Never publish from this entry point. Exit 0 only after all selected checks pass."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import checks
import public_history
from git_scope import Git, parse_updates
from scanner import configuration, plain
from media_gate import MediaGate as Gate
import target_scope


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


def scan_history(repo, gate, tip, base=None, snapshot=True, *, reviewed=None, delivery=False):
    if base:
        try:
            repo.resolve(base)
        except RuntimeError:
            base = None  # new remote, or unknown baseline: include every ancestor
    if reviewed:
        base = reviewed
        gate.notes['public-history-reused'] += 1
        gate.scope.update(b'public-history:' + base.encode() + b':' + tip.encode())
    log = base + '..' + tip if base else tip
    gate.external(checks.run_gitleaks(gate.tools, repo.root, 'history', log))
    # Git.history also checks all tag objects when the commit range is empty.
    gate.history(repo.history(tip, base))
    if snapshot:
        def entries():
            for path, data in repo.snapshot(tip):
                if delivery or reviewed:
                    gate.file(path, data)
                yield path, data

        gate.snapshot(entries(), directory_scan=bool(delivery or reviewed))


def push(repo, gate, updates, destination=b''):
    seen = set()
    for _, new, dest, old in updates:
        if not new.strip('0'):
            continue
        gate.metadata('ref', dest.encode())
        if (new, old) in seen:
            continue
        seen.add((new, old))
        base = old if old.strip('0') else None
        reviewed = None if base else public_history.reusable(repo, new, destination)
        scan_history(repo, gate, new, base, reviewed=reviewed)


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


def release(repo, gate, tag, notes, assets, title, *, allow_history=True):
    repo._run('check-ref-format', 'refs/tags/' + tag)
    ref = 'refs/tags/' + tag
    oid = repo.resolve(ref)
    gate.metadata('ref', ref.encode())
    gate.metadata('title', (title or tag).encode())
    reviewed = public_history.reusable(repo, oid) if allow_history else None
    scan_history(repo, gate, oid, reviewed=reviewed, delivery=True)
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


def run(repo, fn, *, destination=None):
    tools, reviewed = configuration()
    with tempfile.TemporaryDirectory(prefix='preflight-') as directory:
        gate = Gate(tools, reviewed, directory)
        try:
            _, origin = public_history._origin(repo)
        except (AttributeError, ValueError, RuntimeError):
            origin = b''
        if origin and (destination is None or destination == origin):
            gate.media_target = target_scope.canonical(repo)
            # Workstations may also have an independent artwork verifier.
            if hasattr(gate, 'art'):
                gate.art.select(origin)
        fn(gate)
        return gate.finish()


def show(report):
    print(json.dumps(report, ensure_ascii=True, separators=(',', ':')), flush=True)
    return 0 if report['result'] == 'PASS' else 1


def receipt(repo, paths, destination):
    """Record the source revision and measured PE deliverables after a trusted build."""
    if destination.resolve().is_relative_to(repo.root):
        raise ValueError('receipt must stay outside the repository')

    def source():
        if repo._run('status', '--porcelain', '--untracked-files=no', '--ignore-submodules=none'):
            raise ValueError('build must use a clean source revision')
        return repo.resolve('HEAD^{commit}')

    commit = source()
    values = sorted({sha256(plain(path)).hexdigest() for path in paths})
    if not values or len(values) > 1024 or source() != commit:
        raise ValueError('incomplete build evidence')
    data = json.dumps({'commit': commit, 'sha256': values}, sort_keys=True).encode()
    with destination.open('xb') as stream:
        stream.write(data)
    return {'result': 'PASS', 'counts': {'recorded': len(values)}}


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
    modes.add_parser('baseline').add_argument('--repo', required=True)
    build = modes.add_parser('receipt')
    build.add_argument('--output', type=Path, required=True)
    build.add_argument('paths', type=Path, nargs='+')
    rel = modes.add_parser('release')
    rel.add_argument('--tag', required=True)
    rel.add_argument('--title')
    rel.add_argument('--notes', required=True, type=Path)
    group = rel.add_mutually_exclusive_group(required=True)
    group.add_argument('--asset', dest='assets', type=Path, action='append')
    group.add_argument('--source-only', action='store_true')
    review = modes.add_parser('media-review')
    review.add_argument('file', type=Path)
    review.add_argument('--audience', choices=['private', 'public'], required=True)
    review.add_argument('--reviewed', help='Exact ticket from the same file and audience')
    review.add_argument('--checked', choices=['audio', 'visual'], action='append')
    modes.add_parser('files').add_argument('paths', type=Path, nargs='+')
    return p


def main():
    args = parser().parse_args()
    repo = Git(args.root)
    mode = args.mode
    updates = None
    if mode == 'receipt':
        return show(receipt(repo, args.paths, args.output))
    if mode == 'baseline':
        return show(public_history.enroll(repo, args.repo, run, scan_history))
    if mode == 'hook-push':
        if not github(args.url) and not target(repo):
            return 0
        updates = parse_updates(sys.stdin.buffer.read())
        if not updates:
            return 0  # Git supplies no lines for an up-to-date push
    elif mode.startswith('hook-') and not target(repo):
        return 0

    def check(gate):
        gate.development = lambda: target_scope.candidate(
            repo, mode, updates, getattr(args, 'remote', None),
            getattr(args, 'url', None), getattr(args, 'tip', None))
        if mode == 'media-review':
            if not gate.media_target or bool(args.checked) != bool(args.reviewed):
                raise ValueError('review requires one canonical origin and matching evidence')
            gate.manual = args
            gate.file(args.file.name, plain(args.file), artifact=True)
            return
        # Only a single exact destination may use workstation evidence.
        if mode in ('commit', 'hook-commit', 'push', 'hook-push') and b'origin' in repo._run('remote').splitlines():
            targets = repo._run('remote', 'get-url', '--push', '--all', 'origin').splitlines()
            if len(targets) == 1 and (mode != 'hook-push' or
                    (len(updates) == 1 and args.remote == 'origin' and args.url.encode() == targets[0])):
                gate.origin = targets[0]
        if mode in ('commit', 'hook-commit'):
            commit(repo, gate)
        elif mode == 'hook-message':
            gate.metadata('message', plain(args.message))
        elif mode == 'hook-push':
            push(repo, gate, updates, args.url.encode() if args.remote == 'origin' else b'')
        elif mode == 'push':
            gate.metadata('ref', args.tip.encode())
            tip = repo.resolve(args.tip)
            base = repo.resolve(args.base) if args.base else None
            reviewed = None if base else public_history.reusable(repo, tip, gate.origin)
            scan_history(repo, gate, tip, base, reviewed=reviewed)
        elif mode == 'public':
            expose(repo, gate)
        elif mode == 'release':
            release(repo, gate, args.tag, args.notes, args.assets or [], args.title)
        elif mode == 'files':
            for path in args.paths:
                gate.file(path.name, plain(path), artifact=True)
        else:
            raise ValueError('mode')

    actual = None
    if mode == 'hook-push':
        actual = args.url.encode() if args.remote == 'origin' else b''
    report = run(repo, check, destination=actual)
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
