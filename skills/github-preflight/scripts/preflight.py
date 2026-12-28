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
from core_gate import CoreGate, configuration, regular


def github(url):
    return bool(re.match(r'(?i)^(?:(?:git|ssh|https?)://(?:[^/@]+@)?|[^/@]+@)?(?:ssh\.)?github\.com[:/]', url))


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
        if gate.deep:
            gate.add('index-diff-check')
        else:
            gate.notes['index-diff-check'] += 1
    gate.metadata('identity', repo.identity())
    gate.external(checks.run_gitleaks(gate.tools, repo.root, 'staged'))
    changed = []
    for name, raw in repo.staged():
        gate.file(name, raw)
        changed.append(name)
    if gate.deep and any(p.lower().endswith(('.md', '.markdown', '.mdx', '.html', '.htm', '.yml', '.yaml'))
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
    if gate.deep and snapshot:
        def entries():
            for path, data in repo.snapshot(tip):
                if delivery or reviewed:
                    gate.file(path, data)
                yield path, data

        gate.snapshot(entries(), directory_scan=bool(delivery or reviewed))


def push(repo, gate, updates, destination=b''):
    seen = set()
    groups = {}
    for _, new, dest, old in updates:
        if not new.strip('0'):
            continue
        gate.metadata('ref', dest.encode())
        if (new, old) in seen:
            continue
        seen.add((new, old))
        base = old if old.strip('0') else None
        reviewed = None if base else public_history.reusable(repo, new, destination, core=not gate.deep)
        if gate.deep:
            scan_history(repo, gate, new, base, reviewed=reviewed)
            continue
        if reviewed:
            gate.notes['public-history-reused'] += 1
        if base:
            try:
                repo.resolve(base)
            except RuntimeError:
                base = None
        groups.setdefault(base or reviewed, set()).add(new)
    for base, tips in groups.items():
        # Refs sharing a baseline need only one history walk.
        log = ' '.join((base + '..' if base else '') + tip for tip in sorted(tips))
        gate.external(checks.run_gitleaks(gate.tools, repo.root, 'history', log))
        gate.history(repo.history_many(sorted(tips), base))


def expose(repo, gate, remote=None):
    refs = repo.refs()
    if not refs:
        raise ValueError('empty-scope')
    for name in sorted(set(refs) | set(remote or {})):
        gate.metadata('ref', name.encode())
    gate.external(checks.run_gitleaks(gate.tools, repo.root, 'history'))
    gate.history(repo.history_many(refs.values()))
    if gate.deep:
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
    if gate.deep:
        reviewed = public_history.reusable(repo, oid) if allow_history else None
        scan_history(repo, gate, oid, reviewed=reviewed, delivery=True)
    else:
        # Publishing an existing tag adds no Git history. Still check every
        # annotated tag in the chain and the target commit's actual identity.
        gate.history(repo.history(oid, oid))
        commit_id = repo.resolve(ref + '^{commit}')
        gate.metadata('commit', repo._run('cat-file', 'commit', commit_id), commit_id)
    if notes is None:
        raise ValueError('release-notes-required')
    artifact(gate, notes, 'notes')
    names = set()
    for path in assets:
        if path.name.casefold() in names:
            raise ValueError('duplicate-release-name')
        names.add(path.name.casefold())
        artifact(gate, path)
    if repo.resolve(ref) != oid:
        raise ValueError('scope-changed')


def artifact(gate, path, role='asset'):
    if gate.deep:
        from scanner import plain
        gate.file(path.name, plain(path), artifact=True)
    else:
        gate.path(path, role)


def require_deep():
    if not Path(__file__).with_name('scanner.py').is_file():
        raise DeepInstallRequired()


class DeepInstallRequired(RuntimeError):
    """Use install.py --update with the complete tool manifest and rules."""


def review_target(repo, destination):
    try:
        if repo._run('remote').splitlines() != [b'origin']:
            return ''
        slug, origin = public_history._origin(repo)
        return slug if destination is None or origin == destination else ''
    except (AttributeError, RuntimeError, ValueError):
        return ''


def run(repo, fn, *, destination=None, deep=False, confirmations=()):
    if not deep:
        tools, reviewed = configuration()
        with tempfile.TemporaryDirectory(prefix='preflight-core-') as directory:
            gate = CoreGate(tools, reviewed, directory)
            slug = review_target(repo, destination)
            if slug:
                gate.bind(public_history.ROOT, slug, confirmations)
            elif confirmations:
                raise ValueError('unique GitHub target required')
            fn(gate)
            if slug and review_target(repo, destination) != slug:
                raise ValueError('target changed')
            return gate.finish()
    from scanner import configuration as deep_config
    from media_gate import MediaGate as Gate
    import target_scope
    if not hasattr(Gate, 'bind_reviews'):
        raise DeepInstallRequired()
    tools, reviewed = deep_config()
    with tempfile.TemporaryDirectory(prefix='preflight-') as directory:
        gate = Gate(tools, reviewed, directory)
        gate.scope.update(b'github-preflight/deep-v2')
        slug = review_target(repo, destination)
        if slug:
            gate.bind_reviews(public_history.ROOT, slug, confirmations)
        elif confirmations:
            raise ValueError('unique GitHub target required')
        try:
            _, origin = public_history._origin(repo)
        except (AttributeError, ValueError, RuntimeError):
            origin = b''
        if origin and (destination is None or destination == origin):
            gate.media_target = target_scope.canonical(repo)
        fn(gate)
        report = gate.finish()
        if slug and review_target(repo, destination) != slug:
            raise ValueError('target changed')
        if confirmations:
            gate.confirm_text(report)
        return report


def show(report):
    print(json.dumps(report, ensure_ascii=True, separators=(',', ':')), flush=True)
    return 0 if report['result'] == 'PASS' else 1


def receipt(repo, paths, destination):
    """Record the source revision and measured PE deliverables after a trusted build."""
    from scanner import plain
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
    p.add_argument('--deep', action='store_true', help='Opt in to media, EXE, archive and other extended checks')
    p.add_argument('--confirm', action='append', default=[], metavar='REASON:ID',
                   help='Record individually verified text findings for this repository only')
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
    deep = args.deep or mode == 'media-review'
    if args.confirm and mode not in ('commit', 'push', 'public'):
        raise ValueError('review a Git scope only')
    if deep or mode == 'receipt':
        require_deep()
    updates = None
    if mode == 'receipt':
        return show(receipt(repo, args.paths, args.output))
    if mode == 'baseline':
        from functools import partial
        return show(public_history.enroll(repo, args.repo, partial(run, deep=deep), scan_history, core=not deep))
    if mode == 'hook-push':
        if not github(args.url) and not target(repo):
            return 0
        updates = parse_updates(sys.stdin.buffer.read())
        if not updates:
            return 0  # Git supplies no lines for an up-to-date push
    elif mode.startswith('hook-') and not target(repo):
        return 0

    def check(gate):
        if gate.deep:
            import target_scope
            from scanner import plain
            gate.development = lambda: target_scope.candidate(
                repo, mode, updates, getattr(args, 'remote', None),
                getattr(args, 'url', None), getattr(args, 'tip', None))
            if mode == 'media-review':
                if not gate.media_target or bool(args.checked) != bool(args.reviewed):
                    raise ValueError('review requires one canonical origin and matching evidence')
                gate.manual = args
                gate.file(args.file.name, plain(args.file), artifact=True)
                return
        use_origin = mode == 'push' or (gate.deep and mode in ('commit', 'hook-commit', 'hook-push'))
        if use_origin and b'origin' in repo._run('remote').splitlines():
            targets = repo._run('remote', 'get-url', '--push', '--all', 'origin').splitlines()
            if len(targets) == 1 and (mode != 'hook-push' or
                    (len(updates) == 1 and args.remote == 'origin' and args.url.encode() == targets[0])):
                gate.origin = targets[0]
        if mode in ('commit', 'hook-commit'):
            commit(repo, gate)
        elif mode == 'hook-message':
            regular(args.message)
            gate.metadata('message', args.message.read_bytes())
        elif mode == 'hook-push':
            push(repo, gate, updates, args.url.encode() if args.remote == 'origin' else b'')
        elif mode == 'push':
            gate.metadata('ref', args.tip.encode())
            tip = repo.resolve(args.tip)
            base = repo.resolve(args.base) if args.base else None
            reviewed = None if base else public_history.reusable(repo, tip, gate.origin, core=not gate.deep)
            scan_history(repo, gate, tip, base, reviewed=reviewed)
        elif mode == 'public':
            expose(repo, gate)
        elif mode == 'release':
            release(repo, gate, args.tag, args.notes, args.assets or [], args.title)
        elif mode == 'files':
            for path in args.paths:
                artifact(gate, path)
        else:
            raise ValueError('mode')

    actual = None
    if mode == 'hook-push':
        actual = args.url.encode() if args.remote == 'origin' else b''
    report = run(repo, check, destination=actual, deep=deep, confirmations=args.confirm)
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
