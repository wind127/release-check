"""Reuse only a reviewed public ancestor of the same, still-public GitHub repository.

Enrollment is explicit. Anonymous requests contain no local revisions, filenames,
reports, credentials or branch names. No output from the checkout is trusted as
a review record. The cache lives only alongside an installed scanner.
"""
from hashlib import sha256
from http.client import HTTPSConnection
import json
import os
from pathlib import Path
import re
import tempfile

ROOT = Path(__file__).resolve().parents[1]
STORE = 'public-baselines.json'
MAX_STORE = 2_000_000
REMOTE = re.compile(r'(?:https://github\.com/|git@github\.com:|ssh://git@github\.com/)'
                    r'([a-z0-9][a-z0-9-]*/[a-z0-9_.-]+)/?', re.ASCII | re.I)
OID = re.compile(r'[a-f0-9]{40}')


def _origin(repo):
    urls = repo._run('remote', 'get-url', '--all', 'origin').splitlines()
    targets = repo._run('remote', 'get-url', '--push', '--all', 'origin').splitlines()
    if len(urls) != 1 or len(targets) != 1:
        raise ValueError('ambiguous origin')

    def slug(url):
        match = REMOTE.fullmatch(url.decode('ascii'))
        if not match:
            raise ValueError('noncanonical target')
        name = match[1].lower().removesuffix('.git')
        if name.split('/')[1] in ('', '.', '..'):
            raise ValueError('invalid repository')
        return name

    name = slug(urls[0])
    if slug(targets[0]) != name:
        raise ValueError('origin mismatch')
    return name, targets[0]


def _head(data):
    """Read a v0 advertisement. Require the same object for HEAD and its branch."""
    preamble = b'001e# service=git-upload-pack\n0000'
    if not data.startswith(preamble):
        raise ValueError('invalid service')
    pos, refs, branch = len(preamble), {}, None
    while True:
        field = data[pos:pos + 4]
        if not re.fullmatch(rb'[0-9a-fA-F]{4}', field):
            raise ValueError('invalid packet')
        size = int(field, 16)
        if not size and pos + 4 == len(data):
            break
        if size <= 4 or pos + size > len(data):
            raise ValueError('invalid packet size')
        row = data[pos + 4:pos + size].removesuffix(b'\n')
        pos += size
        if not refs:
            row, features = row.split(b'\0')
            if not row.endswith(b' HEAD'):
                raise ValueError('missing HEAD')
            branch, = [x[12:] for x in features.split() if x.startswith(b'symref=HEAD:')]
        oid, ref = row.split(b' ', 1)
        if ref in refs or not OID.fullmatch(oid.decode('ascii')):
            raise ValueError('invalid reference')
        refs[ref] = oid
    if not branch or not branch.startswith(b'refs/heads/') or refs.get(branch) != refs[b'HEAD']:
        raise ValueError('inconsistent public HEAD')
    return sha256(branch).hexdigest(), refs[branch].decode('ascii')


def public_head(name):
    # No authorization, cookies, proxy settings, Git config files or redirects.
    # The only request is public discovery. No client revision or branch is sent.
    connection = HTTPSConnection('github.com', timeout=8)
    try:
        connection.request('GET', '/' + name + '.git/info/refs?service=git-upload-pack',
                           headers={'User-Agent': 'git/preflight', 'Cache-Control': 'no-cache'})
        response = connection.getresponse()
        if (response.status != 200 or response.getheader('Content-Type')
                != 'application/x-git-upload-pack-advertisement'):
            raise ValueError('unavailable public origin')
        return _head(response.read(4 * 1024 * 1024))
    finally:
        connection.close()


def _trusted(path):
    if (path.is_symlink() or not path.is_file() or path.resolve().parent != path.parent
            or getattr(path.lstat(), 'st_file_attributes', 0) & 1024):
        raise ValueError('unsafe evidence file')
    return path


def policy(name, *, core=False):
    """Bind a baseline to the scanner and the policy used for its mode."""
    engine = 'engine/rules.py' if core else 'engine/audit.py'
    if (ROOT / 'scripts/install.py').exists() or not (ROOT / engine).is_file():
        raise ValueError('installed skill required')
    if core:
        # Legacy decisions and deep tool pins have no effect on a core check.
        config = json.loads(_trusted(ROOT / 'local.json').read_bytes())
        config.pop('reviewed', None)
        config['tools'] = {'gitleaks': config['tools']['gitleaks']}
        h = sha256(b'preflight-core-v2')
        h.update(json.dumps(config, sort_keys=True).encode())
        for filename in ('engine/rules.py', 'scripts/preflight.py', 'scripts/core_gate.py',
                         'scripts/benign_syntax.py', 'scripts/text_review.py', 'scripts/checks.py',
                         'scripts/git_scope.py', 'scripts/public_history.py',
                         'scripts/fixture_review.py', 'scripts/script_review.py'):
            h.update(sha256(_trusted(ROOT / filename).read_bytes()).digest())
        return h.hexdigest()
    files = [ROOT / 'local.json']
    files.extend(p for p in ROOT.glob('*-reviews.json') if p.name != 'text-reviews.json')
    for folder in ('scripts', 'engine', 'rulesets'):
        files.extend(p for p in (ROOT / folder).iterdir() if p.suffix in ('.py', '.ps1'))
    # A decoder upgrade or withdrawal of a public decision invalidates the
    # affected public history. Private decisions and ordinary cache writes do not.
    from media_store import public_prefix, token, versions
    media = ROOT / 'motion-evidence'
    if media.is_symlink() or media.resolve() != media:
        raise ValueError('unsafe history evidence folder')
    files.extend(media.glob(public_prefix(name) + '*.json'))
    digest = sha256(token(versions()).encode())
    for path in sorted(files):
        digest.update(path.relative_to(ROOT).as_posix().encode() + b'\0')
        digest.update(sha256(_trusted(path).read_bytes()).digest())
    return digest.hexdigest()


def _state(name, core):
    rules = policy(name, core=core)
    from text_review import policy_rows
    approvals = frozenset(policy_rows(ROOT, name))
    if not all(re.fullmatch('[0-9a-f]{64}', key) for key in approvals):
        raise ValueError('unexpected review identifier')
    return rules, approvals


def _read():
    path = ROOT / STORE
    if not path.exists() and not path.is_symlink():
        return {}
    if _trusted(path).stat().st_size > MAX_STORE:
        raise ValueError('oversized public baseline store')
    rows = json.loads(path.read_bytes())
    if not isinstance(rows, dict):
        raise ValueError('invalid public baseline store')
    return rows


def _key(name, core=False):
    prefix = 'core:github.com/' if core else 'github.com/'
    return sha256((prefix + name).encode()).hexdigest()


def _record(name, branch, head, rules, approvals=None):
    scope = [name, branch, head, rules]
    row = {'head': head}
    if approvals is not None:
        row['reviews'] = sorted(approvals)
        scope.append(row['reviews'])
    row['binding'] = sha256(json.dumps(scope).encode()).hexdigest()
    return row


def _base(repo, row, name, branch, head, rules, tip, approvals=None):
    old = row['head']
    # Additional decisions cannot make a previously clean scan unsafe.
    # A revoked decision might have been needed to pass the original scan.
    previous = None
    if approvals is not None:
        previous = set(row['reviews'])
        if not previous <= approvals:
            return None
    if not OID.fullmatch(old) or row != _record(name, branch, old, rules, previous):
        return None
    # A force-push, missing public head or unrelated fork cannot extend coverage.
    shallow, grafts = repo._run('rev-parse', '--is-shallow-repository',
                                 '--git-path', 'info/grafts').decode().splitlines()
    if shallow != 'false' or (repo.root / grafts).exists():
        return None
    repo._run('merge-base', '--is-ancestor', old, head)
    repo._run('merge-base', '--is-ancestor', old, tip)
    return old


def reusable(repo, tip, destination=None, *, core=False):
    """A miss never suppresses a scan. Only enrolled repositories can go online."""
    try:
        rows = _read()
        if not rows:
            return None
        name, url = _origin(repo)
        if destination is not None and url != destination:
            return None
        row = rows.get(_key(name, core))
        if not row:
            return None
        rules, approvals = _state(name, core)
        if not OID.fullmatch(row['head']):
            return None
        branch, head = public_head(name)
        return _base(repo, row, name, branch, head, rules, tip, approvals)
    except Exception:
        return None


def enroll(repo, requested, run, scan, *, core=False):
    """Audit the public default branch once, then advance after clean increments."""
    name, url = _origin(repo)
    if name != requested.lower():
        raise ValueError('wrong target')
    rules, approvals = _state(name, core)
    branch, head = public_head(name)
    if repo.resolve(head + '^{commit}') != head:
        raise ValueError('obtain complete public history first')
    row = _read().get(_key(name, core))
    try:
        base = _base(repo, row, name, branch, head, rules, head, approvals) if row else None
    except (KeyError, RuntimeError, TypeError, ValueError):
        base = None

    def check(gate):
        gate.origin = url
        scan(repo, gate, head, reviewed=base, delivery=True)

    result = run(repo, check)
    if result['result'] == 'PASS':
        if (_origin(repo) != (name, url) or (rules, approvals) != _state(name, core)
                or public_head(name) != (branch, head)):
            raise ValueError('repeat after changed public scope')
        rows = _read()
        rows[_key(name, core)] = _record(name, branch, head, rules, approvals)
        content = json.dumps(rows, sort_keys=True).encode()
        if len(content) > MAX_STORE:
            raise ValueError('oversized public baseline store')
        with tempfile.NamedTemporaryFile(dir=ROOT, prefix='.preflight-', delete=False) as f:
            f.write(content)
        os.replace(f.name, ROOT / STORE)
        result['notes']['public-baseline-stored'] = 1
    return result
