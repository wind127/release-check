"""Resolve reviewed site layouts inside a fresh copy of an exact Git snapshot.

No settings, scripts, selectors or exemptions are loaded from the checkout.
All pages still go through the pinned offline checker, including fragments.
"""
from hashlib import sha256
from html.parser import HTMLParser
from pathlib import Path
import json
import re
import shutil
import stat

HEX = re.compile(r'[0-9a-f]{64}')
LIMIT = 1024 * 1024 * 1024


def require(condition):
    if not condition:
        raise ValueError('unverified-site-input')


def digest(data):
    return sha256(data).hexdigest()


def file_hash(p):
    s = p.lstat()
    require(stat.S_ISREG(s.st_mode) and not getattr(s, 'st_file_attributes', 0) & 1024)
    require(0 <= s.st_size <= LIMIT)
    h = sha256()
    with p.open('rb') as f:
        for b in iter(lambda: f.read(1024 * 1024), b''):
            h.update(b)
    require(s.st_size == p.stat().st_size)
    return h.hexdigest()


def tree(root):
    hashes = {}
    for p in root.rglob('*'):
        require(not p.is_symlink() and not getattr(p.lstat(), 'st_file_attributes', 0) & 1024)
        if not p.is_dir():
            hashes[p.relative_to(root).as_posix()] = file_hash(p)
    raw = json.dumps(sorted(hashes.items()), ensure_ascii=False, separators=(',', ':')).encode()
    return digest(raw), hashes


def context(root, origin, cfg_path):
    if not origin or not cfg_path.exists():
        return None
    require(not cfg_path.is_symlink() and cfg_path.is_file() and cfg_path.stat().st_size < 4000000)
    cfg = json.loads(cfg_path.read_text('utf-8-sig'))
    manifests = cfg.get('snapshotReviews', {})
    remote = digest(origin)
    if remote not in manifests:
        return None
    key, hashes = tree(root)
    spec = manifests[remote].get(key)
    if spec is None:
        return None  # Ordinary, unmodified checks. Nothing has been approved for this tree.
    require(set(spec) == {'pages', 'privacy'})
    require(not (set(spec['pages']) - hashes.keys()))
    return remote, key, hashes, spec


def scope_id(remote, key, finding, code, line):
    return digest(('\0'.join(('v2', remote, key, finding, code, str(line)))).encode())


def verify_privacy(ctx, root, audit, privacy):
    """Require exactly one occurrence in the complete immutable source for each review."""
    if not ctx:
        return
    _, _, hashes, spec = ctx
    for item in spec['privacy']:
        name, code, where = item['file'], item['code'], item['line']
        require(type(where) is int and where > 0)
        require(code in {'secret_value', 'contact', 'guard-secret'})
        text = checked_asset(root, name, hashes).read_bytes().decode('utf-8-sig')
        if code == 'guard-secret':
            require(code not in privacy.check('', name))
            lines = [i for i, line in enumerate(text.splitlines(), 1)
                     if code in privacy.check(line, name)]
        else:
            lines = [i for c, i in audit.get_findings(text) if c == code]
        require(lines == [where])


def confirm(ctx, findings, notes, scope):
    if not ctx:
        return
    remote, key, hashes, spec = ctx
    for record in spec['privacy']:
        path, code, line = record['file'], record['code'], record['line']
        require(path in hashes and code in {'secret_value', 'contact', 'guard-secret'})
        require(type(line) is int and line > 0)
        source = digest((path + '\0' + hashes[path]).encode())
        fid = digest((source + '\0' + code).encode())
        f = findings.get(fid)
        if not f or not f['reviewable'] or f['code'] != code or f['line'] != (0 if code == 'guard-secret' else line):
            continue
        token = scope_id(remote, key, fid, code, line)
        if token == record['approval']:
            scope.update(b'review-v2:' + token.encode())
            notes['reviewed-scoped-' + code] += 1
            del findings[fid]


class References(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.paths = []
        self.anchors = []
        self.sections = {}
        self.ids = set()
        self.feed(html)
        self.close()

    def handle_starttag(self, tag, attrs):
        d = dict(attrs)
        if tag == 'base':
            raise ValueError('unverified-base')
        if d.get('id'):
            self.ids.add(d['id'])
        if tag == 'div' and 'data-page' in d and 'id' not in d:
            self.sections.setdefault(d['data-page'], []).append(self.get_starttag_text())
        for name, value in attrs:
            if name not in ('href', 'src', 'poster') or not value:
                continue
            if value.startswith('#'):
                self.anchors.append((value, d.get('data-nav')))
            elif value.startswith('/') and not value.startswith('//'):
                self.paths.append(value)
            elif value.startswith('./'):
                self.paths.append(value)


def safe(root, rel):
    require(isinstance(rel, str) and re.fullmatch(r'[A-Za-z0-9_@./+-]+', rel))
    require(all(v not in ('', '.', '..') and v.lower() != '.git' and not v.endswith('.')
                and not Path(v).is_reserved() for v in rel.split('/')))
    p = root.joinpath(*rel.split('/'))
    require(p.resolve().is_relative_to(root.resolve()))
    return p


def checked_asset(root, rel, digest_map):
    require(rel in digest_map)
    p = safe(root, rel)
    require(file_hash(p) == digest_map[rel] and p.stat().st_size > 0)
    return p


def materialize(snapshot, work, name, ctx):
    """Project only audited mappings. Keep the source, all URLs and the Git tree intact."""
    _, _, hashes, spec = ctx
    rule = spec['pages'][name]
    require(name.lower().endswith(('.html', '.htm')))
    page = checked_asset(snapshot, name, hashes)
    html = page.read_bytes().decode('utf-8')
    refs = References(html)
    folder = work / digest(name.encode())
    # Preserve the complete directory structure for ordinary relative links.
    shutil.copytree(snapshot, folder)
    dst = safe(folder, name)
    docroot = dst.parent
    require(sorted(refs.paths) == sorted(rule['links']))
    require(set(refs.paths) == set(rule['targets']))
    for uri in refs.paths:
        rel = uri[2:] if uri.startswith('./') else uri[1:]
        local = safe(docroot, rel)
        target = rule['targets'][uri]
        require(HEX.fullmatch(target['sha256']))
        if 'installed' in target:
            # Individually inspected dependency, independently tied to this lockfile.
            require(rel.startswith('node_modules/') and rel.endswith('.woff2'))
            checked_asset(snapshot, target['lockfile'], hashes)
            src = Path(target['installed'])
            require(src.is_absolute() and not src.resolve().is_relative_to(snapshot.resolve()))
            require(src.as_posix().endswith('/' + rel))
            require(src.stat().st_size and file_hash(src) == target['sha256'])
        else:
            candidate = target['source']
            wanted = local.relative_to(folder).as_posix()
            public = (docroot / 'public' / rel).relative_to(folder).as_posix()
            require(candidate in {wanted, public})
            src = checked_asset(snapshot, candidate, hashes)
            require(hashes[candidate] == target['sha256'])
        if not local.exists():
            local.parent.mkdir(parents=True, exist_ok=True)
            with src.open('rb') as inp, local.open('xb') as out:
                shutil.copyfileobj(inp, out)
        require(file_hash(local) == target['sha256'])
    for route in rule['routes']:
        # A declared fragment must select one existing view using a reviewed router.
        key = route['key']
        require(re.fullmatch(r'[a-z][a-z0-9_-]*', key) and key not in refs.ids)
        require(refs.anchors.count(('#' + key, key)) == 1)
        require(len(refs.sections.get(key, [])) == 1)
        tag = refs.sections[key][0]
        require(tag.startswith('<div ') and html.count(tag) == 1)
        script = checked_asset(snapshot, route['router'], hashes)
        require(route['router'] in {v.get('source') for v in rule['targets'].values()})
        js = script.read_text('utf-8')
        require(key + ":{hash:'#" + key + "'" in js and 'navigationFromHash(location.hash)' in js
                and 'page.dataset.page!==key' in js and "addEventListener('hashchange'" in js)
        # Expose the verified data-page on its actual element to the static fragment checker.
        html = html.replace(tag, '<div id="' + key + '" ' + tag[5:], 1)
    if rule['routes']:
        dst.write_bytes(html.encode('utf-8'))
    return dst, docroot
