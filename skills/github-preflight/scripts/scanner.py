"""Offline gate over exact Git objects and explicit release inputs."""
from collections import Counter
from hashlib import sha256
from pathlib import Path, PurePosixPath
import json
import os
import re
import stat
import sys
import tempfile

import checks
from privacy_tools import PrivacyRules

SKILL = Path(__file__).resolve().parents[1]
ENGINE = SKILL / 'engine' if (SKILL / 'engine').is_dir() else SKILL.parents[1]
sys.path.insert(0, str(ENGINE))
import audit
import archives


def fingerprint(path):
    return audit.file_hash(Path(path))


def configuration():
    cfg = json.loads((SKILL / 'local.json').read_text('utf-8-sig'))
    tools = {}
    for name, spec in cfg['tools'].items():
        path = Path(spec['path'])
        if not path.is_absolute() or not path.is_file() or fingerprint(path) != spec['sha256']:
            raise ValueError('tool-integrity')
        tools[name] = path
    if not {'gitleaks', 'actionlint', 'lychee', 'zizmor', 'guard', 'guardian'} <= tools.keys():
        raise ValueError('missing-tools')
    scratch = Path(cfg['scratch'])
    if not scratch.is_absolute() or not scratch.is_dir():
        raise ValueError('scratch')
    tempfile.tempdir = str(scratch)
    return tools, set(cfg.get('reviewed', []))


def plain(path):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 1024
            or info.st_size > archives.MAX_INPUT):
        raise ValueError('unreadable')
    raw = path.read_bytes()
    if len(raw) != info.st_size or fingerprint(path) != audit.digest(raw):
        raise ValueError('input-changed')
    return raw


def safe_place(root, name):
    # Never materialize a symlink, an NTFS stream, a reserved name or a Git dir.
    names = name.split('/')
    if ('\\' in name or ':' in name or any(
            not x or x in ('.', '..') or x.lower() == '.git' or x.endswith((' ', '.'))
            or (os.name == 'nt' and Path(x).is_reserved()) for x in names)):
        raise ValueError('unsafe-name')
    dest = root.joinpath(*names)
    dest.parent.mkdir(parents=True, exist_ok=True)
    if not dest.resolve().is_relative_to(root.resolve()):
        raise ValueError('unsafe-directory')
    return dest


def export(entries, root):
    total = 0
    for name, data in entries:
        total += len(data)
        if total > 1024 * 1024 * 1024:
            raise ValueError('snapshot-size')
        with safe_place(root, name).open('xb') as stream:
            stream.write(data)


class Gate:
    def __init__(self, tools, reviewed, scratch):
        self.tools = tools
        self.privacy = PrivacyRules(tools)
        self.reviewed = reviewed
        self.scratch = Path(scratch)
        self.expanded = self.scratch / 'members'
        self.expanded.mkdir()
        self.findings = {}
        self.notes = Counter()
        self.counts = Counter()
        self.scanned = set()
        self.expanded_size = 0
        self.scope = sha256()
        self.engine = audit.Audit()
        self.origins = {}
        self.unreviewable = set()
        self.attachments = {}
        self.manifests = []

    def add(self, code, key='', line=0, allow_review=False):
        if code.startswith('note:'):
            self.notes[code[5:]] += 1
            return
        allow_review = allow_review and key not in self.unreviewable
        key_id = sha256((key + '\0' + code).encode()).hexdigest()
        if allow_review and key_id in self.reviewed:
            self.notes['reviewed-' + code] += 1
            return
        hit = {'code': code, 'id': key_id, 'line': line, 'reviewable': allow_review}
        if key in self.origins:
            hit['object'] = self.origins[key]
        self.findings.setdefault(key_id, hit)

    def external(self, codes):
        for code in codes:
            self.add(code)

    def text(self, key, text, path='', primary=True, reviewable=True):
        if primary:
            for code, line in audit.get_findings(text):
                level = audit.CHECKS[code][0]
                self.add('note:' + code if level == 'note' else code, key, line,
                         reviewable and level in ('review', 'stop'))
        for code in self.privacy.check(text, path):
            self.add(code, key, allow_review=reviewable)

    def metadata(self, kind, data, oid=''):
        key = kind + ':' + audit.digest(data)
        if oid:
            self.origins[key] = oid[:12]
        self.scope.update(key.encode())
        self.counts[kind] += 1
        text = data.decode('utf-8')
        if kind in ('identity', 'commit', 'tag'):
            needed = {'tagger'} if kind == 'tag' else {'author', 'committer'}
            seen = set()
            for line in text.partition('\n\n')[0].splitlines():
                field = line.partition(' ')[0]
                if field in ('author', 'committer', 'tagger'):
                    seen.add(field)
                    if not re.fullmatch(r'[^<>\s]+ [^<>]*<[^<>\s@]+@users\.noreply\.github\.com> \d+ [+-]\d{4}', line, re.I):
                        self.add('identity-' + field, key)
            if not needed <= seen:
                self.add('identity-incomplete', key)
        self.text(key, text, reviewable=False)
        if kind in ('message', 'title'):
            self.member(data)

    def file(self, name, data, oid='', artifact=False):
        digest = audit.digest(data)
        key = sha256(name.encode() + b'\0' + digest.encode()).hexdigest()
        self.scope.update(key.encode())
        if key in self.scanned:
            return
        self.scanned.add(key)
        self.counts['asset' if artifact else 'file'] += 1
        self.origins[key] = oid[:12] if oid else digest[:12]
        if data.startswith(b'version https://git-lfs.github.com/spec/'):
            self.add('lfs-content-unchecked', key)
        engine = self.engine
        pid = str(len(engine.packages) + 1)
        # Use Release Check's actual file and archive APIs, including metadata,
        # image OCR, member limits, embedded bundles and checksum manifests.
        with tempfile.TemporaryDirectory(dir=self.scratch) as folder:
            leaf = PurePosixPath(name).name
            manifest = artifact and leaf.lower().endswith(('.sha256', 'sha256sums', 'sha256sums.txt'))
            dest = safe_place(Path(folder), 'checksum-list.txt' if manifest else leaf)
            dest.write_bytes(data)
            engine.add(dest)
        pkg = engine.packages[-1]
        pkg['_key'] = key
        if artifact or pkg['counts']['archive'] or len(data) > 8 * 1024 * 1024:
            self.unreviewable.add(key)
        if artifact:
            self.attachments.setdefault((leaf,), []).append(digest)
            if manifest:
                if len(data) >= audit.MIB or not data.strip():
                    self.add('checksum_gap', key)
                else:
                    self.manifests.append(((pkg, 'manifest', digest, False), (leaf,), data))
        engine.name((pkg, 'path', digest, False), name)
        if pkg['id'] != 'P' + pid.zfill(2) or pkg['sha'] != digest:
            self.add('read-error', key)
        self.text(key, '', name, primary=False)
        for chain, kind, raw in archives.walk(PurePosixPath(name).name, data):
            if kind not in ('file', 'meta'):
                continue
            if kind == 'file' and (artifact or len(chain) > 1):
                self.member(raw)
            try:
                text = audit.decode(raw) if len(raw) <= 8 * 1024 * 1024 else None
            except UnicodeError:
                text = None
            if text is not None:
                self.text(key, text, chain[-1], primary=False)

    def member(self, data):
        self.expanded_size += len(data)
        if self.expanded_size > 1024 * 1024 * 1024:
            raise ValueError('expanded-limit')
        dest = self.expanded / audit.digest(data)
        if not dest.exists():
            dest.write_bytes(data)

    def history(self, records):
        for kind, oid, name, data in records:
            if kind == 'blob':
                self.file(name, data, oid)
            else:
                self.metadata(kind, data, oid)

    def snapshot(self, entries, changed=None, directory_scan=False):
        with tempfile.TemporaryDirectory(dir=self.scratch) as directory:
            folder = Path(directory)
            export(entries, folder)
            self.external(checks.check_snapshot(self.tools, folder, changed))
            if directory_scan:
                self.external(checks.run_gitleaks(self.tools, folder, 'dir'))

    def finish(self):
        if self.expanded_size:
            self.external(checks.run_gitleaks(self.tools, self.expanded, 'dir'))
        from collections import defaultdict
        self.engine.manifests(defaultdict(list, self.attachments), self.manifests)
        report = self.engine.finish()
        packages = {p['id']: p['_key'] for p in report['packages']}
        for group in report['groups']:
            code, level = group['code'], group['level']
            for package, _ in group['locations']:
                self.add('note:' + code if level == 'note' else code, packages[package],
                         next(iter(group['lines']), 0), level in ('review', 'stop') and code != 'checksum')
        return {'result': 'BLOCK' if self.findings else 'PASS', 'counts': dict(self.counts),
                'scope': self.scope.hexdigest(), 'issues': list(self.findings.values()),
                'notes': dict(self.notes)}
