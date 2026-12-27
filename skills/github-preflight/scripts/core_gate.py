"""Offline default. Only inspect names, Git identities, text and credential patterns."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import stat
import sys
import tempfile

import checks

ROOT = Path(__file__).resolve().parents[1]
# Use the shared Release Check rules in a source checkout and the bundled
# copy in an installation. Never search the inspected repository.
ENGINE = ROOT.parents[1] if (ROOT / 'scripts/install.py').is_file() else ROOT / 'engine'
sys.path.insert(0, str(ENGINE))
from rules import scan_text


def configuration():
    cfg = json.loads((ROOT / 'local.json').read_text('utf-8-sig'))
    spec = cfg['tools']['gitleaks']
    exe, scratch = Path(spec['path']), Path(cfg['scratch'])
    if not exe.is_absolute() or sha256(exe.read_bytes()).hexdigest() != spec['sha256']:
        raise ValueError('gitleaks-integrity')
    if not scratch.is_absolute() or not scratch.is_dir():
        raise ValueError('scratch')
    tempfile.tempdir = str(scratch)
    return {'gitleaks': exe}, set(cfg.get('reviewed', []))


def regular(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 1024:
        raise ValueError('regular file required')
    return info.st_size, info.st_mtime_ns, info.st_ino


def copy_input(source, folder):
    """Use a bounded-memory private copy for both review and upload."""
    before = regular(source)
    if (not source.name or ':' in source.name or '\\' in source.name
            or source.name.endswith((' ', '.')) or source.is_reserved()):
        raise ValueError('unsafe file name')
    dest = folder / source.name
    folder.mkdir(parents=True, exist_ok=True)
    with source.open('rb') as inp, dest.open('xb') as out:
        for chunk in iter(lambda: inp.read(1024 * 1024), b''):
            out.write(chunk)
    if regular(source) != before or dest.stat().st_size != before[0]:
        raise ValueError('input changed')
    return dest


def encoding(data):
    if data.startswith((b'\xff\xfe\0\0', b'\0\0\xfe\xff')):
        return 'utf-32'
    if data.startswith((b'\xff\xfe', b'\xfe\xff')):
        return 'utf-16'
    if b'\0' not in data:
        return 'utf-8-sig'
    if data.startswith((b'MZ', b'GIF87a', b'GIF89a', b'\x89PNG', b'PK\3\4')) or data[4:8] == b'ftyp':
        return None
    # Windows tools can emit UTF-16 without a BOM. Uneven NUL distribution
    # distinguishes these strings from opaque binary data.
    even, odd = data[::2].count(0), data[1::2].count(0)
    if max(even, odd) >= 3 and max(even, odd) >= 5 * min(even, odd):
        return 'utf-16-le' if odd > even else 'utf-16-be'
    if not data.rstrip(b'\0') or any(c < 32 and c not in (0, 9, 10, 13) for c in data):
        return None
    return 'utf-8-sig' if even + odd <= max(2, len(data) // 128) else None


def decode(data):
    codec = encoding(data[:8192])
    if not codec:
        return None
    try:
        return data.decode(codec).replace('\0', '\n')
    except UnicodeError:
        return data.decode('gb18030', errors='replace').replace('\0', '\n')


class CoreGate:
    deep = False

    def __init__(self, tools, reviewed, scratch):
        self.tools, self.reviewed = tools, reviewed
        self.extra = Path(scratch) / 'text'
        self.scope = sha256(b'github-preflight/core-v1\0')
        self.counts, self.notes, self.issues = Counter(), Counter(), {}
        self.seen = set()
        self.origin = b''

    def add(self, code, key='', line=0, reviewable=False):
        stamp = sha256((key + '\0' + code).encode()).hexdigest()
        if reviewable and stamp in self.reviewed:
            self.notes['reviewed-' + code] += 1
            return
        self.issues.setdefault(stamp, dict(code=code, line=line, id=stamp))

    def external(self, codes):
        for code in codes:
            self.add(code)

    def text(self, key, text, reviewable=False, extra=False):
        for code, line in scan_text(text):
            if code != 'example':
                self.add(code, key, line, reviewable)
        # Git's patch scan does not cover messages, annotated tags or release inputs.
        if extra and text:
            self.extra.mkdir(exist_ok=True)
            with (self.extra / 'inputs.txt').open('ab') as stream:
                stream.write(text.encode('utf-8') + b'\n\n')

    def metadata(self, kind, data, oid=''):
        key = kind + ':' + sha256(data).hexdigest()
        self.scope.update(key.encode())
        self.counts[kind] += 1
        text = data.decode('utf-8-sig')
        if kind in ('identity', 'commit', 'tag'):
            needed = {'tagger'} if kind == 'tag' else {'author', 'committer'}
            for line in text.partition('\n\n')[0].splitlines():
                field = line.partition(' ')[0]
                if field in ('author', 'committer', 'tagger'):
                    needed.discard(field)
                    if not re.fullmatch(r'[^<>\s]+ [^<>]*<[^<>\s@]+@users\.noreply\.github\.com> \d+ [+-]\d{4}', line, re.I):
                        self.add('identity-' + field, key)
            if needed:
                self.add('identity-incomplete', key)
        self.text(key, text, extra=kind != 'identity')

    def inspect(self, name, digest, text, role='file', converted=False):
        key = sha256(name.encode() + b'\0' + digest.encode()).hexdigest()
        if role != 'file':
            key = role + ':' + key
        self.scope.update(key.encode())
        if key in self.seen:
            return
        self.seen.add(key)
        self.counts[role] += 1
        if (Path(name).name.lower() in {'.env', '.git-credentials', 'id_rsa', 'id_ed25519', '.netrc'}
                or name.lower().endswith(('.pfx', '.p12', '.kdbx'))):
            self.add('sensitive-filename', key)
        self.text(key, name, role == 'file')
        if text is None:
            self.notes['binary-content-not-inspected'] += 1
        else:
            self.text(key, text, role == 'file', extra=converted or role != 'file')

    def file(self, name, data, oid=''):
        self.inspect(name, sha256(data).hexdigest(), decode(data), converted=b'\0' in data)

    def path(self, path, role='asset'):
        before = regular(path)
        digest = sha256()
        with path.open('rb') as inp:
            first = inp.read(8192)
            binary = encoding(first) is None
            if binary:
                digest.update(first)
                for chunk in iter(lambda: inp.read(1024 * 1024), b''):
                    digest.update(chunk)
                text = None
            else:
                data = first + inp.read()
                digest.update(data)
                text = decode(data)
            if inp.tell() != before[0] or regular(path) != before:
                raise ValueError('input changed')
        if role == 'notes' and text is None:
            raise ValueError('text notes required')
        self.inspect(path.name, digest.hexdigest(), text, role)

    def history(self, records):
        for kind, oid, name, data in records:
            if kind == 'blob':
                self.file(name, data, oid)
            else:
                self.metadata(kind, data, oid)

    def finish(self):
        if self.extra.exists():
            self.external(checks.run_gitleaks(self.tools, self.extra, 'dir'))
        return dict(result='BLOCK' if self.issues else 'PASS', mode='core',
                    scope=self.scope.hexdigest(), counts=dict(self.counts),
                    issues=list(self.issues.values()), notes=dict(self.notes))
