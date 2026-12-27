"""Local evidence for exact media bytes under a single verified repository identity.

Machine results may cross workflows only after *all* content checks succeed.
Human decisions are separate, bind the audience, and never dismiss rule hits.
"""
from hashlib import sha256
from importlib.metadata import PackageNotFoundError, version
import json
import os
from pathlib import Path
import re
import sys
import tempfile

MANUAL = {'motion-audio': 'audio', 'motion-visual': 'visual'}
HEX = re.compile('[a-f0-9]{64}')


def token(*items):
    return sha256(json.dumps(items, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def public_prefix(slug):
    return 'public-' + token(slug) + '-'


def versions():
    values = [sys.version, sys.platform]
    if hasattr(sys, 'getwindowsversion'):
        values.append(list(sys.getwindowsversion()))
    for dist in ('av', 'Pillow', 'numpy', 'opencv-python', 'opencv-python-headless',
                 'opencv-contrib-python', 'opencv-contrib-python-headless'):
        try:
            values.append([dist, version(dist)])
        except PackageNotFoundError:
            pass
    return values


def signature(root, tools):
    # A checkout must never supply positive decisions, even when a script is
    # called from source. Include local OCR, decoder, detector and rule versions.
    if (root / 'scripts/install.py').exists() or not (root / 'engine/audit.py').is_file():
        return ''
    values = versions()
    for folder in ('scripts', 'engine', 'rulesets'):
        for p in sorted((root / folder).iterdir()):
            if p.suffix in ('.py', '.ps1') and not p.name.startswith('test_'):
                values.append([folder, p.name, sha256(p.read_bytes()).hexdigest()])
    # configuration() has already verified the file hashes against local.json.
    cfg = json.loads((root / 'local.json').read_text('utf-8-sig'))
    for key in sorted(tools):
        values.append([key, cfg['tools'][key]['sha256']])
    return token('motion-v1', values)


class Store:
    def __init__(self, root, slug, policy):
        self.folder = root / 'motion-evidence'
        self.enabled = bool(slug and policy)
        self.context = token('motion', slug, policy)
        self.prefix = public_prefix(slug)

    def key(self, kind, digest):
        return token(self.context, kind, digest)

    def _path(self, key):
        if not self.enabled or not HEX.fullmatch(key.removeprefix(self.prefix)):
            raise ValueError('no installed review context')
        path = self.folder / (key + '.json')
        for p in (self.folder, path):
            if (p.is_symlink() or p.resolve() != p or
                    (p.exists() and getattr(p.lstat(), 'st_file_attributes', 0) & 1024)):
                raise ValueError('unsafe evidence path')
        return path

    def read(self, key):
        if not self.enabled:
            return None
        try:
            path = self._path(key)
            if not path.is_file() or path.stat().st_size > 2048:
                return None
            value, seal = json.loads(path.read_bytes())
            if seal == token(self.context, key, value):
                return value
        except (OSError, ValueError, TypeError, RecursionError):
            pass
        return None

    def write(self, key, value):
        if not self.enabled:
            return
        path = self._path(key)
        self.folder.mkdir(mode=0o700, exist_ok=True)
        body = json.dumps([value, token(self.context, key, value)]).encode()
        with tempfile.NamedTemporaryFile(dir=self.folder, prefix='.review-', delete=False) as temp:
            temp.write(body)
        os.replace(temp.name, self._path(key))

    def clean(self, key):
        row = self.read(key)
        if (isinstance(row, dict) and set(row) == {'views', 'unique', 'codes'}
                and type(row['views']) is int and type(row['unique']) is int
                and 1 <= row['unique'] <= row['views'] <= 15000
                and isinstance(row['codes'], list)
                and all(isinstance(code, str) and code in MANUAL for code in row['codes'])):
            return row
        return None

    def decision(self, key, audience, category):
        prefix = self.prefix if audience == 'public' else ''
        return prefix + token('decision', key, audience, category)

    def approved(self, key, audience, category):
        return self.read(self.decision(key, audience, category)) == 'checked'

    def approve(self, key, audience, category):
        if category not in MANUAL.values() or audience not in ('public', 'private'):
            raise ValueError('unreviewable evidence')
        self.write(self.decision(key, audience, category), 'checked')
