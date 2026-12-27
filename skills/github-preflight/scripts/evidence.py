"""Local, content-specific secondary analysis. No input from the checkout."""
from hashlib import sha256
from pathlib import Path
import json
import re

from icon_frames import visual_digest
from media_review import simple_svg, uniform_png


def key(*values):
    return sha256(json.dumps(values, separators=(',', ':'), ensure_ascii=True).encode()).hexdigest()


def load_records(path):
    if not path.exists():
        return {}
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 4_000_000:
        raise ValueError('invalid evidence store')
    rows = json.loads(path.read_text('utf-8-sig'))
    if not isinstance(rows, list):
        raise ValueError('invalid records')
    result = {}
    for item in rows:
        token = item.get('id', '')
        if not re.fullmatch('[a-f0-9]{64}', token) or token in result:
            raise ValueError('bad record key')
        result[token] = item
    return result


def image_record(loc, raw):
    pkg, place, digest, _ = loc
    if sha256(raw).hexdigest() != digest:
        raise ValueError('image changed')
    pixels, possible = visual_digest(raw)
    # The package key binds the complete path and the entire original object.
    # Place is the precise archive index chain and/or ICO frame index.
    record = dict(object_key=pkg['_key'], location=place, sha256=digest,
                  rgba=pixels, category='ocr_empty', version=1,
                  inspected=['light', 'dark', 'unmasked-rgb', 'no-private-content',
                             'qr-geometry-checked' if possible else 'no-qr'])
    return dict(id=key(record), **record)


class Evidence:
    executable = None
    opaque = None
    simple_svg = staticmethod(simple_svg)
    uniform_png = staticmethod(uniform_png)

    def __init__(self, skill, scope):
        self.scope = scope
        self.visual = load_records(Path(skill) / 'visual-reviews.json')
        self.approved = load_records(Path(skill) / 'runtime-reviews.json')
        self.rows = load_records(Path(skill) / 'nested-reviews.json')
        self.active = {}

    def prepare(self, obj, data, project):
        """Only a sealed artifact can use proofs. Never import or run project code."""
        if not obj.startswith('asset:') or obj[6:] not in self.approved:
            return {}
        # Optional private verifier, installed separately. No checkout-supplied modules.
        import runtime_proof
        if Path(runtime_proof.__file__).resolve() != Path(__file__).resolve().with_name('runtime_proof.py'):
            raise ValueError('untrusted verifier')
        make_record = runtime_proof.make_record
        a = self.approved[obj[6:]]
        if a['package'] != sha256(data).hexdigest() or obj in self.active:
            raise ValueError('artifact changed')
        proof = make_record(data, project)
        seal = canonical_hash(proof)
        expected = {i for i, row in self.rows.items() if row['object_key'] == obj}
        if (seal != a['proof'] or proof['package_sha256'] != a['package']
                or canonical_hash(sorted(expected)) != a['reviews'] or a['version'] != 1):
            raise ValueError('incomplete runtime proof')
        self.scope.update(b'runtime-v1:' + canonical_hash(a).encode())
        self.active[obj] = (dict(proof['binaries']), expected)
        return proof['exports']

    def binary(self, obj, chain, digest):
        if obj not in self.active or not chain or any('!' in n for n in chain):
            return False
        remaining = self.active[obj][0]
        name = '!'.join(chain)
        if remaining.get(name) != digest:
            return False
        del remaining[name]
        return True

    def reviewed(self, obj, chain, digest, code, line, source):
        # Never take a blanket decision for an archive, group, path or rule.
        if obj not in self.active or not chain or source not in ('zip', 'expanded'):
            return False
        if code not in ('email', 'guard-contact', 'local_path', 'guard-path',
                        'credential_url', 'secret_value', 'private_ip', 'guard-secret',
                        'guardian-secret', 'guardian-sensitive-file'):
            return False
        if line <= 0 and not (line == 0 and source == 'expanded'
                              and code == 'guardian-sensitive-file'):
            return False
        item = dict(object_key=obj, member=canonical_hash(chain), sha256=digest,
                    category=code, line=line, source=source, version=1)
        token = canonical_hash(item)
        if self.rows.get(token) != dict(id=token, **item):
            return False
        self.active[obj][1].discard(token)
        self.scope.update(b'nested-v1:' + token.encode())
        return True

    def complete(self):
        return all(not binary and not rows for binary, rows in self.active.values())

    def image(self, loc, raw):
        try:
            record = image_record(loc, raw)
        except Exception:
            return False
        if self.visual.get(record['id']) != record:
            return False
        self.scope.update(b'visual-v1:' + record['id'].encode())
        return True


def canonical_hash(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
