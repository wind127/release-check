"""Exact, local decisions for checked test fixtures and third-party notices."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import tempfile

STORE = 'text-reviews.json'
SECONDARY = dict(zip(('guard-path', 'guard-contact', 'guard-secret', 'guardian-secret'),
                     ('local_path', 'email', 'secret_value', 'credential_url')))
HEX = re.compile('[0-9a-f]{64}')
TEST = re.compile(r'(?:^|[/_.-])(?:tests?|spec|smoke|fixtures?)(?:[/_.-]|$)', re.I)


def digest(*parts):
    return sha256(json.dumps(parts, ensure_ascii=True, separators=(',', ':')).encode()).hexdigest()


def _bucket(name):
    if not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,38}/[a-z0-9_.-]{1,100}', name) or name.endswith(('.', '.git')):
        raise ValueError('invalid review target')
    return digest('github.com', name)


def _read(root):
    path = root / STORE
    if path.is_symlink() or path.resolve() != path:
        raise ValueError('unsafe review store')
    if not path.exists():
        return {}
    info = path.lstat()
    if not path.is_file() or info.st_size > 8_000_000 or getattr(info, 'st_file_attributes', 0) & 1024:
        raise ValueError('unsafe review store')
    doc = json.loads(path.read_bytes())
    if doc.get('version') != 1 or not isinstance(doc.get('repositories'), dict):
        raise ValueError('invalid review store')
    for key, rows in doc['repositories'].items():
        if not HEX.fullmatch(key) or not isinstance(rows, list) or not all(HEX.fullmatch(x) for x in rows):
            raise ValueError('invalid review entry')
    return doc['repositories']


def policy_rows(root, name):
    return set(_read(root).get(_bucket(name), []))


def record(root, name, previous, additions):
    """Only the installed copy can write. Reject concurrent changes and partial tickets."""
    if (root / 'scripts/install.py').exists() or not (root / 'local.json').is_file():
        raise ValueError('installed skill required')
    bucket = _bucket(name)
    lock = root / '.preflight-text.lock'
    lock.open('xb').close()
    try:
        rows = _read(root)
        if set(rows.get(bucket, [])) != previous:
            raise ValueError('repeat after changed decisions')
        rows[bucket] = sorted(previous | additions)
        data = json.dumps(dict(version=1, repositories=rows), sort_keys=True).encode()
        if len(data) > 8_000_000:
            raise ValueError('review store full')
        with tempfile.NamedTemporaryFile(dir=root, prefix='.preflight-text-', delete=False) as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.replace(out.name, root / STORE)
    finally:
        lock.unlink()



def reason(name, lines, index, code, text):
    """Return a review category, never an approval. Check whole lines, including duplicates."""
    import fixture_review
    import script_review

    if name.lower().endswith('.py'):
        return fixture_review.reason(name, lines, index, code, text)
    candidate = script_review.reason(name, lines, index, code, text)
    if candidate:
        return candidate
    code = SECONDARY.get(code, code)
    if code not in ('email', 'auth_header', 'local_path', 'secret_value', 'private_ip', 'credential_url'):
        return None
    line = lines[index].strip()
    if len(line) > 512:
        return None
    if code == 'email':
        # A reviewer must additionally compare the exact notice with its upstream license.
        if (re.search(r'(?i)(?:^|/)(?:third[-_]party/|licenses?/|licen[sc]e\b|notice\b)', name)
                and re.fullmatch(r'(?i)copyright\s+(?:\(c\)\s*)?[12]\d{3}(?:[-, 0-9]*)[^@<>]{1,100}<[^@<>\s]+@[^@<>\s]+>', line)
                and re.search(r'(?i)permission (?:is hereby granted|to use, copy, modify)|redistribution and use', text)):
            return 'upstream-notice'
        return None
    if not TEST.search(name):
        return None
    after = '\n'.join(lines[index + 1:index + 13])
    before = '\n'.join(lines[max(0, index - 12):index])
    if code == 'auth_header':
        check = re.fullmatch(r"""assert\.(?:equal|strictEqual)\(\w+\.headers\.authorization, ['"]Bearer ([a-z]{3,12}-[a-z]{3,12})['"]\);?""", line)
        if (check and 'http.createServer(' in text
                and re.search(r"""\.listen\(0,\s*['"](?:127\.0\.0\.1|localhost)['"]""", text)):
            literal = re.escape(check[1])
            if (re.search(r"""\.fill\(['"]""" + literal + r"""['"]\)""", text)
                    and re.search(r"""assert\.ok\(![^\n]*\.includes\(['"]""" + literal + r"""['"]\)""", text)):
                return 'mock-authorization'
    if code == 'secret_value':
        check = re.fullmatch(r"""const (\w+) = ['"]((?:fictional|dummy|fixture|mock)-(?:secret|token|password|value))['"];?""", line)
        if (check and re.search(r'key:\s*' + re.escape(check[1]) + r'\b', after)
                and any('assert.doesNotMatch(' in s and check[2] in s for s in after.splitlines())):
            return 'synthetic-secret'
    if code in ('private_ip', 'credential_url'):
        ip = r"""['"]http://192\.168\.[01]\.1['"]"""
        example_host = r'(?:localhost|example\.(?:org|net|com))'
        example_auth = r'(?:user|demo):(?:secret|pass|password)'
        invalid = rf"""['"]https://{example_auth}@{example_host}['"]"""
        literal = ip if code == 'private_ip' else invalid
        negative = re.fullmatch(r'(?:await )?assert\.rejects\(\w+\(' + literal + r'\), /HTTPS/\);?', line)
        if negative or (re.fullmatch(literal + ',?', line)
                and re.search(r'for \(const \w+ of \[', before)
                and re.search(r'\]\)\s*assert\.throws\(\(\) => \w+\(\w+\), /HTTPS/\)', after)):
            return 'rejection-case'
    if (code == 'local_path' and name.lower().endswith('.ps1')
            and re.fullmatch(r"""(?i)\$(?:old|mock|fake|test)\w* = ['"][a-z]:\\(?!users?\\|home\\)[a-z0-9_-]{1,32}\\[\w.-]+\.exe['"]""", line)
            and re.search(r'(?i)Assert-\w*Failure\s*\{', after)):
        return 'mock-install'
    return None
