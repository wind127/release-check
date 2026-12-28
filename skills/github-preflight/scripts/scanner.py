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
from pe_review import binary_strings, inspect_pe
import verified_sites
from privacy_tools import PrivacyRules

SKILL = Path(__file__).resolve().parents[1]
ENGINE = SKILL / 'engine' if (SKILL / 'engine').is_dir() else SKILL.parents[1]
sys.path.insert(0, str(ENGINE))
import audit
import archives
from evidence import Evidence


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
    return tools, set()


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


# Only explicit evidence gaps enter the middle tier. Unknown codes, privacy
# findings, identity failures and tool errors always take precedence.
REVIEW_CODES = frozenset({
    'svg', 'binary', 'ocr_off', 'ocr_empty', 'inline', 'media_unknown', 'media_partial',
    'ARCHIVE_UNSUPPORTED', 'embedded', 'build-source-needed',
    'media_exif', 'media_xmp', 'media_iptc', 'office_partial', 'pe-structure', 'pe-resource', 'pe-image',
    'pe-package', 'pe-packed', 'pe-debug', 'pe-portable-pdb', 'pe-overlay',
})


class Gate:
    deep = True

    def __init__(self, tools, reviewed, scratch):
        self.tools = tools
        self.privacy = PrivacyRules(tools)
        self.reviewer = None
        self.body_hits = {}
        self.scratch = Path(scratch)
        self.expanded = self.scratch / 'members'
        self.expanded.mkdir()
        self.findings = {}
        self.notes = Counter()
        self.counts = Counter()
        self.scanned = set()
        self.expanded_size = 0
        self.scope = sha256()
        self.evidence = Evidence(SKILL, self.scope)
        self.evidence.executable = self.executable
        self.evidence.opaque = self.opaque
        self.embedded = []
        self.pe_assets = set()
        self.asset_hashes = {}
        self.pe_total = 0
        self.pe_depth = 0
        self.engine = audit.Audit(evidence=self.evidence)
        self.origins = {}
        self.unreviewable = set()
        self.attachments = {}
        self.manifests = []
        self.origin = b''
        self.review_context = None
        self.snapshot_count = 0

    def bind_reviews(self, root, slug, confirmations=()):
        from core_gate import CoreGate
        from text_review import digest
        self.reviewer = CoreGate(self.tools, (), self.scratch)
        self.reviewer.bind(root, slug, confirmations)
        self.reviewer.guard_policy = digest(self.reviewer.policy,
            fingerprint(Path(__file__)), fingerprint(Path(__file__).with_name('privacy_tools.py')),
            *(fingerprint(self.tools[k]) for k in ('guard', 'guardian') if k in self.tools))
        self.scope.update(self.reviewer.scope.digest())

    def source(self, key, name, text):
        """Check plain repository files only. Never consume metadata or container findings."""
        leaf = PurePosixPath(name).name
        extra = []
        for code in self.privacy.check(text, leaf):
            if code.startswith('note:') or code in self.privacy.check('', leaf):
                self.add(code, key)
                continue
            lines = [n for n, line in enumerate(text.splitlines(), 1)
                     if code in self.privacy.check(line, leaf)]
            if not lines:
                self.add(code, key)
            extra.extend((code, n) for n in lines)
        self.reviewer.source(key, name, text, self.origins[key], extra)
        from rules import scan_text
        for code, n in scan_text(text):
            self.body_hits.setdefault((key, code), set()).add(n)

    def confirm_text(self, report):
        # Only after the complete media, tool, archive and metadata results.
        review = self.reviewer
        if (report['result'] != 'REVIEW' or not review.pending or
                {i['id'] for i in report['issues']} != set(review.issues)):
            raise ValueError('unresolved deep findings')
        checked = review.finish()
        if checked['result'] != 'PASS':
            raise ValueError('incomplete review')
        report.update(result='PASS', issues=[], levels={})
        report['notes']['recorded'] = checked['notes']['recorded']

    def add(self, code, key='', line=0, allow_review=False):
        if code.startswith('note:'):
            self.notes[code[5:]] += 1
            return
        allow_review = allow_review and key not in self.unreviewable
        key_id = sha256((key + '\0' + code).encode()).hexdigest()
        hit = {'severity': 'REVIEW' if code in REVIEW_CODES else 'BLOCK',
               'code': code, 'id': key_id, 'line': line, 'reviewable': allow_review}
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

    def nested(self, key, chain, raw, text, source):
        """Preserve every rule. An unmatched line or filename blocks the asset."""
        digest = audit.digest(raw)
        path = chain[-1]
        def record(code, line):
            if self.evidence.reviewed(key, chain, digest, code, line, source):
                self.notes['verified-nested-' + code] += 1
            else:
                self.add(code, key, line)
        if source == 'expanded':
            for code, line in audit.get_findings(text):
                record('note:' + code if audit.CHECKS[code][0] == 'note' else code, line)
        original = set(self.privacy.check(text, path))
        if not original:
            return
        found = set(self.privacy.check('', path))
        for code in sorted(found):
            record(code, 0)
        is_code = PurePosixPath(path).suffix.lower() in self.privacy.guard.CODE_EXT
        for number, line in enumerate(text.splitlines(), 1):
            hits = set()
            self.privacy._inspect(line, is_code, hits)
            found.update(hits)
            for code in sorted(hits):
                record(code, number)
        if found != original:
            self.add('privacy-inconsistent', key)

    def runtime(self, key, data):
        project = Path.cwd()
        exports = self.evidence.prepare(key, data, project)
        for rel, expected in sorted(exports.items()):
            raw = plain(project / 'build/pyc-check-verified' / rel)
            if audit.digest(raw) != expected:
                raise ValueError('runtime export changed')
            self.member(raw)
            self.counts['runtime-export'] += 1
            if rel.startswith('bytes/'):
                continue  # Reproduced from source and constants by the bound proof.
            if not rel.startswith(('sources/', 'constants/')):
                raise ValueError('unmatched runtime export')
            text = raw.decode('utf-8-sig').replace('\0', '\n')
            if b'\0' in raw:
                self.member(text.encode('utf-8'))
            self.nested(key, [rel], raw, text, 'expanded')

    def opaque(self, key, raw):
        try:
            for text in binary_strings(raw):
                self.text(key, text, reviewable=False)
                self.member(text.encode('utf-8'))
        except OverflowError:
            self.add('limited', key)

    def executable(self, key, raw, verified):
        """Analyze PE payloads inside files, archives and Git bundles without running them."""
        self.unreviewable.add(key)
        self.pe_total += len(raw)
        self.counts['executable'] += 1
        if key in self.asset_hashes and not verified:
            self.pe_assets.add(self.asset_hashes[key])
        if self.pe_depth >= 4 or self.pe_total > 256 * audit.MIB or self.counts['executable'] > 512:
            self.add('pe-limit', key)
            return
        self.scope.update(b'pe-v1:' + audit.digest(raw).encode())
        texts, members, concerns = inspect_pe(raw)
        for text in texts:
            self.text(key, text, reviewable=False)
            self.member(text.encode('utf-8'))
        for code in sorted(concerns):
            # Only a separately reproduced package can resolve opaque payloads.
            if verified and code in ('pe-package', 'pe-resource', 'pe-image', 'pe-overlay'):
                self.notes['runtime-' + code] += 1
            else:
                self.add(code, key)
        if not concerns:
            self.notes['pe-inspected'] += 1
        for suffix, body in members:
            self.pe_total += len(body)
            self.counts['embedded'] += 1
            if self.pe_total > 256 * audit.MIB or self.counts['embedded'] > 2048:
                self.add('pe-limit', key)
                return
            self.embedded.append((key, suffix, body, self.pe_depth + 1))

    def build_source(self, source_commit, record):
        """An independently captured local build receipt binds a tag to exact assets.

        A record does not dismiss another finding, including unresolved PE data.
        It must be created from the trusted build, never from a downloaded asset.
        """
        if record is None:
            if self.pe_assets:
                self.add('build-source-needed')
            return
        if record.stat().st_size > 131072:
            raise ValueError('build receipt too large')
        raw = plain(record)
        parsed = json.loads(raw.decode('utf-8-sig'))
        self.scope.update(b'build-v1:' + audit.digest(raw).encode())
        expected = sorted(self.pe_assets)
        if (not expected or not isinstance(parsed, dict)
                or parsed.get('commit') != source_commit
                or not isinstance(parsed.get('sha256'), list)
                or sorted(parsed['sha256']) != expected):
            self.add('build-source-mismatch')
        else:
            self.notes['build-source-matched'] += len(expected)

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

    def file(self, name, data, oid='', artifact=False, embedded=False):
        digest = audit.digest(data)
        key = sha256(name.encode() + b'\0' + digest.encode()).hexdigest()
        self.scope.update(key.encode())
        # Reusing a tracked name as a release input must still perform every asset check.
        if artifact:
            key = 'asset:' + key
            self.scope.update(key.encode())
        if embedded:
            key = 'embedded:' + key
            self.unreviewable.add(key)
        if key in self.scanned:
            return
        self.scanned.add(key)
        self.counts['asset' if artifact else 'file'] += 1
        self.origins[key] = oid[:12] if oid else digest[:12]
        if data.startswith(b'version https://git-lfs.github.com/spec/'):
            self.add('lfs-content-unchecked', key)
        engine = self.engine
        if artifact:
            self.asset_hashes[key] = digest
            self.runtime(key, data)
        pid = str(len(engine.packages) + 1)
        # Use Release Check's actual file and archive APIs, including metadata,
        # image OCR, member limits, embedded bundles and checksum manifests.
        with tempfile.TemporaryDirectory(dir=self.scratch) as folder:
            leaf = PurePosixPath(name).name
            manifest = artifact and leaf.lower().endswith(('.sha256', 'sha256sums', 'sha256sums.txt'))
            dest = safe_place(Path(folder), 'checksum-list.txt' if manifest else leaf)
            dest.write_bytes(data)
            engine.add(dest, object_key=key)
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
                if (self.reviewer and key not in self.unreviewable and kind == 'file'
                        and name.lower().endswith(('.py', '.ts', '.tsx', '.js', '.jsx', '.mts',
                                                   '.cts', '.mjs', '.cjs', '.ps1', '.json', '.txt'))
                        and len(chain) == 1 and raw == data and pkg['counts']['text'] == 1):
                    self.source(key, name, text)
                elif key in self.evidence.active and kind == 'file' and len(chain) > 1:
                    self.nested(key, chain[1:], raw, text, 'zip')
                else:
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
            self.snapshot_count += 1
            ctx = verified_sites.context(folder, self.origin, SKILL / 'snapshot-reviews.json')
            self.review_context = ctx if self.snapshot_count == 1 else None
            if ctx:
                verified_sites.verify_privacy(ctx, folder, audit, self.privacy)
                self.scope.update(b'site-v2:' + ctx[0].encode() + ctx[1].encode())
                self.external(checks.check_snapshot(self.tools, folder, changed, verified=ctx))
            else:
                self.external(checks.check_snapshot(self.tools, folder, changed))
            if directory_scan:
                self.external(checks.run_gitleaks(self.tools, folder, 'dir'))

    def finish(self):
        # Run the normal media, archive, text and tool checks on every extraction.
        # Defer this so recursive inspection cannot change the current package index.
        while self.embedded:
            parent, name, payload, self.pe_depth = self.embedded.pop()
            self.member(payload)
            self.file(sha256(parent.encode()).hexdigest() + '/' + name, payload, embedded=True)
        if not self.evidence.complete():
            self.add('runtime-proof-incomplete')
        if self.expanded_size:
            self.external(checks.run_gitleaks(self.tools, self.expanded, 'dir'))
        from collections import defaultdict
        self.engine.manifests(defaultdict(list, self.attachments), self.manifests)
        report = self.engine.finish()
        packages = {p['id']: p['_key'] for p in report['packages']}
        for group in report['groups']:
            code, level = group['code'], group['level']
            for package, _ in group['locations']:
                if (group['source'] == '正文' and level in ('review', 'stop')
                        and group['lines'] and self.body_hits.get((packages[package], code))
                        == set(group['lines'])):
                    continue
                self.add('note:' + code if level == 'note' else code, packages[package],
                         next(iter(group['lines']), 0), level in ('review', 'stop') and code != 'checksum')
        verified_sites.confirm(self.review_context, self.findings, self.notes, self.scope)
        if self.reviewer:
            self.notes.update(self.reviewer.notes)
            for stamp, issue in self.reviewer.issues.items():
                self.findings[stamp] = dict(issue, severity='REVIEW' if issue['reviewable'] else 'BLOCK')
        levels = Counter(item['severity'] for item in self.findings.values())
        result = 'BLOCK' if levels['BLOCK'] else 'REVIEW' if levels['REVIEW'] else 'PASS'
        return {'result': result, 'levels': dict(levels), 'counts': dict(self.counts),
                'scope': self.scope.hexdigest(), 'issues': list(self.findings.values()),
                'notes': dict(self.notes)}
