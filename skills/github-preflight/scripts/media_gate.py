"""Add media checks to normal Gate paths, including archives and embedded files."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

import scanner
from media_store import Store, signature, MANUAL, token
import target_scope

REVIEW = {'motion-track', 'motion-metadata', 'motion-gif-extension',
          'motion-gif-metadata', 'motion-qr', *MANUAL}
MAX_CLIPS = 128


def kind_of(name, raw):
    suffix = Path(name).suffix.lower()
    if raw.startswith((b'GIF87a', b'GIF89a')):
        from gif_scan import is_animated
        if is_animated(raw):
            return 'gif'
    if (raw[4:8] == b'ftyp' and raw[8:12] not in (b'avif', b'avis', b'heic', b'mif1')) or suffix in ('.mp4', '.m4v', '.mov'):
        return 'mp4'
    return None


def inspect(kind, data, folder):
    """A native decoder crash or timeout can never produce partial approval."""
    try:
        script = Path(__file__).resolve().with_name('motion_worker.py')
        process = subprocess.run(
            [sys.executable, '-I', '-B', '-X', 'utf8', str(script), kind],
            input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            cwd=folder, timeout=900, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        if process.returncode != 0 or len(process.stdout) > 48 << 20:
            raise ValueError('decoder or resource failure')
        item = json.loads(process.stdout)
        if (set(item) != {'views', 'unique', 'codes', 'texts'}
                or type(item['views']) is not int or type(item['unique']) is not int
                or not 0 <= item['unique'] <= item['views'] <= 15000
                or (not item['codes'] and not item['unique'])
                or not isinstance(item['texts'], list) or not all(isinstance(t, str) for t in item['texts'])
                or not isinstance(item['codes'], list)
                or not all(re.fullmatch('motion-[a-z-]{1,32}', c) for c in item['codes'])):
            raise ValueError('incomplete result')
        return item
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        return dict(views=0, unique=0, codes=['motion-decoder'], texts=[])


class MediaAudit(scanner.audit.Audit):
    def __init__(self, gate):
        super().__init__(evidence=gate.evidence)
        self.gate = gate

    def content(self, loc, name, raw, source, chain=()):
        # Executables, archives and bundles keep their existing priority.
        if not raw.startswith((b'MZ', b'# v2 git bundle', b'# v3 git bundle')):
            kind = kind_of(name, raw)
            if kind:
                if name.lower().endswith(('.exe', '.dll', '.pyd', '.sys', '.ocx', '.scr', '.bundle')):
                    self.gate.add('motion-type-conflict', loc[0]['_key'])
                self.seen.add(loc[2])
                self.gate.motion(loc[0]['_key'], kind, raw)
                return
        super().content(loc, name, raw, source, chain)


class MediaGate(scanner.Gate):
    def __init__(self, tools, reviewed, scratch):
        super().__init__(tools, reviewed, scratch)
        self.engine = MediaAudit(self)
        self.media_target = ''
        self.development = None
        self.manual = None
        self.store = None
        self.items = {}
        self.fresh = set()
        self.media_size = 0

    def motion(self, key, kind, data):
        # No ordinary file allowlist can waive media privacy findings.
        self.unreviewable.add(key)
        if self.store is None:
            policy = signature(scanner.SKILL, self.tools) if self.media_target else ''
            self.store = Store(scanner.SKILL, self.media_target, policy)
        media_id = self.store.key(kind, sha256(data).hexdigest())
        self.scope.update(b'motion-v1:' + media_id.encode())
        if media_id in self.items:
            self.notes['motion-duplicate'] += 1
            return
        self.media_size += len(data)
        if self.media_size > 512 << 20 or len(self.items) >= MAX_CLIPS:
            self.add('motion-limit', key)
            return
        result = self.store.clean(media_id)
        if result is None:
            result = inspect(kind, data, self.scratch)
            # Do not persist extracted words, QR payloads, audio, frames or raw diagnostics.
            for text in result.pop('texts'):
                self.text(key, text, reviewable=False)
                self.member(text.encode('utf-8'))
            if result['unique'] and set(result['codes']) <= MANUAL.keys():
                self.fresh.add(media_id)
        else:
            self.notes['motion-cache'] += 1
        self.items[media_id] = (key, result)
        self.counts[kind] += 1
        self.counts['media-views'] += result['views']
        self.counts['media-unique'] += result['unique']
        self.scope.update(token(media_id, result).encode())
        for code in result['codes']:
            if code not in REVIEW:
                self.add(code, key)

    def finish(self):
        report = super().finish()
        if not self.items:
            if self.manual:
                raise ValueError('no supported motion media')
            return report
        if report['result'] == 'BLOCK':
            return report
        # Persist only after primary checks, nested files, Gitleaks and final integrity checks.
        if report['result'] == 'PASS' and self.store.enabled:
            for item in self.fresh:
                try:
                    self.store.write(item, self.items[item][1])
                except (OSError, ValueError):
                    self.notes['motion-cache-unavailable'] += 1
        if not any(row['codes'] for _, row in self.items.values()) and not self.manual:
            report['notes'] = dict(self.notes)
            return report
        warnings = {}
        for item, (key, row) in self.items.items():
            for code in row['codes']:
                if code in MANUAL and self.store.approved(item, 'public', MANUAL[code]):
                    self.scope.update(token('public', item, code).encode())
                    self.notes['motion-reviewed'] += 1
                else:
                    warnings.setdefault(item, set()).add(code)
        # Recheck the actual remote on each use. Never derive visibility from a local flag.
        private = False
        if self.manual and self.manual.audience == 'private':
            private = target_scope.confirmed_private(self.media_target)
            if not private:
                raise ValueError('unverified audience')
        elif warnings and self.development and self.media_target:
            if any('motion-visual' in codes or any(
                    c in MANUAL and self.store.approved(i, 'private', MANUAL[c]) for c in codes)
                   for i, codes in warnings.items()):
                private = (self.development() == self.media_target
                           and target_scope.confirmed_private(self.media_target))
        if private:
            self.scope.update(token('private', self.media_target).encode())
            for item, codes in warnings.items():
                for code in list(codes):
                    if code in MANUAL and self.store.approved(item, 'private', MANUAL[code]):
                        self.scope.update(token('private', item, code).encode())
                        self.notes['motion-private-reviewed'] += 1
                        codes.remove(code)
                    elif code == 'motion-visual' and not self.manual:
                        # Only a non-text visual complexity hint may be deferred.
                        self.notes['private-visual-deferred'] += 1
                        codes.remove(code)
        tickets = []
        for item, codes in warnings.items():
            if codes and self.store.enabled and codes <= MANUAL.keys():
                audience = 'private' if private else 'public'
                checks = sorted(MANUAL[c] for c in codes)
                tickets.append(dict(id=token('check', item, audience, checks),
                                    audience=audience, checks=checks))
        if self.manual and self.manual.reviewed:
            # Deliberately restrict signoff to one complete clip and exact categories.
            if (len(self.items) != 1 or len(tickets) != 1 or self.findings
                    or self.manual.reviewed != tickets[0]['id']
                    or sorted(self.manual.checked or []) != tickets[0]['checks']):
                raise ValueError('stale or incomplete review')
            item, = self.items
            for category in tickets[0]['checks']:
                self.store.approve(item, self.manual.audience, category)
            self.scope.update(tickets[0]['id'].encode())
            self.notes['motion-review-saved'] += 1
            tickets.clear()
            warnings.clear()
        for item, codes in warnings.items():
            for code in sorted(codes):
                key = self.items[item][0]
                self.add(code, key)
                self.findings[sha256((key + '\0' + code).encode()).hexdigest()]['severity'] = 'REVIEW'
        levels = Counter(hit['severity'] for hit in self.findings.values())
        report.update(result='BLOCK' if levels['BLOCK'] else 'REVIEW' if levels else 'PASS',
                      levels=dict(levels), issues=list(self.findings.values()), notes=dict(self.notes),
                      scope=self.scope.hexdigest())
        if tickets:
            if self.manual:
                report['media_reviews'] = tickets
            else:
                # Only the explicit audience-bound command may issue a ticket.
                report['media_checks'] = sorted({c for task in tickets for c in task['checks']})
        return report
