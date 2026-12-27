"""Select exact Git objects for offline preflight. Never check out a revision."""
from contextlib import contextmanager
import os
from pathlib import Path
import re
import subprocess

_HEX = re.compile(r'(?:[0-9a-f]{40}|[0-9a-f]{64})')
_RAW = ('--raw', '-z', '--no-abbrev', '--no-renames', '--no-relative',
        '--ignore-submodules=none', '--no-ext-diff', '--no-textconv')
_MAX_OBJECT = 128 * 1024 * 1024


def _oid(value):
    if not _HEX.fullmatch(value):
        raise ValueError('Invalid Git object ID')
    return value


def parse_updates(raw: bytes):
    """Parse the pre-push protocol, including forced updates and deletions."""
    updates = []
    for line in raw.removesuffix(b'\n').split(b'\n') if raw else ():
        src, new, dest, old = line.removesuffix(b'\r').decode('utf-8').split(' ')
        _oid(new)
        _oid(old)
        if (len(new) != len(old) or not src or src.startswith('-')
                or not dest.startswith('refs/') or dest.endswith('.')
                or re.search(r'[\x00-\x20\x7f~^:?*\\\[]|\.\.|@\{', dest)
                or any(not part or part.startswith('.') or part.endswith('.lock')
                       for part in dest.split('/'))
                or (src == '(delete)') != (not new.strip('0'))):
            raise ValueError('Malformed push update')
        updates.append((src, new, dest, old))
    return updates


def _file(mode, oid, raw_path):
    if mode not in (b'100644', b'100755'):
        raise ValueError('Unsupported Git entry or incomplete index')
    name = raw_path.decode('utf-8')
    if ('\\' in name or ':' in name or any(p.rstrip(' .').lower() in ('', '.git')
                                            for p in name.split('/'))):
        raise ValueError('Non-portable Git path')
    return name, _oid(oid.decode('ascii'))


def _changes(data):
    if not data:
        return
    records = data.split(b'\0')
    if records.pop() or len(records) % 2:
        raise ValueError('Incomplete Git diff')
    for i in range(0, len(records), 2):
        before, mode, _, oid, status = records[i].split()
        if status == b'D':
            continue
        if not before.startswith(b':') or status not in (b'A', b'M', b'T'):
            raise ValueError('Unsupported Git diff')
        yield _file(mode, oid, records[i + 1])


def executable(name):
    # Use only explicitly absolute PATH entries. Do not probe the checkout.
    for entry in os.get_exec_path():
        if not entry or not Path(entry).is_absolute():
            continue
        exe = Path(entry) / (name + '.exe' if os.name == 'nt' else name)
        if exe.is_file() and os.access(exe, os.X_OK):
            return str(exe)
    raise RuntimeError('required executable not found')


class Git:
    def __init__(self, root: Path):
        self.root = Path(root).resolve()
        self.env = dict(os.environ, GIT_NO_REPLACE_OBJECTS='1', GIT_NO_LAZY_FETCH='1',
                        GIT_TERMINAL_PROMPT='0', GIT_ALLOW_PROTOCOL='', GIT_OPTIONAL_LOCKS='0')
        self.cmd = [executable('git'), '--no-pager', '-c', 'core.fsmonitor=false',
                    '-c', 'log.showSignature=false', '-c', 'core.hooksPath=' + os.devnull]
        self._whole = False

    def _run(self, *args, data=None):
        proc = subprocess.run([*self.cmd, *args], cwd=self.root, env=self.env,
                              input=b'' if data is None else data, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=180)
        if proc.returncode:
            raise RuntimeError('Git read failed')
        return proc.stdout

    def resolve(self, ref: str):
        if not ref or ref.startswith('-') or '\0' in ref:
            raise ValueError('Invalid Git revision')
        return _oid(self._run('rev-parse', '--verify', '--end-of-options',
                              ref + '^{object}').strip().decode('ascii'))

    def refs(self):
        refs = {}
        rows = self._run('for-each-ref', '--format=%(refname) %(objectname)',
                         'refs/heads/', 'refs/tags/', 'refs/remotes/', 'refs/pull/')
        for row in rows.decode('utf-8').splitlines():
            ref, oid = row.split(' ')
            refs[ref] = _oid(oid)
        return refs

    def identity(self):
        parts = []
        for key in ('author', 'committer'):
            ident = self._run('var', 'GIT_' + key.upper() + '_IDENT')
            if len(ident.splitlines()) != 1:
                raise ValueError('Missing Git identity')
            parts.append(key.encode() + b' ' + ident.rstrip(b'\n') + b'\n')
        return b''.join(parts)

    @contextmanager
    def _reader(self):
        """Use a single binary pipe without splitting paths or blobs on newlines."""
        with subprocess.Popen([*self.cmd, 'cat-file', '--batch'], cwd=self.root, env=self.env,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL) as proc:
            def read(oid):
                proc.stdin.write(_oid(oid).encode('ascii') + b'\n')
                proc.stdin.flush()
                got, kind, size = proc.stdout.readline().decode('ascii').split()
                if got != oid or not 0 <= int(size) <= _MAX_OBJECT:
                    raise ValueError('Missing or oversized Git object')
                raw = proc.stdout.read(int(size))
                if len(raw) != int(size) or proc.stdout.read(1) != b'\n':
                    raise ValueError('Incomplete Git object')
                return kind, raw

            try:
                yield read
                proc.stdin.close()
                if proc.wait(timeout=10):
                    raise RuntimeError('Git object read failed')
            finally:
                if proc.poll() is None:
                    proc.kill()

    def _files(self, entries):
        with self._reader() as read:
            for path, oid in entries:
                kind, raw = read(oid)
                if kind != 'blob':
                    raise ValueError('Expected a Git blob')
                yield path, raw

    def staged(self):
        data = self._run('diff', '--cached', *_RAW, '--')
        yield from self._files(_changes(data))

    def snapshot(self, ref: str | None):
        if ref is None:
            rows = self._run('ls-files', '-z', '--stage', '--full-name')
        else:
            rows = self._run('ls-tree', '-rz', self.resolve(ref))

        def entries():
            for row in rows.split(b'\0'):
                if not row:
                    continue
                header, name = row.split(b'\t', 1)
                mode, second, third = header.split()
                if ref is None and third != b'0':
                    raise ValueError('Unmerged index')
                yield _file(mode, second if ref is None else third, name)

        yield from self._files(entries())

    def history(self, tip: str, base: str | None = None):
        """Read original identities and every added/changed path, including renames."""
        yield from self.history_many([tip], base)

    def history_many(self, tips, base: str | None = None):
        """Walk shared history just once, with no process argument length limit."""
        heads = dict.fromkeys(t if _HEX.fullmatch(t) else self.resolve(t) for t in tips)
        if not heads:
            return
        if not self._whole:
            shallow, grafts = self._run('rev-parse', '--is-shallow-repository',
                                         '--git-path', 'info/grafts').decode('utf-8').splitlines()
            if shallow != 'false' or (self.root / grafts).exists():
                raise ValueError('Full, ungrafted history required')
            self._whole = True
        revisions = [*heads]
        if base is not None:
            revisions.append('^' + self.resolve(base))
        data_in = ('\n'.join(revisions) + '\n').encode('ascii')
        with self._reader() as read:
            # A new annotated tag can point at an unchanged commit or an older tag.
            seen = set()
            for target in heads:
                while target not in seen:
                    seen.add(target)
                    kind, data = read(target)
                    if kind == 'commit':
                        break
                    if kind != 'tag' or not data.startswith(b'object '):
                        raise ValueError('Expected a commit or annotated tag of a commit')
                    yield kind, target, '', data
                    target = _oid(data.split(b'\n', 1)[0][7:].decode('ascii'))
            for oid in self._run('rev-list', '--stdin', data=data_in).decode('ascii').splitlines():
                kind, data = read(oid)
                if kind != 'commit':
                    raise ValueError('Expected a commit')
                yield kind, oid, '', data

            # --objects alone loses filenames when multiple paths share a blob.
            diff = self._run('log', '--format=', '--root', '--diff-merges=first-parent',
                             *_RAW, '--stdin', data=data_in)
            for path, oid in dict.fromkeys(_changes(diff)):
                kind, data = read(oid)
                if kind != 'blob':
                    raise ValueError('Expected a blob')
                yield kind, oid, path, data
