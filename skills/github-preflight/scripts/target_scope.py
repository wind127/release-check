"""Identify a narrow private-development target. Never grant release permission."""
import json
import os
from pathlib import Path
import re
import subprocess

import public_history

_SLUG = re.compile(r'[a-z0-9][a-z0-9-]{0,38}/[a-z0-9_.-]{1,100}', re.ASCII)
_OID = re.compile(r'[a-f0-9]{40}')


def _valid(slug):
    return (isinstance(slug, str) and bool(_SLUG.fullmatch(slug))
            and not slug.endswith(('.', '.git')))


def _target(repo):
    if repo._run('remote').splitlines() != [b'origin']:
        raise ValueError('ambiguous remotes')
    slug, destination = public_history._origin(repo)
    if not _valid(slug):
        raise ValueError('unexpected repository')
    return slug, destination


def canonical(repo) -> str:
    """Local identity only. Never infer visibility from this value."""
    try:
        return _target(repo)[0]
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        return ''


def _branch(repo, ref):
    if ref == 'HEAD':
        ref = repo._run('symbolic-ref', '--quiet', 'HEAD').decode().removesuffix('\n')
    if not ref.startswith('refs/heads/'):
        raise ValueError('explicit branch required')
    repo._run('check-ref-format', ref)
    return ref


def candidate(repo, mode, updates=None, remote=None, url=None, tip=None) -> str:
    """Check local routing only. The pre-push hook verifies the actual transport."""
    if mode not in ('commit', 'hook-commit', 'push', 'hook-push'):
        return ''
    try:
        slug, target = _target(repo)
        if mode in ('commit', 'hook-commit'):
            _branch(repo, 'HEAD')  # An attached, possibly unborn branch.
            return slug
        if mode == 'hook-push':
            if (not updates or len(updates) != 1 or remote != 'origin'
                    or (url.encode() if isinstance(url, str) else url) != target):
                return ''
            tip, new, dest, old = updates[0]
            if not dest.startswith('refs/heads/') or not _OID.fullmatch(old):
                return ''
            _branch(repo, dest)
        elif not tip or remote not in (None, 'origin') or url is not None or updates:
            return ''
        source = _branch(repo, tip)
        oid = repo._run('show-ref', '--hash', '--verify', source).decode().strip()
        if (not _OID.fullmatch(oid) or repo.resolve(tip) != oid
                or repo._run('cat-file', '-t', oid).strip() != b'commit'):
            return ''
        if mode == 'hook-push':
            if new != oid:
                return ''
            if old.strip('0'):
                repo._run('merge-base', '--is-ancestor', old, new)
        return slug
    except (AttributeError, TypeError, OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        return ''


def _client():
    """No checkout, PATH lookup, shell, alternate hostname, proxy or token export."""
    env = dict(GH_HOST='github.com', GH_PROMPT_DISABLED='1', GH_NO_UPDATE_NOTIFIER='1',
               GH_NO_EXTENSION_UPDATE_NOTIFIER='1', GH_NO_TELEMETRY='1', NO_COLOR='1')
    if os.name == 'nt':
        import ctypes

        def folder(code):
            buf = ctypes.create_unicode_buffer(260)
            if ctypes.windll.shell32.SHGetFolderPathW(None, code, None, 0, buf):
                raise OSError('system folder unavailable')
            return Path(buf.value)

        clients = [folder(0x26) / 'GitHub CLI' / 'gh.exe']
        env.update(APPDATA=str(folder(0x1a)), USERPROFILE=str(folder(0x28)),
                   LOCALAPPDATA=str(folder(0x1c)), SYSTEMROOT=str(folder(0x24)))
    else:
        import pwd
        env['HOME'] = pwd.getpwuid(os.getuid()).pw_dir
        clients = [Path(p) for p in ('/usr/bin/gh', '/usr/local/bin/gh', '/opt/homebrew/bin/gh')]
    for path in clients:
        if path.is_absolute() and path.is_file():
            return path, env
    raise OSError('trusted GitHub CLI unavailable')


def confirmed_private(slug) -> bool:
    """Query GitHub for this operation only. No persisted or caller-provided trust."""
    if not _valid(slug):
        return False
    try:
        cli, env = _client()
        result = subprocess.run(
            [str(cli), 'api', '--hostname', 'github.com', '--method', 'GET',
             'repos/' + slug, '--header', 'Cache-Control: no-cache',
             '--jq', '{full_name: .full_name, private: .private, visibility: .visibility}'],
            cwd=cli.parent, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, timeout=12)
        if result.returncode or len(result.stdout) > 4096:
            return False
        info = json.loads(result.stdout)
        return (isinstance(info, dict) and info.get('private') is True
                and info.get('visibility') == 'private' and isinstance(info.get('full_name'), str)
                and info['full_name'].isascii() and info['full_name'].lower() == slug)
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError):
        return False
