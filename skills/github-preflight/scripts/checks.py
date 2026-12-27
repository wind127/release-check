"""Offline, fail-closed adapters for locally pinned tools. Never relay raw diagnostics."""

from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
import tempfile

_SHA = r"(?:[0-9a-f]{40}|[0-9a-f]{64})"
_RANGE = re.compile(_SHA + r"(?:\.\." + _SHA + r")?")
_FAILURE = re.compile(rb"(?im)(?:^|\s)(?:ERR|FTL|ERROR|FATAL|panic:)(?:\s|:|$)")


def _call(tools, name, args, scratch, index=None):
    """Avoid inheriting hook state, tokens, proxy settings or repository tool policy."""
    exe = Path(tools[name])
    if not exe.is_absolute() or not exe.is_file():
        raise ValueError("untrusted tool location")
    env = {k: v for k, v in os.environ.items()
           if k.upper() in {"SYSTEMROOT", "WINDIR", "PATH", "PATHEXT", "COMSPEC", "LANG", "LC_ALL"}}
    env.update({k: str(scratch) for k in
                ("HOME", "USERPROFILE", "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "TMP", "TEMP", "TMPDIR",
                 "LOCALAPPDATA", "APPDATA")})
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_OPTIONAL_LOCKS="0",
               GIT_TERMINAL_PROMPT="0", GIT_NO_LAZY_FETCH="1", GIT_NO_REPLACE_OBJECTS="1",
               GIT_ALLOW_PROTOCOL="", GIT_CONFIG_COUNT="2", GIT_CONFIG_KEY_0="core.fsmonitor",
               GIT_CONFIG_VALUE_0="false", GIT_CONFIG_KEY_1="core.hooksPath", GIT_CONFIG_VALUE_1=os.devnull,
               NoDefaultCurrentDirectoryInExePath="1")
    if index:
        env["GIT_INDEX_FILE"] = str(index)
    return subprocess.run([str(exe), *map(str, args)], env=env, cwd=scratch, stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=180, check=False)


def run_gitleaks(tools, root: Path, mode: str, log_opts: str = "") -> list[str]:
    """Scan an index, reachable history or directory. Only accept literal object IDs."""
    try:
        root = Path(root).resolve(strict=True)
        if not root.is_dir() or mode not in {"staged", "history", "dir"}:
            return ["gitleaks:error"]
        if log_opts and (mode != "history" or (log_opts != "--all" and
                                               not all(_RANGE.fullmatch(arg) for arg in log_opts.split(" ")))):
            return ["gitleaks:error"]
        index = None
        args = ["dir" if mode == "dir" else "git", "--redact=100", "--no-banner", "--no-color",
                "--exit-code=17", "--ignore-gitleaks-allow"]
        if mode == "staged":
            args.append("--staged")
            index = os.environ.get("GIT_INDEX_FILE")
            if index and not Path(index).is_absolute():
                index = root / index
        elif mode == "history":
            args.append("--log-opts=" + (log_opts or "--all") + " --no-ext-diff --no-textconv")
        with tempfile.TemporaryDirectory(prefix="preflight-") as directory:
            work = Path(directory)
            config = work / "rules.toml"
            config.write_text("[extend]\nuseDefault = true\n", encoding="utf-8")
            ignore = work / ".gitleaksignore"
            ignore.touch()
            proc = _call(tools, "gitleaks", [*args, "--config", config, "--gitleaks-ignore-path",
                                             ignore, root], work, index)
        # Some versions return success even when the underlying Git process failed.
        if _FAILURE.search(proc.stderr) or proc.returncode not in (0, 17):
            return ["gitleaks:error"]
        if proc.returncode == 17:
            return ["gitleaks:hit"]
        return ["gitleaks:error"] if b" WRN " in proc.stderr else []
    except (OSError, TypeError, ValueError, KeyError, subprocess.SubprocessError):
        return ["gitleaks:error"]


def _run_batch(tools, name, options, files, work):
    """Keep each invocation below Windows' command line limit."""
    codes = set()
    batch = []
    size = 0
    for file in [*files, None]:
        if batch and (file is None or size + len(str(file)) > 12000):
            try:
                proc = _call(tools, name, [*options, *batch], work)
            except (OSError, TypeError, ValueError, KeyError, subprocess.SubprocessError):
                return [name + ":error"]
            status = proc.returncode
            if name == "zizmor" and status in (11, 12, 13, 14):
                codes.add("zizmor:high" if status == 14 else "note:zizmor:review")
            elif name == "lychee" and status == 2:
                codes.add("lychee:broken")
            elif name == "actionlint" and status == 1:
                codes.add("actionlint:invalid")
            elif status != 0:
                codes.add(name + ":error")
            batch, size = [], 0
        if file is not None:
            batch.append(file)
            size += len(str(file)) + 3
    return sorted(codes)


def check_snapshot(tools, snapshot: Path, changed: list[str] | None, *, verified=None) -> list[str]:
    """Check only real paths in a caller-provided clean index/ref snapshot."""
    try:
        root = Path(snapshot).resolve(strict=True)
        if not root.is_dir():
            return ["snapshot:error"]
        paths = root.rglob("*") if changed is None else (root / name for name in changed)
        docs, workflows, actions = [], [], []
        for path in paths:
            if not path.is_relative_to(root) or ".." in path.relative_to(root).parts:
                return ["snapshot:error"]
            if path.is_symlink() or not path.resolve().is_relative_to(root):
                return ["snapshot:error"]
            if not path.is_file():
                continue  # Directory or staged deletion.
            rel = path.relative_to(root).as_posix().lower()
            if rel.endswith((".md", ".markdown", ".mdx", ".html", ".htm")):
                docs.append(path)
            elif rel.startswith(".github/workflows/") and rel.endswith((".yml", ".yaml")):
                workflows.append(path)
            elif path.name.lower() in {"action.yml", "action.yaml"}:
                actions.append(path)
        if not (docs or workflows or actions):
            return []
        with tempfile.TemporaryDirectory(prefix="preflight-") as directory:
            work = Path(directory)
            result = []
            if docs:
                cfg = work / "links.toml"
                cfg.touch()
                args = ["--offline", "--include-fragments", "--no-progress", "--config", cfg, "--"]
                if verified:
                    import verified_sites
                    remaining = []
                    for page in docs:
                        name = page.relative_to(root).as_posix()
                        if name not in verified[3]['pages']:
                            remaining.append(page)
                            continue
                        dst, docroot = verified_sites.materialize(root, work, name, verified)
                        options = [*args[:-1], "--root-dir", docroot, "--"]
                        result += _run_batch(tools, "lychee", options, [dst], work)
                        result.append("note:verified-site")
                    docs = remaining
                if docs:
                    result += _run_batch(tools, "lychee", args, docs, work)
            if workflows:
                cfg = work / "lint.yml"
                cfg.write_text("{}\n", encoding="utf-8")
                args = ["-config-file", cfg, "-pyflakes=", "-shellcheck=", "-no-color", "--"]
                result += _run_batch(tools, "actionlint", args, workflows, work)
            if workflows or actions:
                args = ["--offline", "--strict-collection", "--pedantic", "--no-config",
                        "--no-ignores", "--no-progress", "--cache-dir", work / "cache", "--"]
                result += _run_batch(tools, "zizmor", args, workflows + actions, work)
            return result
    except (OSError, ValueError, TypeError, RuntimeError):
        return ["snapshot:error"]
