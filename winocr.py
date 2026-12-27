"""Send images to the bundled Windows OCR helper over private pipes."""
from __future__ import annotations

import base64
import os
from pathlib import Path, PureWindowsPath
import subprocess

_MAX_IMAGES = 16
_MAX_BYTES = 16 * 1024 * 1024
_TIMEOUT = 90


def _command() -> list[str] | None:
    root = PureWindowsPath(os.environ.get("SystemRoot", ""))
    if os.name != "nt" or not root.is_absolute() or len(root.drive) != 2:
        return None
    exe = root / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    helper = Path(__file__).resolve().with_name("ocr.ps1")
    return [str(exe), "-NoLogo", "-NoProfile", "-NonInteractive", "-File", str(helper)]


def _decode(line: bytes) -> str | None:
    if not line.startswith(b"+"):
        return None
    try:
        return base64.b64decode(line[1:], validate=True).decode("utf-8")
    except ValueError:
        return None


def recognize(images: list[bytes]) -> list[str | None]:
    """Return one item per image. Empty text is distinct from unavailable OCR."""
    results = [None] * len(images)
    if not images:
        return results
    command = _command()
    if command is None:
        return results
    start = 0
    while start < len(images):
        # An image larger than the batch target is submitted by itself.
        end, total = start + 1, len(images[start])
        while end < len(images) and end - start < _MAX_IMAGES:
            if total + len(images[end]) > _MAX_BYTES:
                break
            total += len(images[end])
            end += 1
        payload = b"".join(base64.b64encode(image) + b"\n" for image in images[start:end])
        try:
            process = subprocess.run(
                command, input=payload, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                creationflags=subprocess.CREATE_NO_WINDOW, close_fds=True, timeout=_TIMEOUT,
            )
        except (OSError, subprocess.TimeoutExpired):
            break
        if process.returncode:
            break
        lines = process.stdout.splitlines()
        # A lost line invalidates the whole batch's image-to-text mapping.
        if len(lines) == end - start and process.stdout.endswith(b"\n"):
            results[start:end] = [_decode(line) for line in lines]
        start = end
    return results
