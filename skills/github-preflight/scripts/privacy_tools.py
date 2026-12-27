"""Pinned, in-memory adapters. No external CLI, reports, git mutations or network calls."""

from hashlib import sha256
from pathlib import Path, PurePosixPath
from types import ModuleType

# Only these two upstream files are needed. Use the raw bytes from the pinned
# commits (without checkout line-ending conversion), outside the scanned repo.
SOURCES = {
    "guardian": (
        "Okavango-SAS/RepoPrivacyGuardian",
        "b6d59a653ddbda2b8b535ca96497a4a282d36421",
        "repo_privacy_guardian/redaction_patterns.py",
        "7502e0c603e5d3b5cfa52887d5dca0a7e32a4f25f35dc7ce87ec668c1e1511f8",
    ),
    "guard": (
        "jenny-gecglr/find-private-info-before-publishing",
        "025c44b0ba3426ced1fbc5b505b4a579af1d616c",
        "scripts/guard.py",
        "e88ff2347779194e0bf3150cbc01b7c921eab7525b7b331c77946334bf22a0ef",
    ),
}


def _load(key, tools):
    """Hash and run the very same bytes. Never search a checkout for modules."""
    path = Path(tools[key])
    if not path.is_absolute() or not path.is_file() or path.stat().st_size > 262144:
        raise ValueError("missing-privacy-rules")
    code = path.read_bytes()
    if sha256(code).hexdigest() != SOURCES[key][-1]:
        raise ValueError("privacy-rule-integrity")
    module = ModuleType("_preflight_" + key)
    exec(compile(code, "<" + key + ">", "exec", dont_inherit=True), vars(module))
    return module


class PrivacyRules:
    """Supplement Release Check and Gitleaks. Return fixed codes, never matched text."""

    def __init__(self, tools: dict[str, Path]):
        try:
            self.guardian = _load("guardian", tools)
            self.guard = _load("guard", tools)
            self.rules = self.guard.Rules(dict(self.guard.DEFAULT_CONFIG, require_skill=False))
        except Exception:
            raise ValueError("privacy-tools-unavailable") from None

    def check(self, text: str, path: str = "") -> list[str]:
        try:
            found = set()
            if path:
                if self.guardian.SENSITIVE_FILENAME_RE.search(path.replace("\\", "/")):
                    found.add("guardian-sensitive-file")
                self._inspect(path, False, found)
            code = PurePosixPath(path).suffix.lower() in self.guard.CODE_EXT
            for line in text.splitlines():
                self._inspect(line, code, found)
            return sorted(found)
        except Exception:
            raise ValueError("privacy-tools-failed") from None

    def _inspect(self, line, code, found):
        if not line:
            return
        guardian, guard = self.guardian, self.guard
        if guardian.SECRET_CONTENT_RE.search(line):
            found.add("guardian-secret")
        if guardian.LOW_CONFIDENCE_SECRET_ASSIGNMENT_RE.search(line):
            found.add("note:guardian-assignment")
        if guardian.PERSONAL_PATH_RE.search(line):
            found.add("note:guardian-directory")
        if guard.secret_matches(line, code)[0]:
            found.add("guard-secret")
        for _, _, category in guard.personal_matches(line, self.rules):
            if category == "email address":
                found.add("guard-contact")
            elif category == "ip address":
                found.add("note:guard-ip")
            else:
                found.add("guard-path")


def review(tools: dict[str, Path], root: Path) -> list[str]:
    """Supplemental check of every visible Git ref in an isolated snapshot."""
    from git_scope import Git

    try:
        rules = PrivacyRules(tools)
        git = Git(root)
        refs = git.refs()
        if not refs:
            return ["privacy-empty-snapshot"]
        findings, seen = set(), set()
        for ref, tip in refs.items():
            findings.update(rules.check(ref))
            for kind, oid, path, data in git.history(tip):
                key = (oid, path)
                if key in seen:
                    continue
                seen.add(key)
                encoding = "utf-16" if data[:2] in (b"\xfe\xff", b"\xff\xfe") else "utf-8-sig"
                try:
                    text = data.decode(encoding)
                except UnicodeError:
                    text = ""
                    findings.add("note:privacy-nontext")
                findings.update(rules.check(text, path))
        return sorted(findings)
    except Exception:
        return ["privacy-review-incomplete"]
