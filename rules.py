"""Offline text checks. Only (rule identifier, 1-based line) leaves this module."""
from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator


RULES: dict[str, tuple[str, str, str]] = {
    "private_key": ("stop", "私钥标记", "核对是否夹带私钥正文，区分公钥、文档示例与实际密钥。"),
    "service_token": ("stop", "服务令牌格式", "核对令牌来源和用途，未确认前暂停外发。"),
    "auth_header": ("stop", "身份验证头", "核对请求样例或调试记录中是否带有可复用的授权信息。"),
    "cookie": ("stop", "Cookie 内容", "核对会话标识是否来自实际登录。"),
    "secret_value": ("stop", "疑似凭据赋值", "核对配置或命令中的值是否为真实密码、密钥或令牌。"),
    "credential_url": ("stop", "链接内含凭据", "核对链接中的账号密码或访问参数是否可以公开。"),
    "email": ("review", "电子邮箱", "区分获准公开的署名、第三方版权信息与私人邮箱。"),
    "cn_mobile": ("review", "疑似手机号", "核对中国大陆手机号格式的数字是否为真实联系方式。"),
    "cn_id": ("review", "疑似身份证号", "核对连续数字是否为个人证件信息，规则仅判断格式。"),
    "contact": ("review", "联系账号或座机", "核对微信、QQ 或固定电话是否获准公开。"),
    "local_path": ("review", "本机路径", "核对路径是否暴露用户名、共享位置或私有工作目录。"),
    "private_ip": ("review", "内部网络地址", "区分文档示例、依赖代码与实际内部网络配置。"),
    "example": ("note", "示例或占位符", "命中常见示例域名或占位写法，仅作记录。"),
}

_I = re.IGNORECASE | re.ASCII
_PRIVATE = re.compile(
    r"----[ -]{1,3}BEGIN (?:[A-Z0-9-]{1,20} ){0,3}PRIVATE KEY(?: BLOCK)?-----"
    r"|PuTTY-User-Key-File-\d+:"
)
_TOKEN = re.compile(
    r"(?<![a-zA-Z0-9])(?:"
    r"gh[pousr]_[A-Za-z0-9_]{30,}|github_pat_[A-Za-z0-9_]{30,}"
    r"|glpat-[A-Za-z0-9_-]{18,}|(?:npm|hf|ntn)_[A-Za-z0-9_-]{20,}"
    r"|pypi-[A-Za-z0-9_-]{30,}|(?:xox[baprsdc]|xapp)-[a-zA-Z0-9-]{16,}"
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}(?![0-9A-Z])|AIza[0-9A-Za-z_-]{35}"
    r"|(?:sk|rk)_(?:live|test)_[a-zA-Z0-9]{16,}|sk-[A-Za-z0-9_-]{20,}"
    # Keep failed JWT matches bounded even when 'eyJ-' repeats on one line.
    r"|eyJ[a-zA-Z0-9_-]{8,256}\.[a-zA-Z0-9_-]{6,16384}\.[a-zA-Z0-9_-]{8,})"
)
_AUTH = re.compile(
    r"""(?:\b(?:proxy-)?authorization["']?\s*[:=]\s*(?:["']\s*)?(?:basic|token|bearer|apikey)|\bbearer)"""
    r"""\s+([A-Za-z0-9_~+/=.-]{8,})""", _I
)
_COOKIE = re.compile(
    r"""(?<!\w)(?:set-)?cookie["']?\s*[:=]\s*(?:["']\s*)?[\w.-]{1,100}=([^;\s"'\\,]{1,512})""", _I
)
_USERINFO = re.compile(r"""://([^/\s:@?"'<>#]{0,128}):([^/\s@?"'<>#]{1,512})@""")
_FIELD = (
    r"(?:(?<![a-z0-9])(?:api[-_]?key|(?:access|secret(?:[-_]?access)?|private)[-_]?key"
    r"|(?:client|app)[-_]?secret|(?:access|auth|refresh|session|api|id)[-_]?token"
    r"|session[-_]?id|passwd|password|pwd|token|secret)"
    r"|密钥|访问令牌|密码|口令|授权码|令牌)"
)
_ASSIGN = re.compile(_FIELD + r"""["']?\s*(?:[:：]|=(?!=))\s*""", _I)
_XML = re.compile(r"<(?P<name>" + _FIELD + r")\s*>(?P<value>[^<]*)</(?P=name)\s*>", _I)
_CONTINUE = re.compile(r"(?:[|>][-+]?)?\s*(?:#|$)", _I)
_MAPPING = re.compile(r"""(?:[\w.-]+|"[^"]{1,100}"|'[^']{1,100}')\s*:(?:\s|$)""")
_VALUE = re.compile(r"""(?:"([^"\r\n]{1,512})"|'([^'\r\n]{1,512})'|([^\s"'<>;,}\]\x60\\]{1,512}))""")
_PLACEHOLDER = re.compile(
    r"(?:x{4,}|\*{3,}|\.{3,}|redacted|\[redacted\]|changeme|replace[-_]?me|placeholder"
    r"|(?:your|demo|sample|example|dummy|fake|mock|test)[-_](?:(?:api|access|secret|auth)[-_])?"
    r"(?:key|token|password|passwd|secret|value|session|cookie)(?:[-_]here)?"
    r"|你的(?:密钥|令牌|密码)|已脱敏|示例(?:密码|令牌|密钥))", _I
)
_REFERENCE = re.compile(
    r"(?:\$\{[A-Za-z0-9_.-]+\}|\$[A-Za-z_][A-Za-z0-9_:.]*|%[A-Za-z_]\w*%|"
    r"\{\{[^{}]{1,60}\}\}|<[A-Za-z0-9_ -]{1,50}>)", _I
)
_KNOWN_NAME = re.compile(
    r"(?:env:)?(?:token|(?:access|refresh|id|auth|api|github|gh)_token|password|pwd|"
    r"passwd|secret|client_secret|app_secret|session_id|api_key|app_key|openai_api_key|"
    r"aws_secret_access_key|placeholder|redacted)", _I
)
_NOT_LITERAL = re.compile(
    r"(?:none|null|undefined|true|false|str|string|boolean|number|bytes|dict|object|"
    r"password|passwd|token|secret|api_key|access_token|[a-z_]\w*(?:\.[a-z_]\w*)*\(.*|"
    r"(?:process\.env|env|self|this|config|settings|args|os\.environ|request|req|opts|options)"
    r"[.:\[].*|\$\{[\w.-]+)", _I
)
_REGEX_LITERAL = re.compile(r"/(?:\\.|[^/\\\r\n]){1,510}/[dgimsuvy]{0,8}(?=$|[\s,;.)])")
_SESSION_KEY = re.compile("session[-_]?id", _I)
_SESSION_EXPR = re.compile(r"(?:[a-zA-Z_$]+\??\.){0,8}[a-zA-Z_$]+")

_MAIL_LOCAL = re.compile(r"[a-z0-9.!#$%&'*+/=?^_\x60{|}~-]{1,64}\Z", _I)
_MAIL_HOST = re.compile(r"(?:[a-z0-9][a-z0-9-]{0,62}\.){1,12}[a-z]{2,63}(?![a-z0-9_-])", _I)
_MOBILE = re.compile(r"(?<![A-Za-z0-9])(?:\+?86[ -]?)?1[3-9][0-9][ -]?[0-9]{4}[ -]?[0-9]{4}(?![A-Za-z0-9])")
_ID = re.compile(
    r"(?<![A-Za-z0-9])[1-8][0-9]{5}(?:19|20)[0-9]{2}(?:0[1-9]|1[0-2])"
    r"(?:0[1-9]|[12][0-9]|3[01])[0-9]{3}[0-9Xx](?![A-Za-z0-9])"
)
_CONTACT = re.compile(
    r"""(?:微信号?|微[信訊]ID|\bwechat|\bwxid|\bvx|\bqq号?)(?:["']?\s*[:：=]\s*|\s+)["']?"""
    r"""(?:[a-z][\w-]{5,19}|[0-9]{5,12})(?![\w-])"""
    r"""|(?:座机|电话|固话|联系方式|联系号码)(?:\s*[:：=]\s*|\s+)(?:\+?86[- ]?)?0[1-9][0-9]{1,2}[- ]?[0-9]{7,8}(?![0-9])""", _I,
)
_PATH = re.compile(
    # Require a distinct drive prefix, not a URL scheme, CSS comment or URL path.
    r"""(?:(?:(?<![\w./\\+-])|file:///+)(?P<drive>[a-z]:(?:/(?![/*])|\\{1,4}))"""
    r"""|(?:(?<![\w./:])/(?:users|home|root|mnt/[a-z])|file:///+(?:users|home|root))[/\\]{1,4})"""
    r"""(?P<name>[^/\\\s"'<>:;*?|\x60]{1,100})"""
    r"""|(?<![\\\w])\\\\[a-z0-9][a-z0-9_.-]{1,60}\\[a-z0-9][a-z0-9_.-]{1,60}""", _I
)
_PATH_TO = re.compile(r"[/\\]{1,4}to[/\\]", _I)
_IP = re.compile(
    r"(?<![\w.])(?:10|192\.168|172\.(?:1[6-9]|2[0-9]|3[01])|169\.254)"
    r"(?:\.[0-9]{1,3}){2,3}(?!\w|\.[0-9])"
    r"|(?<![\w:])(?:f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):[a-f0-9:]{2,36}(?![\w:])", _I
)


def _emails(line: str) -> Iterator[str]:
    # Search outwards only from '@' to avoid repeatedly testing long identifiers.
    for mark in re.finditer("@", line):
        pos = mark.start()
        domain = _MAIL_HOST.match(line, pos + 1)
        if not domain:
            continue
        local = _MAIL_LOCAL.search(line[max(0, pos - 64):pos])
        if not local or local[0].endswith("."):
            continue
        host = domain[0]
        if host == "users.noreply.github.com" or (
            host == "github.com" and local[0] in {"git", "noreply"}
        ):
            continue
        if host in {"example.org", "example.net", "example.com"} or host.endswith(
            (".example", ".invalid", ".test", ".example.org", ".example.net", ".example.com")
        ):
            yield "example"
        else:
            yield "email"


def _example(val: str, quoted: bool) -> bool:
    # A quoted value resembling an unfamiliar variable can itself be a password.
    return bool(_PLACEHOLDER.fullmatch(val) or (
        _REFERENCE.fullmatch(val) and (not quoted or _KNOWN_NAME.fullmatch(val.strip("$%{}<> ")))
    ))


def _continuation(lines: list[str], index: int) -> str:
    """Recognize a scalar on the next non-comment line, not a following field."""
    indent = len(lines[index]) - len(lines[index].lstrip())
    for j in range(index + 1, len(lines)):
        raw = lines[j]
        value = raw.lstrip()
        if not value or value.startswith("#"):
            continue
        if _MAPPING.match(value) or value.startswith(("{", "[", "}", "]", "- ")):
            return ""
        if value.startswith(("'", '"')) or len(raw) - len(value) > indent:
            return value
        break
    return ""


def _assignments(lines: list[str], index: int) -> Iterator[str]:
    line = lines[index]
    continuation_seen = False
    for key in _ASSIGN.finditer(line):
        source, pos = line, key.end()
        if ":" in key[0] and _CONTINUE.match(line, pos):
            # Only one scalar can continue a physical line. Comment-only
            # lines must not recursively look ahead through other comments.
            if continuation_seen or line.lstrip().startswith("#"):
                continue
            continuation_seen = True
            source, pos = _continuation(lines, index), 0
        if _REGEX_LITERAL.match(source, pos):
            continue
        match = _VALUE.match(source, pos)
        if not match:
            # Never silently discard a long quoted credential. Inspect only the
            # bounded prefix, also when the closing quote is missing.
            if (source.startswith(("'", '"'), pos) and len(source) > pos + 513
                    and source[pos] not in source[pos + 1:pos + 514]):
                yield "secret_value"
            continue
        val = match[match.lastindex].strip()
        if not val:
            continue
        if _example(val, quoted=match.lastindex != 3):
            yield "example"
            continue
        if match.lastindex == 3:
            if _NOT_LITERAL.fullmatch(val) or val[0] in "[{(":
                continue
            # Only unquoted session selectors resembling code. Quoted strings
            # and opaque IDs, even in tests or examples, are still examined.
            if (_SESSION_KEY.match(key[0]) and _SESSION_EXPR.fullmatch(val)
                    and ("." in val or ":" in key[0] or " " in key[0])):
                continue
            if len(val) < 4 and not val.isdigit():
                continue
        yield "credential_url" if line[max(0, key.start()-1):key.start()] in ("?", "&") else "secret_value"


def _line_codes(lines: list[str], index: int) -> Iterator[str]:
    line = lines[index]
    lower = line.lower()
    if ("PRIVATE KEY" in line or "PuTTY-User-Key-File" in line) and _PRIVATE.search(line):
        yield "private_key"
    # Substring guards avoid full regular-expression searches on most lines.
    if len(line) >= 20 and (
        "gh" in line or "github_pat_" in line or "glpat-" in line or "npm_" in line or "hf_" in line
        or "ntn_" in line or "pypi-" in line or "xox" in line or "xapp-" in line
        or "AKIA" in line or "ASIA" in line or "AIza" in line or "sk_" in line
        or "rk_" in line or "sk-" in line or "eyJ" in line
    ) and _TOKEN.search(line):
        yield "service_token"
    if "bearer" in lower or "authorization" in lower:
        for match in _AUTH.finditer(line):
            yield "example" if _PLACEHOLDER.fullmatch(match[1]) else "auth_header"
    if "cookie" in lower:
        for match in _COOKIE.finditer(line):
            if not _REFERENCE.fullmatch(match[1]):
                yield "example" if _PLACEHOLDER.fullmatch(match[1]) else "cookie"
    if "@" in line:
        yield from _emails(lower)
        if "://" in line:
            for match in _USERINFO.finditer(line):
                if not _REFERENCE.fullmatch(match[2]):
                    yield "example" if _PLACEHOLDER.fullmatch(match[2]) else "credential_url"
    if ":" in line or "=" in line or "：" in line or "</" in line:
        if ("key" in lower or "token" in lower or "pass" in lower or "pwd" in lower
                or "secret" in lower or "session" in lower or "密钥" in line or "密码" in line
                or "口令" in line or "授权码" in line or "令牌" in line):
            if "</" in line:
                for pair in _XML.finditer(line):
                    value = pair["value"].strip()
                    if value:
                        yield "example" if _example(value, quoted=True) else "secret_value"
            if ":" in line or "=" in line or "：" in line:
                yield from _assignments(lines, index)
    if "1" in line and _MOBILE.search(line):
        yield "cn_mobile"
    if ("19" in line or "20" in line) and _ID.search(line):
        yield "cn_id"
    if ("微" in line or "wechat" in lower or "wxid" in lower or "vx" in lower or "qq" in lower
            or "座机" in line or "电话" in line or "固话" in line or "联系" in line) and _CONTACT.search(line):
        yield "contact"
    if "\\" in line or ("/" in line and (
        ":/" in line or "/users/" in lower or "/home/" in lower or "/root/" in lower or "/mnt/" in lower
    )):
        for match in _PATH.finditer(line):
            name = match["name"]
            if match["drive"] and name.lower() == "path" and _PATH_TO.match(line, match.end()):
                yield "example"
            elif name and (_REFERENCE.fullmatch(name) or _PLACEHOLDER.fullmatch(name)):
                yield "example"
            else:
                yield "local_path"
    if ("10." in line or "172." in line or "192.168." in line or "169.254." in line
            or (":" in line and ("fc" in lower or "fd" in lower or "fe" in lower))):
        for candidate in _IP.finditer(line):
            try:
                ipaddress.ip_address(candidate[0])
            except ValueError:
                continue
            yield "private_ip"
            break


def scan_text(text: str) -> Iterator[tuple[str, int]]:
    """Emit each category once per physical line, with deterministic ordering."""
    lines = text.splitlines()
    for number, line in enumerate(lines, 1):
        if line:
            for code in sorted(set(_line_codes(lines, number - 1))):
                yield code, number
