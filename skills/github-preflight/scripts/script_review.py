"""Eligibility for explicit review, never an exemption. Match bounded source statements."""
import re

_JS = ('.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs')
_TEST = re.compile(r'(?:^|/)(?:tests?/[^/]+|[^/]+\.(?:test|spec))\.[cm]?[jt]sx?$')
_FIELD = re.compile(r"""(?i)\b([\w$]*(?:token|secret|api_?key|password|session_?id))\s*[:=]\s*(['"])([^'"]*)\2""")
_FAKE = re.compile(r'(?i)(?:(?:hook|unit|worker|desk|test|mock|fake|dummy|fixture|demo|local|wrong|office)-'
                   r'(?:key|secret|token|password|pass)|not-a-(?:secret|token|session)|[a-z]{1,6}|[a-z]{3,10}-test)')
_PATH_USER = re.compile(r'(?i)(?:users?|home)[/\\]+([^/\\\s"\x27]+)')
_FIELD_NAME = re.compile(r'(?i)(?:secret|token|api_?key|password|session_?id)\s*[:=]')


def _expression(line):
    """Narrow non-literal uses requiring a human check of the entire file."""
    if re.fullmatch(r"""case ['"]--[a-z-]{2,30}['"]:""", line):
        return True
    if re.fullmatch(r"""(?:\w+\.)?password = \w+\.password \?\? (?:''|""|randomBytes\(\d+\).toString\(['"][a-z0-9]+['"]\));""", line):
        return True
    if re.fullmatch(r'(?:secret|[A-Z_]+TOKEN): \w+\.\w+,', line):
        return True
    if re.fullmatch(r'\w+\.token = [a-z]{1,10};', line):
        return True
    if (line.startswith('const ') and re.fullmatch(
            r"""const \w+ = await \w+\.signIn\(\w+, await askHidden\(\w+ \? ['"][A-Za-z :?()]{1,32}['"] : ['"][A-Za-z :?()]{1,32}['"]\)\);""", line)):
        return True
    if re.fullmatch(r'const (?:sessionId|token) = \w+(?:\.env)?\.\w+!?;', line):
        return True
    if line.startswith(('// ', '/** ')):
        return (len(line) < 170 and len(_FIELD_NAME.findall(line)) == 1
                and re.search(r'(?i)\b(?:password|token): [a-z]{2,6}(?:\x27s)? ', line)
                and not re.search(r'[\d=@]|[A-Za-z_-]{19,}', line))
    if line.startswith('<form ') and line.count('type="password"') == 1:
        return (line.endswith('</p>' + chr(96) + ',') and 'autocomplete=' in line
                and 'value=' not in line.lower() and not _FIELD_NAME.search(line))
    if line.startswith('if (') and 'env[' in line and '.test(' in line:
        return bool(re.fullmatch(r"""if \([\w?.]+ === ['"][a-z]+['"]\) env\[\w+\.test\([\w.]+\) \? ['"][A-Z_]+['"] : ['"][A-Z_]+['"]\] = [\w.]+\.token;""", line))
    return bool(re.fullmatch(r"""return \w+ === ['"][a-z]+['"] \? ['"][a-z]{2,8}['"] : ['"][a-z]{2,8}['"];""", line))


def _fixture(line):
    from rules import _ASSIGN, _XML
    fields = list(_FIELD.finditer(line))
    # The underlying rule coalesces multiple assignments on the same line.
    # A mock session cannot vouch for a second, unrecognised scalar or XML key.
    if _XML.search(line) or any(not any(f.start() <= m.start() and f.start(2) == m.end()
                                       for f in fields) for m in _ASSIGN.finditer(line)):
        return False
    if not fields or len(fields) != len(_FIELD_NAME.findall(line)):
        return False
    for field in fields:
        key, _, value = field.groups()
        if key.lower().endswith(('sessionid', 'session_id')):
            if not re.fullmatch(r'[a-z0-9_.-]{0,48}', value):
                return False
        elif not _FAKE.fullmatch(value):
            return False
    return True


def reason(name, lines, index, code, text):
    if not name.lower().endswith(_JS) or len(text) > 512_000:
        return None
    line = lines[index].strip()
    if not line or len(line) > 512:
        return None
    if code == 'secret_value' and _expression(line):
        return 'code-expression'
    if not (_TEST.search(name) and 'node:test' in text and 'node:assert' in text and 'assert.' in text):
        return None
    if code in ('email', 'guard-contact'):
        left, _, right = line.partition('@')
        if (line.count('@') == 1 and left.endswith('git') and right.startswith('github.com:')
                and line.startswith(('assert.match(', 'execFileSync('))):
            return 'test-argument'
        if (line.startswith('assert.deepEqual(') and 'prompt:' in line and '.slice(' in line
                and line.count('@') == 2 and len(re.findall(r"""['"]\s?@[a-zA-Z0-9_-]+[.][a-zA-Z]+ """, line)) == 2):
            return 'test-argument'
    if code in ('local_path', 'guard-path'):
        users = _PATH_USER.findall(line)
        if (users and line.startswith('assert.equal(') and line.endswith(');')
                and len(set(users)) == 1 and re.fullmatch('[a-z]{2,4}', users[0])
                and ('/home/' + users[0] + '/') in text
                and re.search(r'(?i)\\+Users\\+' + users[0] + r'\\+', text)):
            return 'test-argument'
    if '127.0.0.1' not in text:
        return None
    if code == 'cookie' and 'createServer(' in text:
        if (line.startswith(('const headers = {', 'const page = await ')) and line.lower().count('cookie') == 1
                and re.search(r"""cookie: ['"][a-zA-Z0-9_]{1,18}=[A-Za-z0-9]{1,3}(?:; [a-zA-Z]+=[A-Za-z0-9])?['"]""", line)):
            return 'loopback-test'
    if code == 'auth_header':
        auth = re.findall(r"""['"]Bearer ([a-z-]{3,20})['"]""", line)
        from rules import _AUTH
        if (len(auth) == len(list(_AUTH.finditer(line))) == 1 and _FAKE.fullmatch(auth[0])
                and len(re.findall(r'(?i)\b(?:bearer|basic)\s+', line)) == 1
                and line.startswith(('assert.', 'authorization:')) and text.count(auth[0]) >= 2):
            return 'loopback-test'
    if code == 'secret_value' and re.fullmatch(
            r'if \((\w+) === undefined\) delete process\.env\.(\w+); else process\.env\.\2 = \1;', line):
        return 'code-expression'
    if code == 'secret_value' and line.startswith('writeFileSync(path.join('):
        fixture = re.fullmatch(
            r"""writeFileSync\(path\.join\(\w+, '[\w.]+'\), '\{"(\w+)":"(\w+)"\}', \{ mode: 0o600 \}\);""", line)
        if fixture and fixture[1] == 'token' and fixture[2] in {'secret', 'dummy', 'fake', 'test'}:
            return 'loopback-test'
    if code in ('secret_value', 'guard-secret') and _fixture(line):
        return 'loopback-test'
    return None
