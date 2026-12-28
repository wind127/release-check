"""Narrow proofs for one text rule on one physical line. Never evaluate input."""
import json
import re

_TS = ('.ts', '.tsx', '.cts', '.mts')
_JS = ('.js', '.jsx', '.cjs', '.mjs') + _TS
_IDENT = r'[A-Za-z_$][A-Za-z0-9_$]{0,63}'
_EMPTY = r"""(?:''|"")"""
# No defaults, implementation body, parameter literals or trailing comments.
_PARAM = rf'{_IDENT}\??\s*:\s*(?:string|boolean|number)'
_ARGS = rf'\(\s*{_PARAM}(?:\s*,\s*{_PARAM}){{0,7}}\s*\)'
_TYPE = r'(?:string|boolean|number|void|undefined|[A-Z][A-Za-z0-9]{0,31})'
_RETURN = rf'{_TYPE}(?:\s*\|\s*{_TYPE})?'
_SIGNATURE = re.compile(
    rf'(?:const\s+{_IDENT}\s*=\s*{_ARGS}\s*=>\s*\{{|'
    rf'(?:async\s+)?{_IDENT}\s*{_ARGS}\s*:\s*(?:{_RETURN}|Promise<{_RETURN}>)\s*[;{{])'
)
# Some contact detectors interpret the horizontal velocity field as a user ID.
_AXES = r'x\s*:\s*number;\s*y\s*:\s*number;\s*(?:z\s*:\s*number;\s*)?'
_MOTION = _AXES + r'vx:\s*number;\s*vy:\s*number(?:;\s*vz:\s*number)?'
_VECTOR = re.compile(
    rf'(?:vx:\s*number;|'
    rf'private\s+{_IDENT}:\s*\{{\s*{_MOTION}(?:;\s*{_PARAM}){{0,4}}\s*\}}\s*\|\s*undefined;|'
    rf'(?:export\s+function\s+)?{_IDENT}\((?:{_PARAM},\s*)?{_IDENT}:\s*\{{\s*{_MOTION}\s*\}}\):\s*{_TYPE}\s*\{{|'
    rf"""\|\s*\{{\s*(?:t|type|kind):\s*(['"])[a-z]{{1,12}}\.[a-z]{{1,12}}\1;\s*{_MOTION}\s*\}};)"""
)
# In fetch options only the three standard modes qualify. Limit the entire
# request to a variable, a simple call, or a relative route with dynamic input.
_SUB = rf'\$\{{(?:{_IDENT}|encodeURIComponent\({_IDENT}\))\}}'
_ROUTE = rf'\x60(?:/(?:[a-z]{{1,16}}|{_SUB})){{1,5}}(?:\?[a-z]{{1,12}}=(?:{_SUB}){{1,3}})?\x60'
_FETCH_RULE = 'guard-secret'
_FETCH = re.compile(
    rf'(?:const\s+{_IDENT}\s*=\s*await|{_IDENT}\.{_IDENT}\s*\?\?=)\s+'
    rf'fetch\((?:{_IDENT}(?:\({_IDENT}\))?|{_ROUTE}),\s*\{{\s*'
    r"""credentials:\s*(['"])(?:include|omit|same-origin)\1"""
    r"""(?:,\s*cache:\s*(['"])no-store\2)?\s*\}\);?"""
)
_FORM = re.compile(
    rf'(?:\({_IDENT}\s*\?\s*{_IDENT}\s*:\s*{_IDENT}\)\.focus\(\);|'
    rf'(?:const\s+{_IDENT}\s*=\s*await\s+{_IDENT}|body:\s*JSON\.stringify)'
    rf'\(\{{\s*{_IDENT}(?::\s*{_IDENT}\.value\.trim\(\))?,\s*password:\s*{_IDENT}\.value\s*\}}\)[;,]|'
    rf'const\s+password\s*=\s*{_IDENT}\.password!;)'
)
_FLAG = re.compile(rf"""(?:\|\|\s*{_IDENT}\.startsWith\((['"])--[a-z][a-z-]{{0,30}}=\1\)\s*){{1,6}}""")
_DENIAL = re.compile(
    r'(?:return|raise) (?:[A-Za-z_]\w{0,63}\.){0,3}[A-Za-z_]\w{0,63}\('
    r"""(?:4[0-9]{2}(?:,\s*\{(['"])(?:error|message|detail)\1:\s*(['"])[\w .,，。！？、]{1,120}\2\})?)?\)"""
)
_CONDITIONAL = re.compile(
    rf'(?:const|let)\s+secret\s*=\s*{_IDENT}\s*\?\s*{_EMPTY}\s*:\s*'
    rf'{_IDENT}\.trim\(\)\s*\|\|\s*\(\s*{_IDENT}\s*\?\s*undefined\s*:\s*{_EMPTY}\s*\)\s*;?'
)
# Accept only a system-root fallback, optional slash/colon normalization and
# an optional system font. No free-form trailing code, literals or comments.
_SYSTEM_ROOT = re.compile(
    rf'(?:(?:const|let)\s+{_IDENT}\s*=\s*)?'
    r'(\(\s*)?process\.env\.WINDIR\s*\|\|\s*'
    r"""(['"])(?i:c:(?:/|\\\\)windows)\2(?(1)\s*\))"""
    r"""(?:\.replace(?:All)?\(\s*(['"])[:/\\]{1,3}\3\s*,\s*(['"])[:/\\]{1,3}\4\s*\)){0,2}"""
    r"""(?:\s*\+\s*(['"])/Fonts/[A-Za-z0-9_-]{1,64}\.(?:ttf|otf|ttc)\5)?\s*;?"""
)
_DECORATOR = "@pytest.mark.parametrize("


def _decorators(line):
    # The scanner sees the n from a serialized newline as an email username.
    # Require a real newline after decoding, and account for every @ sign.
    count = line.count('@')
    if not count or line.count(r'\n' + _DECORATOR) != count:
        return False
    item = line.removesuffix(',').rstrip()
    if item.startswith('{') and item.endswith('}'):
        item = item[1:-1].strip()
    field = re.match(r'"[A-Za-z0-9_-]+"\s*:\s*', item)
    if field:
        item = item[field.end():]
    if not item.startswith('"'):
        return False
    try:
        value = json.loads(item)
    except ValueError:
        return False
    return value.count('@') == count and value.count('\n' + _DECORATOR) == count


def proven(name: str, line: str, code: str) -> bool:
    """Return true only when the entire finding of this type is explained."""
    if len(line) > 32768 or '\n' in line or '\r' in line:
        return False
    name = name.lower()
    line = line.strip()
    if code == 'email' and name.endswith('.json'):
        return _decorators(line)
    if name.endswith(_JS):
        if code == _FETCH_RULE:
            return _FETCH.fullmatch(line) is not None
        if name.endswith(_TS) and code == 'contact':
            return _VECTOR.fullmatch(line) is not None
        if code == 'secret_value':
            return bool(_CONDITIONAL.fullmatch(line) or _FLAG.fullmatch(line)
                        or (name.endswith(_TS) and (_SIGNATURE.fullmatch(line) or _FORM.fullmatch(line))))
        if code == 'local_path':
            return _SYSTEM_ROOT.fullmatch(line) is not None
    return False


def proven_at(name: str, lines: list[str], index: int, code: str) -> bool:
    """The scalar scanner also attributes a following indented value to a colon."""
    line = lines[index]
    if code == 'contact' and line.strip() == 'vx' + ': number;':
        if index + 1 == len(lines) or lines[index + 1].strip() != 'vy: number;':
            return False
    if code == 'secret_value' and name.lower().endswith('.py'):
        if not re.fullmatch(r'[ \t]*if not (?:secret|token|password):[ \t]*', line) or index + 1 == len(lines):
            return False
        # Check the continuation too. A bare or quoted scalar must still stop.
        body = lines[index + 1]
        return (len(body) - len(body.lstrip()) > len(line) - len(line.lstrip())
                and _DENIAL.fullmatch(body.strip()) is not None)
    return proven(name, line, code)
