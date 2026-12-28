"""Narrow proofs for one text rule on one physical line. Never evaluate input."""
import json
import re

_JS = ('.js', '.jsx', '.cjs', '.mjs', '.ts', '.tsx', '.cts', '.mts')
_IDENT = r'[A-Za-z_$][A-Za-z0-9_$]{0,63}'
_EMPTY = r"""(?:''|"")"""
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
        if code == 'secret_value':
            return _CONDITIONAL.fullmatch(line) is not None
        if code == 'local_path':
            return _SYSTEM_ROOT.fullmatch(line) is not None
    return False
