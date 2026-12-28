"""Eligibility for local, whole-source review of Python fixtures. Never execute input."""
import ast
import ipaddress
import re


_PATH = {'local_path', 'guard-path'}
_ASSIGNMENT = {'secret_value', 'guard-secret'}
_MAIL = {'email', 'guard-contact'}


def _scanner(code, line, before, after, literals):
    # Require the input to be passed to a scanner with an expected classification.
    window = before + line + '\n' + after
    if not re.search(r'self\.assert\w+\(.*\b(?:codes|scan_text)\(', window):
        return False
    if code in _MAIL:
        addresses = re.findall(r'([\w.+-]+)@([\w.-]+)', ' '.join(literals))
        return (len(addresses) == line.count('@') > 0 and 'email' in window
                and line.startswith('self.assert') and re.search(r'\b(?:codes|scan_text)\(', line)
                and all((re.fullmatch(r'(?:[a-z]|user|name|someone|demo|sample|test)', local)
                         and host.endswith(('.internal', '.local', '.test', '.invalid', '.example')))
                        or host in {'example.org', 'example.com', 'example.net'}
                        for local, host in addresses))
    if code == 'contact':
        return re.fullmatch(r"""self\.assertIn\(['"]contact['"], codes\(['"](?:微信号|微信|wxid)[:：]"""
                            r"""(?i:demo|test|mock)\w{2,10}['"]\)\)""", line)
    if code == 'cn_mobile':
        numbers = [re.sub(r'\D', '', n) for n in literals if len(n) >= 11]
        return (line.startswith('for phone in (') and 'cn_mobile' in after and len(numbers) >= 2
                and all(11 <= len(n) <= 13 and len(set(n[-8:])) == 1 for n in numbers))
    if code == 'private_ip':
        try:
            addresses = [ipaddress.ip_address(s) for s in literals]
        except ValueError:
            return False
        return (line.startswith('for addr in (') and 'private_ip' in after
                and len(set(addresses)) >= 4 and {ip.version for ip in addresses} == {4, 6}
                and all(ip.is_private and int(ip) % 256 in (1, 2) for ip in addresses))
    if code in _PATH:
        return 'local_path' in window and (('for path in (' in before + line and len(literals) >= 2)
                                           or 'codes(path' in line or '+ path)' in line)
    if code in _ASSIGNMENT:
        if not ('secret_value' in window or 'self.assertFalse(codes(' in window):
            return False
        if line.startswith('self.assert') and 'codes(' in line:
            return (' + ' in line and all(len(s) < 40 for s in literals)
                    or re.search(r"""\bpassword=['"]\w{1,4} \w{1,5}['"]""", line))
        return 'for fragment in (' in before + line and len(literals) >= 2 and 'codes(fragment)' in after
    return False


def _path(line, window):
    if 'SystemRoot' in window and 'patch.dict(' in window:
        return 'self.assert' in window and ('Windows' in line or 'relative' in line)
    if 'zip_bytes(' in window and 'issues(' in window and 'b""' in line:
        return True
    if 'for path in (' in window and 'assert' in window and '.exe' in line:
        return True
    if 'self.folder = Path(' in line or '.record(' in line or 'for invalid in ' in line:
        return re.search('fiction|fake|mock|sample', line, re.I)
    if 'fixture=dict(' in line:
        return 'example' in line.lower() and '.exe' in line
    return (('patch.object(' in window or 'assert' in window) and
            (('path=' in line or 'return_value=' in line) and '.exe' in line or 'WindowsApps' in line))


def reason(name, lines, index, code, text):
    """Offer a ticket only. The caller binds every decision to the entire source."""
    leaf = name.rsplit('/', 1)[-1]
    if (not re.fullmatch(r'(?:test_\w+|\w+_test|demo)\.py', leaf)
            or code not in _PATH | _MAIL | _ASSIGNMENT | {'contact', 'cn_mobile', 'private_ip'}
            or len(text) > 128_000 or not 0 <= index < len(lines)):
        return None
    line = lines[index].strip()
    if len(line) > 512 or '#' in line:
        return None
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return None
    func, statements, literals = None, 0, []
    for node in ast.walk(tree):
        if not getattr(node, 'lineno', 0) or not node.lineno <= index + 1 <= node.end_lineno:
            continue
        if isinstance(node, ast.FunctionDef):
            func = node
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if node.lineno != node.end_lineno:
                return None
            literals.append(node.value)
        if isinstance(node, ast.stmt) and node.lineno == index + 1:
            statements += 1
    if not func or statements > 1:
        return None
    before = ''.join(s.strip() + '\n' for s in lines[max(func.lineno - 1, index - 6):index])
    after = '\n'.join(lines[index + 1:min(func.end_lineno, index + 7)])
    window = before + line + '\n' + after
    if code in _PATH:
        for match in re.finditer(r'(?i)(?:users?|home)[/\\]+([^/\\\'"]+)', line):
            if not re.fullmatch(r'(?i)(?:example|test|sample|synthetic|demo|mock|fixture)(?:user)?', match[1]):
                return None
    if leaf == 'demo.py':
        if (code in _PATH and 'synthetic' in (ast.get_docstring(tree) or '').lower()
                and line.startswith('for ') and 'demo' in line.lower() and 'yield ' in after
                and 'local_path' in text and 'ZipFile(' in text):
            return 'scanner-fixture'
        return None
    if code == 'secret_value' and re.fullmatch(
            r"""def request\(\w+, api=["']\w{1,8}["'], payload=None, token=None\):""", line):
        if 'assert request(' in text and '== 401' in text:
            return 'scanner-fixture'
    if not func.name.startswith('test_') and not (func.name == 'setUp' and code in _PATH):
        return None
    if _scanner(code, line, before, after, literals):
        return 'scanner-fixture'
    if code in _PATH and _path(line, window):
        return 'desktop-fixture'
    if code in _ASSIGNMENT and 'synthetic' in line.lower() and 'secret_value' in window:
        if ('_zip(' in after and 'self.assert' in after) or ('with patch(' in line and 'assertNotIn(' in after):
            return 'scanner-fixture'
    if code == 'secret_value':
        if re.fullmatch(r"""assert request\(\w+(?:, ["']\w+["'], \{["']action["']: ["']\w+["']\})?, token=(?:old|["']old["'])\)\[0\] == 401""", line):
            return 'scanner-fixture'
        if re.fullmatch(r"""pwd\s*=\s*["']\d{6}["']""", line):
            body = '\n'.join(lines[func.lineno - 1:func.end_lineno])
            if 'make_pin(pwd)' in body and 'pin_entry.insert(0,pwd)' in body and 'self.assertNotIn(pwd,' in body:
                return 'desktop-fixture'
    return None
