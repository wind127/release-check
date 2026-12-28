"""Synthetic positive/negative pairs for line-level syntax decisions."""
import json
from pathlib import Path
import sys
import unittest

from rules import scan_text

sys.path.insert(0, str(Path(__file__).resolve().parent / 'skills/github-preflight/scripts'))
from benign_syntax import proven


class SyntaxTests(unittest.TestCase):
    def assert_proven(self, name, line, code):
        self.assertIn((code, 1), list(scan_text(line)))
        self.assertTrue(proven(name, line, code))
        self.assertFalse(proven(name + '.txt', line, code))
        for other in ('private_key', 'service_token', 'gitleaks:hit', 'credential_url'):
            self.assertFalse(proven(name, line, other))

    def test_serialized_decorators(self):
        deco = "@pytest.mark.parametrize('x', [1])"
        source = 'import pytest\n' + deco + '\n' + deco + '\ndef case(x): pass'
        sample = json.dumps(source)
        for line in (sample, '  "input": ' + sample + ',', '{"a": ' + sample + '}'):
            self.assert_proven('items.json', line, 'email')
        address = 'person' + chr(64) + 'unit-fixture.zz'
        for bad in (source + '\n' + address, address + '\n' + source,
                    source.replace('parametrize(', 'parametrize.zz('),
                    source.replace('\n', r'\n'), source.replace('\n', 'n')):
            self.assertFalse(proven('items.json', json.dumps(bad), 'email'))
        self.assertFalse(proven('items.json', sample + ' broken', 'email'))
        self.assertFalse(proven('items.json', sample[:-1] + r'person\u0040unit-fixture.zz"', 'email'))

    def test_nonliteral_conditional(self):
        expr = 'const sec' + "ret = reset ? '' : userValue.trim() || (same ? undefined : '')"
        self.assert_proven('settings.tsx', expr, 'secret_value')
        self.assert_proven('settings.js', expr.replace("''", '""') + ';', 'secret_value')
        for bad in (expr.replace("''", "'unexpected'", 1), expr.replace('undefined', '"opaque"'),
                    expr + '; const pass' + 'word = "opaque"', expr + ' // extra',
                    expr.replace('trim()', 'trim("literal")')):
            self.assertFalse(proven('settings.tsx', bad, 'secret_value'))

    def test_system_root(self):
        env = "process.env.WINDIR || '"
        default = 'C' + ':' + '/Windows'
        fallback = env + default + "'"
        normalize = r".replaceAll('\\', '/').replace(':', '\\:')"
        form = '(' + fallback + ')' + normalize + " + '/Fonts/standard.ttf'"
        for line in (fallback, form, form.replace('/', r'\\', 1)):
            self.assert_proven('font.cjs', line, 'local_path')
        private = '/'.join(['Q:', 'Users', 'fixture', 'key'])
        for bad in (form.replace(default, private), form.replace(default, default + '/private'),
                    form + " + '" + private + "'", form + ' // ' + private,
                    form.replace('WINDIR', 'CUSTOM'), form.replace('standard.ttf', '../private.ttf')):
            self.assertFalse(proven('font.cjs', bad, 'local_path'))


if __name__ == '__main__':
    unittest.main()
