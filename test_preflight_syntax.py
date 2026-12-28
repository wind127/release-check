"""Synthetic positive/negative pairs for line-level syntax decisions."""
import json
from pathlib import Path
import sys
import unittest

from rules import scan_text

sys.path.insert(0, str(Path(__file__).resolve().parent / 'skills/github-preflight/scripts'))
from benign_syntax import proven, proven_at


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

    def test_fetch_option_is_not_a_credential(self):
        rule = 'guard-secret'
        field = 'credentials'
        start = 'const response = await fetch('
        dynamic = chr(36) + '{encodeURIComponent(phrase)}'
        for mode in ('same-origin', 'omit', 'include'):
            opts = ', { ' + field + ": '" + mode + "' });"
            for arg in ('endpoint', 'resolve(endpoint)', '\x60/catalog?term=' + dynamic + '\x60'):
                line = start + arg + opts
                self.assertTrue(proven('query.ts', line, rule))
        for other in ('secret_value', 'auth_header', 'guardian-secret', 'cookie'):
                    self.assertFalse(proven('query.ts', line, other))
        alternate = ('state.loading ??= fetch(\x60/catalog/' + chr(36) + '{item}\x60, { '
                     + field + ': "omit", cache: "no-store" })')
        self.assertTrue(proven('query.js', alternate, rule))
        self.assertFalse(proven('query.txt', alternate, rule))
        for bad in (line.replace(mode, 'opaque'), line.replace(dynamic, 'fixed'),
                    line.replace(' });', ", headers: requestHeaders });"),
                    line.replace(' });', ", cookie: value });"), line + ' // comment',
                    line + '\n' + line, line + ' const key = value;',
                    alternate.replace('no-store', 'custom')):
            self.assertFalse(proven('query.ts', bad, rule))

    def test_primitive_types_only_inside_signatures(self):
        field = 'password'
        clause = field + ': string'
        for line in ('const validate = (' + clause + ') => {',
                     'async verify(handle: string, ' + clause + '): Promise<boolean> {',
                     'validate(' + clause + '): User | undefined {',
                     'setValue(' + clause + '): void;'):
            self.assert_proven('model.ts', line, 'secret_value')
            self.assertFalse(proven('model.js', line, 'secret_value'))
            for bad in (line.replace('string', '"opaque"', 1),
                        line.replace(clause, clause + " = 'opaque'"),
                        line + ' ' + field + " = 'opaque';", line + ' // extra'):
                self.assertFalse(proven('model.ts', bad, 'secret_value'))
        self.assertFalse(proven('model.ts', clause, 'secret_value'))

    def test_velocity_types_only(self):
        vx = 'vx' + ': number'
        vector = '{ x: number; y: number; ' + vx + '; vy: number }'
        named = 'export function advance(p: ' + vector + '): FrameState {'
        for line in (vx + ';', 'export function move(p: ' + vector + '): boolean {',
                     named, 'private current: ' + vector + ' | undefined;',
                     '| ' + vector.replace('{ ', "{ kind: 'ball.pass'; ") + ';'):
            self.assert_proven('motion.ts', line, 'contact')
            for bad in (line.replace(vx, 'vx' + ': contactid'), line + ' // ' + vx,
                        line + ' alert();', line.replace(vx, vx + ' = 999999')):
                self.assertFalse(proven('motion.ts', bad, 'contact'))
            self.assertFalse(proven('motion.js', line, 'contact'))
        self.assertFalse(proven_at('note.ts', [vx + ';'], 0, 'contact'))
        self.assertTrue(proven_at('note.ts', [vx + ';', 'vy: number;'], 0, 'contact'))
        for other in ("'opaque'", 'FrameState | ' + vx, 'FrameState /* extra */'):
            self.assertFalse(proven('motion.ts', named.replace('FrameState', other), 'contact'))

    def test_form_references_and_empty_flag_prefixes(self):
        field = 'password'
        for line in ('(locked ? ' + field + ' : user).focus();',
                     'body: JSON.stringify({ user, ' + field + ': box.value }),',
                     'const result = await submit({ user: user.value.trim(), ' + field + ': box.value });',
                     'const ' + field + ' = preferences.' + field + '!;',
                     "|| flag.startsWith('--" + field + "=') || flag.startsWith('--name=')"):
            self.assert_proven('form.ts', line, 'secret_value')
            self.assertFalse(proven('form.ts', line + ' // extra', 'secret_value'))
            self.assertFalse(proven('form.ts', line.replace(field, field + '="opaque"'), 'secret_value'))

    def test_python_check_requires_control_flow_not_scalar(self):
        name, code = 'access.py', 'secret_value'
        line = 'if not ' + 'secret' + ':'
        body = '    return failure(403)'
        self.assertIn((code, 1), list(scan_text(line + '\n' + body)))
        self.assertTrue(proven_at(name, [line, body], 0, code))
        self.assertFalse(proven_at('input.yml', [line, body], 0, code))
        self.assertFalse(proven_at(name, [line], 0, code))
        for bad in ('    "opaque"', '    opaque', '    return "opaque"', '    # note',
                    'return failure()', '    return failure("opaque")', body + '; after()'):
            self.assertFalse(proven_at(name, [line, bad], 0, code))
        self.assertFalse(proven_at(name, [line + ' "opaque"', body], 0, code))
        lines = [line, body, 'password' + ' = "not-a-valid-credential"']
        self.assertEqual([(code, 3)], [(c, n) for c, n in scan_text('\n'.join(lines))
                                      if not proven_at(name, lines, n - 1, c)])


if __name__ == '__main__':
    unittest.main()
