"""Synthetic examples for the Python review candidate classifier."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent / 'skills/github-preflight/scripts'))
from fixture_review import reason


def classify(code, statement, extra='', name='test_samples.py', function='test_samples'):
    text = 'def ' + function + '(self):\n    ' + statement + '\n' + extra
    return reason(name, text.splitlines(), 1, code, text)


class FixtureTests(unittest.TestCase):
    def test_local_address_assertions(self):
        sample = 'demo' + chr(64) + 'lab.invalid'
        line = f'self.assertIn("email", codes("{sample}"))'
        for code in ('email', 'guard-contact'):
            self.assertEqual(classify(code, line), 'scanner-fixture')
            for address in ('person' + chr(64) + 'lab.invalid', 'demo' + chr(64) + 'ordinary.zz'):
                self.assertIsNone(classify(code, line.replace(sample, address)))
                self.assertIsNone(classify(code, line.replace(sample, sample + ' ' + address)))
            self.assertIsNone(classify(code, line, name='tests/client.py'))
            self.assertIsNone(classify(code, line, function='upload'))
            self.assertIsNone(classify(code, line + '; send()'))
            self.assertIsNone(classify(code, line + ' # more'))
            self.assertIsNone(classify(code, line + ' ('))
        for code in ('service_token', 'private_key', 'identity', 'gitleaks', 'auth_header'):
            self.assertIsNone(classify(code, line))

    def test_path_mock(self):
        sample = '/'.join(['Z:', 'mock', 'sample.exe'])
        line = 'self.assertTrue(log.record(' + repr(sample) + '))'
        for code in ('guard-path', 'local_path'):
            self.assertEqual(classify(code, line), 'desktop-fixture')
            bad = sample.replace('mock', 'Users/owner/mock')
            self.assertIsNone(classify(code, line.replace(sample, bad)))
            self.assertIsNone(classify(code, 'send(' + repr(sample) + ')'))

    def test_network_vectors(self):
        addresses = ['.'.join(map(str, [10, 0, i, 1])) for i in range(3)] + ['fd01' + '::1']
        line = 'for addr in ' + repr(tuple(addresses)) + ':'
        body = '        self.assertIn("private_ip", codes(addr))'
        self.assertEqual(classify('private_ip', line, body), 'scanner-fixture')
        self.assertIsNone(classify('private_ip', line, '        send(addr)'))
        self.assertIsNone(classify('private_ip', line.replace('::1', '::5'), body))

    def test_contact_examples_need_recognizable_markers(self):
        social = 'self.assertIn("contact", codes("wx' + 'id:mockCase01"))'
        self.assertEqual(classify('contact', social), 'scanner-fixture')
        self.assertIsNone(classify('contact', social.replace('mock', 'regular')))
        phone = '13' + '0' * 9
        line = 'for phone in ' + repr((phone, '+86 ' + phone)) + ':'
        body = '        self.assertIn("cn_mobile", codes(phone))'
        self.assertEqual(classify('cn_mobile', line, body), 'scanner-fixture')
        self.assertIsNone(classify('cn_mobile', line.replace(phone, phone[:-1] + '1', 1), body))

    def test_negative_request_and_pin(self):
        line = 'assert request(server, token' + '="old")[0] == 401'
        self.assertEqual(classify('secret_value', line), 'scanner-fixture')
        for bad in (line.replace('old', 'unknown'), line.replace('401', '200')):
            self.assertIsNone(classify('secret_value', bad))
        line = 'pwd' + ' = ' + repr('0' * 6)
        body = ('    make_pin(pwd)\n    ui.pin_entry.insert(0,pwd)\n'
                '    self.assertNotIn(pwd, report)')
        self.assertEqual(classify('secret_value', line, body), 'desktop-fixture')
        self.assertIsNone(classify('secret_value', line, body.replace('assertNotIn', 'assertIn')))
        self.assertIsNone(classify('secret_value', line.replace('0', 'a'), body))

    def test_scanner_assignment_requires_context(self):
        line = 'self.assertIn("secret_value", codes("pass' + 'word=" + "x" * 8))'
        for code in ('secret_value', 'guard-secret'):
            self.assertEqual(classify(code, line), 'scanner-fixture')
            self.assertIsNone(classify(code, line.replace('codes', 'send')))
            self.assertIsNone(classify(code, 'pass' + 'word = "unknown"', '    ' + line))
            self.assertIsNone(classify(code, '"""' + line + '\n    """'))
            self.assertIsNone(classify(code, line.replace('"x"', repr('a' * 100))))


if __name__ == '__main__':
    unittest.main()
