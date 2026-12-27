"""Synthetic cases only. Assertions compare codes and line numbers, never raw values."""
import unittest

from rules import RULES, scan_text


def codes(text):
    return {code for code, _ in scan_text(text)}


class TextChecks(unittest.TestCase):
    def test_credential_families(self):
        body = ("5V" + "xt9N") * 6
        for prefix in ("ghp_", "ghs_", "github_pat_", "glpat-", "xoxb-", "npm_", "hf_",
                       "sk-", "sk-proj-", "sk_live_", "pypi-", "AIza"):
            self.assertIn("service_token", codes("!" + prefix + body))
        self.assertIn("service_token", codes("AKIA" + "T7" * 8))
        self.assertIn("service_token", codes("eyJ" + body + "." + body + "." + body))
        self.assertNotIn("service_token", codes("ghp_short" + " tiny-sk-demo"))

    def test_private_key_markers(self):
        for family in ("", "ENCRYPTED ", "RSA ", "OPENSSH ", "EC ", "DSA "):
            data = "-" * 5 + "BEGIN " + family + "PRIVATE KEY" + "-" * 5
            self.assertIn("private_key", codes(data))
        self.assertNotIn("private_key", codes("-" * 5 + "BEGIN PUBLIC KEY" + "-" * 5))

    def test_assignment_forms(self):
        val = "u9!" + "Qb" * 6
        for key in ("password", "clientSecret", "OPENAI_API_KEY", "GITHUB_TOKEN", "aws_secret_access_key",
                    "password", "access_token", "DB_PASSWD", "api-key", "PRIVATE_KEY", "pwd", "密钥", "密码"):
            self.assertIn("secret_value", codes(key + "=" + val))
            self.assertIn("secret_value", codes('"' + key + '": "' + val + '"'))
        self.assertIn("secret_value", codes("密码：" + val))
        self.assertIn("secret_value", codes("password='two words'"))

    def test_xml_secrets(self):
        for tag in ("password", "apiKey", "access_token", "Password", "secret"):
            self.assertIn("secret_value", codes("<" + tag + ">abc123</" + tag + ">"))
        self.assertEqual(codes("<password>your_password</password>"), {"example"})
        self.assertFalse(codes("<password/> <password>  </password> <other>4</other>"))

    def test_multiline_scalars_are_located_at_the_field(self):
        for data in ('{"password":\n"abc123"}', 'password:\r\n  abc123',
                     'password: |-\n  abc123\n  xyz', 'password: >\n  abc123',
                     'password:  # config\n  # next\n\n  abc123'):
            self.assertEqual(list(scan_text(data)), [("secret_value", 1)])
        self.assertFalse(codes('password:\n  nested: foo\n  other: bar'))
        self.assertFalse(codes('password:\n  "next": "abc"'))
        self.assertFalse(codes('password:\nother: simple'))
        self.assertEqual(codes('password:\n "your_password"'), {"example"})

    def test_long_assignments(self):
        for length in (512, 513, 100_000):
            for quote in ('"', "'"):
                self.assertIn("secret_value", codes("password=" + quote + "a" * length + quote))
        self.assertFalse(codes('password=""' + " " * 1000))

    def test_urls_auth_and_cookies(self):
        val = "xy" + "7nY" * 5
        self.assertIn("credential_url", codes("postgres://" + "tester:" + val + "@db.invalid"))
        self.assertIn("credential_url", codes("https://test.invalid/a?access_token=" + val))
        self.assertIn("credential_url", codes("https://test.invalid/a?x=1&api_key=" + val))
        self.assertIn("auth_header", codes('{"Authorization": "Bearer ' + val + '"}'))
        self.assertIn("auth_header", codes("AUTHORIZATION: Basic " + val))
        self.assertIn("cookie", codes('{"Cookie": "sid=' + val + '; foo=bar"}'))
        self.assertIn("cookie", codes("Set-Cookie: sid=" + val + "; HttpOnly"))

    def test_placeholders_and_code(self):
        for fake in ("$TOKEN", "$env:API_KEY", "${TOKEN}", "your_api_key", "<placeholder>",
                     "XXXXXX", "REDACTED", "%APP_KEY%", "{{ password }}"):
            self.assertFalse(codes("API_KEY='" + fake + "'") - {"example"})
        for fragment in ("token: string", "password = self.password", "API_KEY = os.getenv('TEST')",
                         "passwd == 'constant'", "pwd = process.env.PASSWORD", "token = read_token()"):
            self.assertFalse(codes(fragment) - {"example"})
        self.assertFalse(codes("cookie: sid=${SID}") - {"example"})
        self.assertIn("secret_value", codes("token=your_api_key; token=example-" + "ab45" * 6))

    def test_source_references_keep_real_literals_visible(self):
        for fragment in ("session_id: currentSessionId,", "session_id: string | null,",
                         "sessionId = x.session_id;", "sessionId: record.sessionKey,",
                         "sessionId = item?.sessionKey;", "token = /token=([^;]+)/gi;",
                         r"token = /token=([\w\d\-]+)/.exec(input)"):
            self.assertFalse(codes(fragment) - {"example"})
        for fragment in ('session_id: "currentSessionId"', "sessionId = 'x.session_id';",
                         "sessionId: abcd13yz", "SESSION_ID=UPPERCASE", "token=/Xh55X7B9+",
                         'password="abc"', 'pwd=123', 'password=red.blue'):
            self.assertIn("secret_value", codes(fragment))

    def test_quoted_unknown_variable(self):
        for val in ("$UnfamiliarName81", "%UNKNOWN_29%", "<not_known>", "{{unknown}}",
                    "$" + "{unknown}", "sessionId", "self.password"):
            self.assertIn("secret_value", codes('password="' + val + '"'))

    def test_contacts(self):
        for phone in ("138" + "0000" * 2, "+86 138 0000 0000", "86-138-0000-0000"):
            self.assertIn("cn_mobile", codes("电话：" + phone))
        self.assertNotIn("cn_mobile", codes("99138" + "0000" * 3))
        self.assertIn("contact", codes("微信号：DemoName22"))
        self.assertIn("contact", codes("QQ: 00" + "0" * 6))
        self.assertIn("contact", codes("电话：010-" + "0" * 8))
        self.assertIn("cn_id", codes("110000" + "20001010" + "000X"))
        self.assertNotIn("cn_id", codes("110000" + "20009999" + "000X"))

    def test_public_and_example_mail(self):
        self.assertFalse(codes("1234+demo@users.noreply.github.com"))
        self.assertFalse(codes("git@github.com:demo/project"))
        self.assertFalse(codes("package@1.2.3"))
        self.assertEqual(codes("hello@example.net"), {"example"})
        self.assertEqual(codes("name@demo.invalid"), {"example"})
        self.assertIn("email", codes("name@subdomain.internal"))
        self.assertIn("email", codes("someone@users.noreply.github.com.internal"))
        self.assertEqual(codes("a@example.com b@demo.local"), {"email", "example"})

    def test_paths(self):
        for path in (r"C:\Users\ExampleUser\Downloads", r"E:\\workspace\\build", "/Users/TestUser/a",
                     "/home/synthetic/.config", r"\\synthetic-pc\shared", "file:///Z:/private",
                     "D:/other-directory/subfolder", r"X:\中文\文件", "C:/Windows/System32",
                     r"Z:\\名字\\sample", "/mnt/r/dir/sub", "x:/path/tools/a"):
            self.assertIn("local_path", codes(path))
        for path in ("https://demo.invalid/users/a", "src/home/foo", "x://demo.invalid/a",
                     "[image](https://demo.invalid/a:/asset)", "font:/* note */sans-serif",
                     "a{background:url(/logo.png)}", "a:/*x*/before", "[ref]: /asset/logo"):
            self.assertNotIn("local_path", codes(path))

    def test_drive_example_does_not_hide_real_paths(self):
        for path in ("D:/path/to/...", r"D:\path\to\file", r"D:\\path\\to\\a", "file:///e:/PATH/TO/demo"):
            self.assertEqual(codes(path), {"example"})
            self.assertEqual(codes(path + " X:/真/文件"), {"example", "local_path"})
            self.assertEqual(codes("X:/真/文件 " + path), {"example", "local_path"})

    def test_network(self):
        for addr in ("10.0.0.1", "192.168.0.1", "172.31.0.1", "169.254.1.2", "fd00::1"):
            self.assertIn("private_ip", codes("http://" + addr + ":1234/"))
        for addr in ("127.0.0.1", "::1", "localhost", "172.32.1.100", "172.15.0.1",
                     "110.0.0.1", "10.400.0.1", "v1.10.0.1"):
            self.assertNotIn("private_ip", codes(addr))

    def test_line_numbers_deduplication(self):
        self.assertEqual(list(scan_text("\r\nx@demo.local y@demo.local\r\n\n192.168.3.1")),
                         [("email", 2), ("private_ip", 4)])
        self.assertEqual(list(scan_text("")), [])
        self.assertTrue(all(len(rule) == 3 and rule[0] in {"stop", "review", "note"}
                            for rule in RULES.values()))

    def test_long_lines(self):
        long = "a" * 250_000
        self.assertEqual(list(scan_text(long + "@demo.local")), [("email", 1)])
        self.assertIn("secret_value", codes(long + " token=" + "d9" * 10))
        self.assertFalse(codes("/" * 100_000))
        self.assertFalse(codes("eyJ-" * 60_000))
        for label in ("微信", "手机号", "电话", "Cookie:", "Authorization:", "password:"):
            self.assertFalse(codes(label + " " * 100_000 + "!"))
        self.assertFalse(codes("# password:\n" * 2000 + "  value"))


if __name__ == "__main__":
    unittest.main()
