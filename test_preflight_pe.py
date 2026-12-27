"""Synthetic PE images only. Nothing in these tests is executed."""
import io
from pathlib import Path
from struct import pack, pack_into
import sys
import unittest
import zipfile
import zlib
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent / 'skills/github-preflight/scripts'))
import pe_review
from pe_review import inspect_pe


def make_pe(payload=b'', *, wide=True, directory=None, overlay=b''):
    size = max(512, (len(payload) + 511) & ~511)
    data = bytearray(512 + size)
    data[:2] = b'MZ'
    pack_into('<I', data, 60, 128)
    opt = 152
    extra = 112 if wide else 96
    length = extra + 128
    pack_into('<4sHHIIIHH', data, 128, b'PE\0\0', 0x8664 if wide else 0x14c,
              1, 0, 0, 0, length, 2)
    pack_into('<H', data, opt, 0x20b if wide else 0x10b)
    pack_into('<I', data, opt + 16, 4096)
    pack_into('<II', data, opt + 32, 4096, 512)
    pack_into('<II', data, opt + 56, 4096 + ((size + 4095) & ~4095), 512)
    pack_into('<I', data, opt + extra - 4, 16)
    if directory:
        idx, addr, span = directory
        pack_into('<II', data, opt + extra + 8 * idx, addr, span)
    pack_into('<8sIIII', data, opt + length, b'.text', size, 4096, size, 512)
    pack_into('<I', data, opt + length + 36, 0x60000020)
    data[512:512 + len(payload)] = payload
    return bytes(data) + overlay


def packed_file(content, kind=b'x', extra=0):
    body = zlib.compress(content)
    toc = pack('!IIIIBc14s', 32, 0, len(body), len(content) + extra, 1, kind, b'entry')
    cookie = pack('!8sIIII64s', pe_review._COOKIE, len(body) + len(toc) + 88,
                  len(body), len(toc), 310, b'python310.dll')
    return body + toc + cookie


class PeTests(unittest.TestCase):
    def test_native_and_structural_errors(self):
        for wide in (True, False):
            data = make_pe(b'plain', wide=wide)
            self.assertFalse(inspect_pe(data)[2])
            for raw in (data[:-1], data[:128], b'MZ' + bytes(500), b'not an image'):
                self.assertIn('pe-structure', inspect_pe(raw)[2])
        self.assertIn('pe-structure', inspect_pe(make_pe(directory=(6, 4096, 1024)))[2])

    def test_raw_strings_in_each_encoding_and_alignment(self):
        contact = 'tester' + '@' + 'invalid.example'
        for encoding in ('ascii', 'utf-16-le', 'utf-16-be'):
            texts, _, gaps = inspect_pe(make_pe(b'\0' + contact.encode(encoding)))
            self.assertFalse(gaps)
            self.assertIn(contact, '\n'.join(texts))

    def test_unicode_and_split_paths_at_odd_boundaries(self):
        path = 'X' + ':' + '\\' + 'Users' + '\\' + '甲乙' + '\\' + 'sample.dat'
        for encoding in ('utf-8', 'utf-16-le'):
            for display in (path, path.replace('\\', '\\\\'), path.replace('\\', '%5C'),
                            path.replace('\\', '\\u005c'), path.replace(':', ':" + "')):
                raw = b'abZ' + display.encode(encoding) + b'\0\0'
                texts, _, gaps = inspect_pe(make_pe(raw))
                self.assertFalse(gaps)
                self.assertIn(path, '\n'.join(texts))

    def test_aliased_resources_and_debug_text_have_budgets(self):
        root = bytes(12) + pack('<HH', 0, 2) + pack('<II', 16, 32) * 2
        leaf = pack('<IIII', 4096 + 48, 128, 0, 0)
        data = make_pe(root + leaf + bytes(128), directory=(2, 4096, 48))
        with patch.object(pe_review, '_MAX_EXPANDED', 200):
            self.assertIn('pe-limit', inspect_pe(data)[2])
        record = b'RSDS' + bytes(20) + b'sample.pdb\0'
        table = bytes(12) + pack('<IIII', 2, len(record), 4096 + 56, 512 + 56)
        image = make_pe(table * 2 + record, directory=(6, 4096, 56))
        with patch.object(pe_review, '_MAX_TEXT', 40):
            self.assertIn('pe-limit', inspect_pe(image)[2])

    def test_debug_path_unaffected_by_binary_prefix(self):
        path = ('C' + ':' + '/Users/' + 'private' + '/程序.pdb')
        record = b'RSDS' + b'a' * 20 + path.encode() + b'\0'
        table = bytes(12) + pack('<IIII', 2, len(record), 4096 + 28, 512 + 28)
        texts, _, gaps = inspect_pe(make_pe(table + record, directory=(6, 4096, 28)))
        self.assertFalse(gaps)
        self.assertIn(path, '\n'.join(texts))
        bad = table[:-4] + pack('<I', 700)
        self.assertIn('pe-structure', inspect_pe(make_pe(bad + record, directory=(6, 4096, 28)))[2])

    def test_resources_and_overlay(self):
        z = io.BytesIO()
        with zipfile.ZipFile(z, 'w') as out:
            out.writestr('a.txt', b'hello')
        raw = z.getvalue()
        table = bytes(12) + pack('<HHII', 0, 1, 10, 24)
        entry = pack('<IIII', 4096 + 40, len(raw), 0, 0)
        for data in (make_pe(table + entry + raw, directory=(2, 4096, 40)),
                     make_pe(b'preamble' + raw), make_pe(overlay=raw)):
            _, members, gaps = inspect_pe(data)
            self.assertFalse(gaps)
            self.assertEqual(members, [('embedded-0.zip', raw)])
        loop = table[:-4] + pack('<I', 1 << 31)
        self.assertIn('pe-structure', inspect_pe(make_pe(loop, directory=(2, 4096, 24)))[2])
        self.assertIn('pe-overlay', inspect_pe(make_pe(overlay=b'unknown payload'))[2])

    def test_carchive_checks_payload_and_rejects_truncation(self):
        marker = b'controlled example'
        data = make_pe(overlay=packed_file(marker))
        self.assertEqual(inspect_pe(data)[1], [('embedded-0.txt', marker)])
        self.assertIn('pe-package', inspect_pe(make_pe(overlay=packed_file(marker, b'z')))[2])
        self.assertIn('pe-structure', inspect_pe(make_pe(overlay=packed_file(marker, extra=-1)))[2])
        with patch.object(pe_review, '_MAX_EXPANDED', 8):
            self.assertIn('pe-limit', inspect_pe(data)[2])
        with patch.object(pe_review, '_MAX_TEXT', 8):
            self.assertIn('pe-limit', inspect_pe(data)[2])


if __name__ == '__main__':
    unittest.main()
