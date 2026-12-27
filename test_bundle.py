"""Synthetic Git bundles, constructed in memory without invoking Git or using repositories."""

import hashlib
import struct
import unittest
import zlib

from bundle import read_bundle


def oid(kind, body, algo="sha1"):
    return hashlib.new(algo, kind + b" " + str(len(body)).encode() + b"\0" + body).digest()


def varint(n, bits=7, flags=0):
    data = bytearray()
    while n >= 1 << bits:
        data.append(flags | 128 | (n & ((1 << bits) - 1)))
        n >>= bits
        bits, flags = 7, 0
    return bytes(data) + bytes([flags | n])


def backwards(distance):
    data = [distance & 127]
    while distance >> 7:
        distance = (distance >> 7) - 1
        data.append(128 | (distance & 127))
    return bytes(reversed(data))


def entry(kind, body, base=b""):
    return varint(len(body), 4, kind << 4) + base + zlib.compress(body)


def bundle(head, *entries, algo="sha1", extra=b"", count=None, version=2):
    header = b"# v2 git bundle\n" if algo == "sha1" else b"# v3 git bundle\n@object-format=sha256\n"
    header += extra + head.hex().encode() + b" refs/heads/demo\n\n"
    pack = struct.pack(">4sII", b"PACK", version, len(entries) if count is None else count) + b"".join(entries)
    return header + pack + hashlib.new(algo, pack).digest()


class BundleTests(unittest.TestCase):
    def rejected(self, raw):
        # Malformed input must never produce a successful partial inventory.
        with self.assertRaises((ValueError, IndexError, struct.error, zlib.error)):
            read_bundle(raw)

    def test_ordinary_objects_both_formats(self):
        for algo in ("sha1", "sha256"):
            with self.subTest(algorithm=algo):
                blob = b"example content\n" * 120
                leaf = oid(b"blob", blob, algo)
                tree = (b"100644 demo.txt\0" + leaf + b"100644 other.txt\0" + leaf
                        + b"160000 submodule\0" + bytes(len(leaf)))
                root = oid(b"tree", tree, algo)
                commit = b"tree " + root.hex().encode() + b"\n\nSynthetic commit\n"
                tip = oid(b"commit", commit, algo)
                tag = b"object " + tip.hex().encode() + b"\ntype commit\ntag demo\n\nSynthetic tag\n"
                raw = bundle(tip, entry(1, commit), entry(2, tree), entry(3, blob),
                             entry(4, tag), algo=algo, version=3 if algo == "sha256" else 2)
                header, objects, names = read_bundle(raw)
                self.assertIn(b"refs/heads/demo", header)
                self.assertEqual(objects, {tip.hex(): ("commit", commit), root.hex(): ("tree", tree),
                                           leaf.hex(): ("blob", blob), oid(b"tag", tag, algo).hex(): ("tag", tag)})
                self.assertEqual(names, {leaf.hex(): {b"demo.txt", b"other.txt"}})

    def test_forward_reference_and_deferred_offset_chain(self):
        original = b"demo"
        middle = original + b"!"
        final = b"Demo!"
        for algo in ("sha1", "sha256"):
            first = entry(7, b"\x04\x05\x90\x04\x01!", oid(b"blob", original, algo))
            second = entry(6, b"\x05\x05\x01D\x91\x01\x04", backwards(len(first)))
            head = oid(b"blob", final, algo)
            _, objects, _ = read_bundle(bundle(head, first, second, entry(3, original), algo=algo))
            self.assertEqual(objects[head.hex()], ("blob", final))
            self.assertEqual(objects[oid(b"blob", middle, algo).hex()], ("blob", middle))

    def test_offset_varint_long_copy_and_reference(self):
        original = bytes(range(256)) * 256
        first = entry(3, original)
        self.assertGreater(len(first), 127)
        # Copy without a size field means 65536 bytes; then copy five bytes starting at 257.
        delta = varint(len(original)) + varint(len(original) + 5) + b"\x80\x93\x01\x01\x05"
        second = entry(6, delta, backwards(len(first)))
        middle = original + original[257:262]
        final = b"new"
        third = entry(7, varint(len(middle)) + b"\x03\x03new", oid(b"blob", middle))
        _, objects, _ = read_bundle(bundle(oid(b"blob", final), first, second, third))
        self.assertEqual(objects[oid(b"blob", middle).hex()], ("blob", middle))
        self.assertEqual(objects[oid(b"blob", final).hex()], ("blob", final))

    def test_empty_blob(self):
        key = oid(b"blob", b"")
        _, objects, _ = read_bundle(bundle(key, entry(3, b"")))
        self.assertEqual(objects[key.hex()], ("blob", b""))

    def test_corruption_count_and_format(self):
        head = oid(b"blob", b"demo")
        obj = entry(3, b"demo")
        valid = bundle(head, obj)
        for raw in (b"", b"\n\n", valid[:-1], valid[:-1] + bytes([valid[-1] ^ 1]),
                    valid.replace(b"# v2", b"# v9"), bundle(head, obj, version=9),
                    bundle(head, obj, extra=b"@filter=blob:none\n"),
                    bundle(head, obj, extra=b"-" + head.hex().encode() + b" base\n"),
                    bundle(bytes(20), obj), bundle(head), bundle(head, obj, count=20001),
                    bundle(head, obj, obj), bundle(head, obj, count=2),
                    bundle(head, obj, b"trailing", count=1),
                    bundle(head, obj[:-1]), bundle(head, b"\x34bad"),
                    bundle(head, b"\x35" + obj[1:]), bundle(head, b"\x33" + obj[1:]),
                    bundle(head, entry(5, b"demo")), bundle(head, b"\xff" * 8),
                    bundle(head, varint((32 << 20) + 1, 4, 48))):
            self.rejected(raw)

    def test_missing_or_malformed_tree_child(self):
        for tree in (b"100644 demo\0" + bytes(20), b"100644 demo\0abc", b"100644 \0" + bytes(20), b"bad"):
            self.rejected(bundle(oid(b"tree", tree), entry(2, tree)))

    def test_bad_delta_inputs(self):
        original = b"base"
        key, obj = oid(b"blob", original), entry(3, original)
        instructions = b"\x04\x01\x01x"
        for target in (entry(7, instructions, bytes(20)), entry(6, instructions, b"\0"),
                       entry(6, instructions, backwards(len(obj) + 99))):
            self.rejected(bundle(key, obj, target))
        for delta in (b"", b"\x04", b"\x03\x01\x01x", b"\x04\x01\x00",
                      b"\x04\x01\x02x", b"\x04\x02\x01x", b"\x04\x01\x91\x03\x02",
                      b"\x04\x01\x91", b"\x04" + varint((32 << 20) + 1)):
            self.rejected(bundle(key, obj, entry(7, delta, key)))


if __name__ == "__main__":
    unittest.main()
