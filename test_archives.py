"""Only generated in-memory samples. Run with python -B -m unittest test_archives."""
import bz2
import gzip
import io
import lzma
import stat
import tarfile
import unittest
import zipfile
from unittest.mock import patch

import archives as ar


def zip_bytes(*files, comment=b"", method=zipfile.ZIP_DEFLATED):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", compression=method) as z:
        z.comment = comment
        for name, content in files:
            z.writestr(name, content)
    return out.getvalue()


def tar_bytes(name="dir/x.txt", value=b"text", fmt=tarfile.PAX_FORMAT, link=False,
              uname="", gname="", pax=None):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=fmt) as t:
        i = tarfile.TarInfo(name)
        i.uname, i.gname, i.pax_headers = uname, gname, pax or {}
        if link:
            i.type, i.linkname = tarfile.LNKTYPE, "outside"
        else:
            i.size = len(value)
        t.addfile(i, io.BytesIO(value))
    return out.getvalue()


def issues(data, root="out.zip"):
    return [event[6:] for path, event, body in ar.walk(root, data) if event.startswith("issue:")]


class ArchiveTests(unittest.TestCase):
    def test_recursive_and_repeated(self):
        tar = gzip.compress(tar_bytes())
        outer = zip_bytes(("p/one.tgz", tar), ("other.data", tar))
        events = list(ar.walk("archive.whl", outer))
        self.assertIs(events[0][2], outer)
        self.assertEqual(issues(outer), [])
        for leaf in ("p/one.tgz", "other.data"):
            self.assertIn((("archive.whl", leaf), "archive", tar), events)
            self.assertIn((("archive.whl", leaf, "dir/x.txt"), "file", b"text"), events)
        self.assertEqual(sum(t == "archive" for p, t, b in events), 3)

    def test_tar_wrappers(self):
        path = ("deck.docx", "word/document.xml")
        for comp in (gzip.compress, bz2.compress, lzma.compress, lambda x: x):
            buf = comp(tar_bytes(path[1]))
            self.assertIn((path, "file", b"text"), list(ar.walk(path[0], buf)))
            self.assertEqual(issues(buf, "test.tar"), [])

    def test_long_member_name(self):
        name = "a" * 138
        for fmt in (tarfile.PAX_FORMAT, tarfile.GNU_FORMAT):
            events = list(ar.walk("t.tar", tar_bytes(name, fmt=fmt)))
            self.assertIn((("t.tar", name), "file", b"text"), events)

    def test_single_compressed_file(self):
        for comp, ext in ((gzip.compress, "gz"), (bz2.compress, "bz2"), (lzma.compress, "xz")):
            name = "notes.txt." + ext
            events = list(ar.walk(name, comp(b"ok")))
            self.assertIn(((name, "notes.txt"), "file", b"ok"), events)

    def test_metadata(self):
        item = zipfile.ZipInfo("note.txt")
        item.comment = b"member"
        item.extra = b"\x12\x34\x04\x00more"
        buf = zip_bytes((item, b""), ("folder/", b""), comment=b"package")
        events = list(ar.walk("d.zip", buf))
        self.assertIn((("d.zip",), "meta", b"package"), events)
        self.assertIn((("d.zip", "note.txt"), "meta", b"member"), events)
        self.assertEqual(events.count((("d.zip", "note.txt"), "meta", b"more")), 1)
        self.assertIn((("d.zip", "folder/"), "dir", b""), events)

    def test_zip_compression_methods(self):
        for method in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2):
            buf = zip_bytes(("f", b"data"), method=method)
            self.assertIn((("out.zip", "f"), "file", b"data"), list(ar.walk("out.zip", buf)))
        buf = zip_bytes(("x", b"foo"), method=zipfile.ZIP_LZMA)
        self.assertIn("ARCHIVE_UNSUPPORTED", issues(buf))

    def test_tar_owner_review_preserves_meta(self):
        for user, group in (("sample-user", "wheel"), ("root", "sample-team"),
                            ("sample-user", "sample-team")):
            buf = tar_bytes(uname=user, gname=group)
            events = list(ar.walk("t.tar", buf))
            path = ("t.tar", "dir/x.txt")
            self.assertIn((path, "meta", f"{user}\n{group}".encode()), events)
            self.assertEqual([e for e in events if e[1].startswith("issue:")],
                             [(path, "issue:ARCHIVE_OWNER", b"")])
            self.assertEqual(ar.ISSUES["ARCHIVE_OWNER"][0], "review")

    def test_tar_pax_owner_and_standard_names(self):
        for user, group in (("root", "staff"), ("nobody", "wheel"), ("users", "UNKNOWN"), ("", "")):
            self.assertEqual(issues(tar_bytes(uname=user, gname=group)), [])
        for field in ("uname", "gname"):
            buf = tar_bytes(uname="root", gname="wheel", pax={field: "合成测试账号"})
            self.assertEqual(issues(buf), ["ARCHIVE_OWNER"])
        self.assertEqual(issues(tar_bytes(uname="sample-user", pax={"uname": "root"})), ["ARCHIVE_OWNER"])

    def test_traversal_and_collision(self):
        buf = zip_bytes(("../foo", b"one"), ("X", b"two"), ("x", b"three"),
                        ("C:\\out", b""), ("dir/x:ads", b""), ("/absolute", b""))
        self.assertEqual(issues(buf).count("ARCHIVE_PATH"), 4)
        self.assertIn("ARCHIVE_DUPLICATE", issues(buf))
        self.assertEqual(sum(e == "file" for p, e, b in ar.walk("out", buf)), 6)

    def test_links_never_followed(self):
        i = zipfile.ZipInfo("pointer")
        i.create_system = 3
        i.external_attr = (stat.S_IFLNK | 0o777) << 16
        for buf in (zip_bytes((i, b"outside")), tar_bytes(link=True)):
            self.assertIn("ARCHIVE_SPECIAL", issues(buf))
            self.assertFalse(any(t == "file" for p, t, v in ar.walk("out", buf)))

    def test_corrupt_or_truncated(self):
        for buf, name in [(b"no", "out.zip"), (b"\x1f\x8b", "out.bin"),
                          (zip_bytes(("x", b"x"))[:-9], "out.zip"),
                          (tar_bytes()[:1024], "out.tar"), (gzip.compress(b"data")[:-2], "out.gz")]:
            self.assertIn("ARCHIVE_CORRUPT", issues(buf, name))

    def test_bad_crc_keeps_following_members(self):
        buf = zip_bytes(("x", b"abc"), ("y", b"ok"), method=zipfile.ZIP_STORED)
        buf = buf.replace(b"abc", b"xyz", 1)
        self.assertIn("ARCHIVE_CORRUPT", issues(buf))
        self.assertIn((("out.zip", "y"), "file", b"ok"), list(ar.walk("out.zip", buf)))

    def test_encrypted_flag(self):
        buf = bytearray(zip_bytes(("x", b"data")))
        buf[6] |= 1
        buf[buf.index(b"PK\x01\x02") + 8] |= 1
        self.assertIn("ARCHIVE_ENCRYPTED", issues(bytes(buf)))

    def test_limits(self):
        buf = zip_bytes(("x", b"abc"), ("y", b"def"))
        for key, bound in (("MAX_ENTRIES", 1), ("MAX_MEMBER", 2), ("MAX_TOTAL", 4), ("MAX_INPUT", 1)):
            with patch.object(ar, key, bound):
                self.assertIn("ARCHIVE_LIMIT", issues(buf))
        with patch.object(ar, "MAX_DEPTH", 1):
            self.assertIn("ARCHIVE_LIMIT", issues(zip_bytes(("nested", buf))))
        with patch.object(ar, "MAX_MEMBER", 1024):
            self.assertIn("ARCHIVE_LIMIT", issues(gzip.compress(b"a" * 30000), "x.gz"))

    def test_extra_bytes_or_streams(self):
        for buf in (zip_bytes(("x", b"ok")) + b"more", tar_bytes() + b"x",
                    gzip.compress(b"a") + gzip.compress(b"b")):
            self.assertIn("ARCHIVE_TRAILING", issues(buf, "x.bin"))

    def test_unknown_and_regular(self):
        self.assertIn("ARCHIVE_UNSUPPORTED", issues(b"misc", "sample.7z"))
        for name, buf in (("x.bundle", b"# v2 git bundle\n"), ("empty", b"")):
            self.assertEqual(list(ar.walk(name, buf)), [((name,), "file", buf)])
        self.assertEqual(issues(zip_bytes()), [])


if __name__ == "__main__":
    unittest.main()
