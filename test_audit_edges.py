"""Audit boundary checks using only byte buffers and synthetic/mocked inputs."""

import io
import json
import stat
import unittest
import zipfile
from types import SimpleNamespace
from unittest.mock import patch

from audit import Audit, digest


class _Input:
    def __init__(self, name, raw):
        self.name = name
        self.raw = raw

    def lstat(self):
        return SimpleNamespace(st_mode=stat.S_IFREG, st_size=len(self.raw), st_mtime_ns=1)

    stat = lstat

    def open(self, mode):
        if mode != "rb":
            raise AssertionError("read-only input expected")
        return io.BytesIO(self.raw)


def _zip(*entries, comment=b""):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.comment = comment
        for name, value in entries:
            z.writestr(name, value)
    return buf.getvalue()


def _run(*inputs, ocr=False):
    checker = Audit(ocr=ocr)
    for entry in inputs:
        checker.add(entry)
    return checker.finish()


def _codes(report):
    return {g["code"] for g in report["groups"]}


class AuditEdgeTests(unittest.TestCase):
    def test_no_raw_strings_in_output_including_archive_names_and_comments(self):
        marker = "syntheticPrivateMarker"
        body = ('first line\npassword="' + marker + '"').encode()
        nested = _zip((marker + ".txt", body))
        raw = _zip((marker + ".zip", nested), comment=body)
        report = _run(_Input(marker + ".zip", raw))
        self.assertNotIn(marker, json.dumps(report, ensure_ascii=False))
        groups = [g for g in report["groups"] if g["code"] == "secret_value"]
        self.assertEqual({g["source"] for g in groups}, {"正文", "包内元数据"})
        self.assertTrue(all(2 in g["lines"] for g in groups))

    def test_same_bytes_distinct_context_and_locations(self):
        body = b'password="syntheticPrivateMarker"'
        raw = _zip(("tests/t.md", body), ("file.txt", body))
        report = _run(_Input("a.zip", raw), _Input("b.zip", raw))
        rows = [g for g in report["groups"] if g["code"] == "secret_value"]
        self.assertEqual({g["test"] for g in rows}, {True, False})
        self.assertTrue(all(len(g["locations"]) == 2 and g["level"] == "stop" for g in rows))

    def test_manifest_nested_pass_mismatch_and_missing(self):
        body = b"synthetic"
        manifest = f"{digest(body)} *f\n{'0'*64}  f\n{digest(body)}  absent\n"
        raw = _zip(("f", b"not the counted child"), ("inside.zip",
                   _zip(("f", body), ("SHA256SUMS", manifest))))
        report = _run(_Input("demo.zip", raw))
        self.assertEqual(report["totals"]["checksums"], 1)
        self.assertTrue({"checksum_gap", "checksum"} <= _codes(report))

    def test_input_integrity_and_exception_redaction(self):
        linked = _Input("demo.zip", b"")
        linked.lstat = lambda: SimpleNamespace(st_mode=stat.S_IFLNK)
        linked.open = lambda _: self.fail("link target must not be opened")
        broken = _Input("broken", b"")
        broken.open = lambda _: (_ for _ in ()).throw(OSError("syntheticPrivateMarker"))
        changed = _Input("changing", b"abc")
        with patch("audit.file_hash", return_value=digest(b"xyz")):
            report = _run(linked, broken, changed)
        self.assertTrue({"link", "unreadable"} <= _codes(report))
        self.assertNotIn("syntheticPrivateMarker", json.dumps(report))
        rejected = {p for g in report["groups"] if g["code"] == "unreadable" for p, _ in g["locations"]}
        self.assertEqual(rejected, {"P02", "P03"})

    def test_mock_ocr_deduplication_and_redaction(self):
        images = _Input("doc.zip", _zip(("a.gif", b"GIF89afake"), ("b.gif", b"GIF89afake")))
        with patch("winocr.recognize", return_value=['password="syntheticPrivateMarker"']) as recognize:
            report = _run(images, ocr=True)
        recognize.assert_called_once_with([b"GIF89afake"])
        self.assertNotIn("syntheticPrivateMarker", json.dumps(report))
        self.assertIn("secret_value", _codes(report))
        self.assertEqual(report["totals"]["unique_images"], 1)
        self.assertEqual(report["totals"]["images"], 2)

    def test_ocr_error_and_empty_are_distinct_gaps(self):
        images = _Input("doc.zip", _zip(("a.gif", b"GIF89afake"), ("b.gif", b"GIF89adifferent")))
        with patch("winocr.recognize", return_value=["   ", None]):
            report = _run(images, ocr=True)
        self.assertTrue({"ocr_empty", "ocr_off"} <= _codes(report))
        with patch("winocr.recognize", side_effect=OSError("syntheticPrivateMarker")):
            report = _run(images, ocr=True)
        self.assertEqual(report["totals"]["ocr_off"], 2)
        self.assertNotIn("syntheticPrivateMarker", json.dumps(report))


if __name__ == "__main__":
    unittest.main()
