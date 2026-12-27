"""In-memory containers only. No EXIF, coordinates, or authors from real files."""

import struct
import unittest
import zlib

from media import inspect_media, MEDIA_RULES


def chunk(tag, data):
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data))


def png(*parts):
    head = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", head) + b"".join(parts)
            + chunk(b"IDAT", zlib.compress(b"\0" * 4)) + chunk(b"IEND", b""))


def webp(*parts):
    body = b"WEBP" + b"".join(k + struct.pack("<I", len(v)) + v + b"\0" * (len(v) % 2)
                             for k, v in parts)
    return b"RIFF" + struct.pack("<I", len(body)) + body


def jpeg_part(marker, value):
    return b"\xff" + bytes([marker]) + struct.pack(">H", 2 + len(value)) + value


def tiff(order):
    # A single ASCII Artist entry, a GPS pointer to an empty IFD, and a final NUL.
    return ((b"II" if order == "<" else b"MM") + struct.pack(order + "HIH", 42, 8, 2)
            + struct.pack(order + "HHII", 315, 2, 6, 38)
            + struct.pack(order + "HHII", 34853, 4, 1, 44) + b"\0"*4 + b"Demo1\0" + b"\0"*6)


class MediaTests(unittest.TestCase):
    def test_plain_with_disguised_extension(self):
        self.assertEqual(inspect_media("x.dat", png()), (True, [], []))
        self.assertEqual(inspect_media("x.md", b"plain"), (False, [], []))
        self.assertEqual(inspect_media("x.svg", b"<svg/>"), (False, [], []))

    def test_png_metadata(self):
        text = "合成测试"
        sample = png(chunk(b"tEXt", b"Author\0Demo"), chunk(b"zTXt", b"Test\0\0" + zlib.compress(b"sample")),
                     chunk(b"iTXt", b"Test\0\1\0zh\0\0" + zlib.compress(text.encode())))
        is_image, codes, parts = inspect_media("x.PNG", sample)
        self.assertTrue(is_image)
        self.assertIn("media_author", codes)
        self.assertFalse(any(MEDIA_RULES[c][0] == "gap" for c in codes))
        for marker in ("Test=sample", text, "Author=Demo"):
            self.assertIn(marker, "\n".join(parts))

    def test_xmp_webp(self):
        sample = webp((b"VP8L", b"demo1"), (b"XMP ", b'<test GPSLatitude="example" />'))
        image, codes, parts = inspect_media("data", sample)
        self.assertTrue(image)
        self.assertIn("media_xmp", codes)
        self.assertIn("media_gps", codes)
        self.assertIn("example", "".join(parts))

    def test_exif_endianness_and_jpeg_comment_after_sos(self):
        for order in ("<", ">"):
            jpeg = (b"\xff\xd8" + jpeg_part(225, b"Exif\0\0" + tiff(order))
                    + jpeg_part(218, b"mini") + b"sample\xff\x00\xff\xd1"
                    + jpeg_part(254, b"fixture") + b"\xff\xd9")
            for sample in (jpeg, png(chunk(b"eXIf", tiff(order))),
                           webp((b"VP8L", b"demo1"), (b"EXIF", tiff(order)))):
                image, codes, parts = inspect_media("data", sample)
                self.assertTrue(image)
                self.assertTrue({"media_exif", "media_author", "media_gps"} <= set(codes))
                self.assertNotIn("media_partial", codes)
                self.assertIn("Demo1", "".join(parts))
                if sample is jpeg:
                    self.assertIn("fixture", "".join(parts))

    def test_malformed_or_oversized_always_reports_gap(self):
        large = chunk(b"zTXt", b"Test\0\0" + zlib.compress(b"x" * (4 << 20)))
        for data in (png()[:-1], png() + b"extra", png(large),
                     png(chunk(b"eXIf", b"II\0\0")), png(chunk(b"iTXt", b"bad")),
                     png(chunk(b"zTXt", b"Test\0\0x")), b"\xff\xd8\xff\xe1\0\0",
                     b"GIF89a", b"\xff\xd8\xff\xd9", webp((b"EXIF", b"broken"))[:-1], b"fake"):
            image, codes, parts = inspect_media("x.png", data)
            self.assertTrue(image)
            self.assertTrue(any(MEDIA_RULES[c][0] == "gap" for c in codes))
            self.assertLess(sum(map(len, parts)), 4 << 20)

    def test_office_core(self):
        source = '<root xmlns:d="urn:dc"><d:creator/><lastModifiedBy>Demo</lastModifiedBy></root>'
        for encoding in ("utf-8", "utf-16"):
            image, codes, _ = inspect_media("docProps/core.xml", source.encode(encoding))
            self.assertFalse(image)
            self.assertIn("office_author", codes)
        self.assertEqual(inspect_media("docProps/core.xml", b"<root><creator/></root>"), (False, [], []))

    def test_office_comments(self):
        for name in ("ppt/comments/comment1.xml", "word/comments.xml", "xl/comments1.xml",
                     "xl/threadedComments/threadedComment1.xml", "ppt/commentAuthors.xml"):
            self.assertIn("office_comments", inspect_media(name, b"<comments/>")[1])

    def test_office_bad_xml_or_dtd(self):
        for data in (b"<unclosed>", b'<!DOCTYPE a [<!ENTITY x "example">]><a>&x;</a>'):
            _, codes, _ = inspect_media("docProps/core.xml", data)
            self.assertTrue(any(MEDIA_RULES[c][0] == "gap" for c in codes))


if __name__ == "__main__":
    unittest.main()
