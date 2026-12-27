"""Read-only supplemental image evidence, independent of the host OCR engine."""
from pathlib import Path
import struct
import sys
import unittest
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent / 'skills/github-preflight/scripts'))
from media_review import simple_svg, uniform_png


def chunk(name, data):
    return struct.pack('>I', len(data)) + name + data + struct.pack('>I', zlib.crc32(name + data))


def png(rows, extra=b'', tail=b'', width=2, height=2):
    head = struct.pack('>IIBBBBB', width, height, 8, 6, 0, 0, 0)
    pixels = zlib.compress(rows) + tail
    return (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', head) + extra + chunk(b'IDAT', pixels[:4])
            + chunk(b'IDAT', pixels[4:]) + chunk(b'IEND', b''))


class VisualEvidenceTests(unittest.TestCase):
    def test_static_shapes(self):
        for xml in (
            '<svg><circle r="3"/></svg>',
            '<?xml version="1.0" encoding="UTF-8"?><svg xmlns="http://www.w3.org/2000/svg"'
            ' width="16px" height="16" viewBox="0 0 16 16"><g fill="currentColor">'
            '<path d="M2 4L8 8l-2.5 2Z" stroke="#333"/></g></svg>',
            '<svg><polyline points="0,0 1,1 3,1" stroke-linejoin="round"/></svg>',
        ):
            self.assertTrue(simple_svg(xml.encode()))

    def test_nontrivial_shapes_stay_pending(self):
        for item in (
            '<script/>', '<image href="data:,"/>', '<use href="#a"/>', '<foreignObject/>',
            '<rect fill="url(#gradient)"/>', '<g onload="run()"/>', '<g style="fill:red"/>',
            '<g xmlns="urn:custom"/>', '<g xmlns:foreign="urn:custom"/>',
            '<g id="identifier"/>', '<text>sample</text>', 'sample', '<rect/>sample',
            '<rect width="&#49;"/>', '<path d="M2 3 url(file)"/>', '<!--sample-->',
            '<![CDATA[text]]>', '<g/><svg/>', '<circle/>' * 33,
            '<path d="M' + '1 1 ' * 90 + '"/>',
        ):
            with self.subTest(item=item):
                self.assertFalse(simple_svg(('<svg>' + item + '</svg>').encode()))
        for raw in (b'<!DOCTYPE svg><svg/>', b'<?xml-stylesheet href="demo"?><svg/>',
                    b'<svg>', b'<svg/>\0', b'<svg/>\xff', b'<svg/>trailer',
                    b'<svg/>' + b' ' * 16384):
            self.assertFalse(simple_svg(raw))

    def test_uniform_rgba_all_filters(self):
        pixel = bytes([1, 32, 255, 0])
        half = bytes([1, 16, 128, 0])
        zero = bytes(4)
        for method, (top, left, corner) in enumerate((
                (pixel, pixel, pixel), (zero, pixel, zero), (pixel, zero, zero),
                (half, half, zero), (zero, zero, zero))):
            flag = bytes([method])
            rows = flag + pixel + top + flag + left + corner
            self.assertTrue(uniform_png(png(rows)))
            # Change RGB underneath full transparency, leaving alpha unchanged.
            changed = rows[:-2] + bytes([rows[-2] ^ 1, 0])
            self.assertFalse(uniform_png(png(changed)))

    def test_not_proof_of_empty_image(self):
        rows = bytes(18)
        valid = png(rows)
        changed = valid[:-1] + bytes([valid[-1] ^ 1])
        for raw in (b'', valid[:-4], valid + b'after', changed, png(b'\x05' + rows[1:]),
                    png(rows, extra=chunk(b'tEXt', b'demo\0data')),
                    png(rows, tail=zlib.compress(rows)), png(rows, width=2**30),
                    png(rows + b'\0'), png(rows[:-1]), png(rows, extra=chunk(b'acTL', bytes(8)))):
            self.assertFalse(uniform_png(raw))


if __name__ == '__main__':
    unittest.main()
