"""Offline animation checks with generated images only."""
from io import BytesIO
from pathlib import Path
from struct import pack
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent
sys.path[:0] = [str(ROOT / 'skills/github-preflight/scripts'), str(ROOT)]
import gif_scan

try:
    import numpy as np
    from PIL import Image
except ImportError:
    Image = None


def animation():
    output = BytesIO()
    images = [Image.new('RGB', (12, 10), color) for color in ('red', 'blue', 'green')]
    images[0].save(output, 'GIF', save_all=True, append_images=images[1:],
                   loop=0, duration=[100, 0, 100], optimize=True)
    return output.getvalue()


def packet(x, color, disposal, transparent=False):
    # A single-pixel tile, two-entry palette, clear code, pixel index and stop.
    gce = b'!\xf9\x04' + bytes([(disposal << 2) | int(transparent)]) + bytes(4)
    desc = b',' + pack('<HHHHB', x, 0, 1, 1, 128)
    index = 0 if transparent else 1
    codes = pack('<H', 4 | (index << 3) | (5 << 6))
    return gce + desc + bytes(3) + color + b'\x02\x02' + codes + b'\0'


def tiles(*frames):
    return b'GIF89a' + pack('<HHBBB', 2, 1, 128, 0, 0) + bytes(6) + b''.join(frames) + b';'


@unittest.skipUnless(Image is not None, 'requires Pillow and NumPy')
class GifTests(unittest.TestCase):
    def inspect(self, data):
        self.frames, self.strings = [], []
        return gif_scan.inspect_gif(data, self.frames.append, self.strings.append)

    def test_route_and_all_frames(self):
        raw = animation()
        self.assertTrue(gif_scan.is_animated(raw))
        self.assertFalse(gif_scan.is_animated(b'no image'))
        self.assertFalse(gif_scan.is_animated(tiles(packet(0, b'abc', 1))))
        self.assertFalse(self.inspect(raw))
        self.assertEqual([frame[0, 0].tolist() for frame in self.frames],
                         [[255, 0, 0], [0, 0, 255], [0, 128, 0]])
        self.assertTrue(all(frame.shape == (10, 12, 3) and frame.dtype == np.uint8
                            for frame in self.frames))
        self.assertEqual(self.strings, [])

    def test_composited_rectangles_and_disposal(self):
        raw = tiles(packet(0, b'abc', 1), packet(1, b'def', 3), packet(0, b'ghi', 2),
                    packet(1, b'jkl', 1), packet(1, b'mno', 0, True))
        self.assertFalse(self.inspect(raw))
        self.assertEqual([frame.tobytes() for frame in self.frames],
                         [b'abc' + bytes(3), b'abcdef', b'ghi' + bytes(3),
                          bytes(3) + b'jkl', bytes(3) + b'jkl'])

    def test_alpha_checks_both_backdrops(self):
        self.assertFalse(self.inspect(tiles(packet(0, b'abc', 1, True), packet(1, b'def', 0))))
        self.assertEqual([frame.tobytes() for frame in self.frames], [
            bytes(6), b'\xff' * 6, bytes(3) + b'def', b'\xff' * 3 + b'def'])

    def test_comments_extensions_and_subblocks(self):
        data = 'sample' + chr(64) + 'mail.zz'
        raw = animation()
        comment = b'!\xfe\x06sample' + bytes([len(data) - 6]) + data[6:].encode() + b'\0'
        self.assertFalse(self.inspect(raw[:-1] + comment + b';'))
        self.assertIn(data, self.strings)
        extra = b'!\xff\x0bEXAMPLEAPP1\x05extra\0'
        self.assertIn('motion-gif-extension', self.inspect(raw[:-1] + extra + b';'))
        self.assertIn('extra', self.strings)
        self.assertIn('motion-gif-metadata', self.inspect(raw[:-1] + b'!\xfe\x01\xff\0;'))

    def test_structure_and_limits(self):
        item = packet(0, b'abc', 1)
        raw = tiles(item, item)
        for bad in [raw[:-1], raw + b'ignored', raw + raw, raw[:-3] + bytes(2) + b';',
                    tiles(item, packet(2, b'xyz', 1)), tiles(item, packet(1, b'xyz', 4)),
                    raw[:-4] + b'\xff' + raw[-3:], raw[:-1] + b'!\xfe\x02a;']:
            self.assertIn('motion-gif-invalid', self.inspect(bad))
            self.assertFalse(self.frames)
        for bound in ('_MAX_FRAMES', '_MAX_FILE', '_MAX_PIXELS', '_MAX_BLOCKS'):
            with patch.object(gif_scan, bound, 1):
                self.assertIn('motion-gif-limit', self.inspect(raw))
                self.assertFalse(self.frames)
        with patch.object(Image, 'open', side_effect=OSError):
            self.assertIn('motion-gif-decoder', self.inspect(raw))

    def test_callback_failure_is_not_a_success(self):
        def fail(_):
            raise RuntimeError
        with self.assertRaises(RuntimeError):
            gif_scan.inspect_gif(animation(), fail, fail)


if __name__ == '__main__':
    unittest.main()
