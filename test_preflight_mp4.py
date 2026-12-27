"""In-memory synthetic media. No fixture downloads, paths or external applications."""
from fractions import Fraction
from io import BytesIO
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent / 'skills/github-preflight/scripts'))
import mp4_scan

try:
    import av
    import numpy as np
except ImportError:
    av = np = None


def clip(sound=None, fmt='mp4', title='Demo', codec='mpeg4', cue=None, tags=None):
    output = BytesIO()
    options = {'movflags': 'use_metadata_tags'} if tags else {}
    with av.open(output, 'w', format=fmt, options=options) as mux:
        mux.metadata.update({'title': title, **(tags or {})})
        video = mux.add_stream(codec, rate=3)
        video.width, video.height, video.pix_fmt = 64, 48, 'yuv420p'
        if sound is not None:
            audio = mux.add_stream('aac', rate=16000)
            audio.layout = 'mono'
        if cue is not None:
            captions = mux.add_mux_stream('mov_text')
            captions.time_base = Fraction(1, 1000)
            value = cue.encode('utf-8')
            packet = av.Packet(struct.pack('>H', len(value)) + value)
            packet.time_base = captions.time_base
            packet.pts = packet.dts = 0
            packet.duration, packet.stream = 1000, captions
            mux.mux(packet)
        for v in (30, 120, 200):
            image = np.full((48, 64, 3), v, dtype=np.uint8)
            mux.mux(video.encode(av.VideoFrame.from_ndarray(image, format='rgb24')))
        mux.mux(video.encode())
        if sound is not None:
            samples = np.full((1, 16000), sound, dtype=np.int16)
            item = av.AudioFrame.from_ndarray(samples, format='s16', layout='mono')
            item.sample_rate = 16000
            mux.mux(audio.encode(item))
            mux.mux(audio.encode())
    return output.getvalue()


@unittest.skipUnless(av and np is not None, 'requires PyAV and NumPy')
class Mp4Tests(unittest.TestCase):
    def examine(self, data):
        self.frames, self.texts = [], []
        return mp4_scan.inspect_mp4(data, self.frames.append, self.texts.append)

    def test_mp4_and_mov(self):
        for fmt, codec in [('mp4', 'libx264'), ('mov', 'mpeg4')]:
            with self.subTest(fmt=fmt, codec=codec):
                self.assertEqual(self.examine(clip(fmt=fmt, codec=codec)), set())
                self.assertEqual(len(self.frames), 3)
                for frame, value in zip(self.frames, (30, 120, 200)):
                    self.assertEqual(frame.dtype, np.uint8)
                    self.assertEqual(frame.shape, (48, 64, 3))
                    self.assertLess(abs(frame.mean() - value), 5)

    def test_codec_noise_avoids_spurious_short_path_while_preserving_metadata(self):
        noise = b'\0R' + b':/X\0'
        path = ('C' + ':' + '/Users/' + '示例/Documents/test').encode('utf8')
        cue = ('user' + chr(64) + 'sample.invalid').encode('utf-16-le')
        prefix = b'1234\0'
        raw = prefix + noise + path + b'\0' + cue
        values = []
        mp4_scan._readable(raw, [(len(prefix), len(raw))], values.append)
        parts = '\n'.join(values).splitlines()
        self.assertIn('1234', parts)
        self.assertNotIn('R' + ':/X', parts)
        self.assertIn(path.decode('utf8'), parts)
        self.assertIn(cue.decode('utf-16-le'), parts)

    def test_audio_content_and_silence(self):
        self.assertEqual(self.examine(clip(0)), set())
        self.assertEqual(self.examine(clip(512)), {'motion-audio'})
        self.assertEqual(len(self.frames), 3)

    def test_unicode_tags_and_subtitle(self):
        name = 'Demo' + chr(64) + 'test.invalid'
        cue = '演示字幕' + name
        self.assertEqual(self.examine(clip(cue=cue, tags={'sample.label': name})), set())
        self.assertIn(cue, self.texts)
        self.assertIn('sample.label=' + name, self.texts)
        self.assertEqual(len(self.frames), 3)

    def test_location_marker(self):
        self.assertIn('motion-location', self.examine(clip(tags={'com.apple.quicktime.location.ISO6709': 'unit'})))

    def test_missing_data_or_hidden_bytes(self):
        data = clip()
        for bad in (b'', data[:50], data[:-1], data + b'trailing'):
            self.assertIn('motion-structure', self.examine(bad))
        self.assertIn('motion-metadata', self.examine(data + struct.pack('>I4s', 12, b'free') + b'tail'))
        self.assertIn('motion-structure', self.examine(data + struct.pack('>I4s', 12, b'mdat') + b'tail'))

    def test_reject_external_track_before_open(self):
        data = clip().replace(b'url \0\0\0\x01', b'url \0\0\0\0')
        with patch.object(av, 'open') as decoder:
            self.assertIn('motion-external', self.examine(data))
            decoder.assert_not_called()

    def test_bounds_and_callback_failure(self):
        data = clip()
        for key in ('_MAX_INPUT', '_MAX_TOTAL', '_MAX_PIXELS', '_MAX_FRAMES', '_MAX_SECONDS'):
            with self.subTest(bound=key), patch.object(mp4_scan, key, 0):
                self.assertIn('motion-limit', self.examine(data))

        def fail(_):
            raise LookupError('test callback')

        for frame, text in [(fail, self.texts.append), (self.frames.append, fail)]:
            with self.assertRaises(LookupError):
                mp4_scan.inspect_mp4(data, frame, text)

    def test_errors_do_not_reveal_metadata(self):
        data = clip()
        with patch.object(av, 'open', side_effect=RuntimeError('sample-private-data')):
            self.assertEqual(self.examine(data), {'motion-decoder'})


if __name__ == '__main__':
    unittest.main()
