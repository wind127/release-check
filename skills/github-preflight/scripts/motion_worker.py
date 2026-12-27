"""Decode one bounded local clip. Private pipes carry all bytes, never a URL or path."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
ENGINE = HERE.parent / 'engine'
sys.path[:0] = [str(HERE), str(ENGINE if ENGINE.is_dir() else HERE.parents[2])]
import winocr

MIB = 1024 * 1024


class Limit(Exception):
    pass


def compact(text):
    # Windows OCR sometimes inserts blanks inside addresses, tokens or paths.
    joined = re.sub(r'(?<=[A-Za-z0-9_@.\\/:+-]) +(?=[A-Za-z0-9_@.\\/:+-])', '', text)
    return text if text == joined else text + '\n' + joined


class Frames:
    def __init__(self):
        import cv2
        import numpy as np
        self.cv, self.np = cv2, np
        cv2.setNumThreads(1)
        self.detector = cv2.QRCodeDetector()
        self.frames = self.pixels = self.budget = self.size = 0
        self.seen, self.issues, self.texts = set(), set(), {}
        self.pending = []

    def text(self, value):
        if not value:
            return
        if not isinstance(value, str):
            raise ValueError('unreadable text')
        key = sha256(value.encode()).digest()
        if key not in self.texts:
            self.budget += len(value.encode()) + 1
            if self.budget > 32 * MIB or len(self.texts) >= 65536:
                raise Limit
            self.texts[key] = value

    def flush(self):
        if not self.pending:
            return
        values = winocr.recognize([p for p, _ in self.pending])
        if len(values) != len(self.pending):
            self.issues.add('motion-ocr')
        for result, (_, dense) in zip(values, self.pending):
            if result is None:
                self.issues.add('motion-ocr')
            elif result.strip():
                self.text(compact(result))
            elif dense:
                self.issues.add('motion-visual')
        self.pending.clear()
        self.size = 0

    def qr(self, gray):
        detector = self.detector
        try:
            ok, decoded, points, _ = detector.detectAndDecodeMulti(gray)
            if ok and points is not None:
                for value in decoded:
                    self.text(value)
                if len(decoded) == len(points) and all(decoded):
                    return
                self.issues.add('motion-qr')
            # Some single symbols are missed by the multi-symbol detector.
            value, single, _ = detector.detectAndDecode(gray)
            if value:
                self.text(value)
            elif single is not None or points is not None:
                self.issues.add('motion-qr')
        except (UnicodeError, self.cv.error):
            self.issues.add('motion-qr')

    def frame(self, rgb):
        cv, np = self.cv, self.np
        h, w, channels = rgb.shape
        if channels != 3 or rgb.dtype != np.uint8 or min(w, h) < 1:
            raise ValueError('invalid frame')
        self.frames += 1
        self.pixels += h * w
        if self.frames > 15000 or self.pixels > 4_000_000_000 or max(h, w) > 4096:
            raise Limit
        key = (w, h, sha256(rgb.tobytes()).digest())
        if key in self.seen:
            return
        self.seen.add(key)
        if np.all(rgb == rgb[0, 0]):
            return
        # Inspect every distinct view. Do not sample by interval or perceptual similarity.
        gray = cv.cvtColor(rgb, cv.COLOR_RGB2GRAY)
        if max(h, w) < 400:
            scale = min(6, 480 // max(h, w))
            gray = cv.resize(gray, (w * scale, h * scale), interpolation=cv.INTER_NEAREST)
        self.qr(gray)
        # An empty OCR result on a visually busy frame needs a second look before public use.
        # This is a review signal only, never a reason to skip OCR or label a leak.
        edges = cv.Canny(gray, 55, 135)
        dense = cv.countNonZero(edges) > gray.size * 0.055
        if h > 16 and w > 16 and max(h, w) >= 400:
            image = cv.cvtColor(rgb, cv.COLOR_RGB2BGR)
        else:
            image = gray
        ok, block = cv.imencode('.png', image, [cv.IMWRITE_PNG_COMPRESSION, 1])
        if not ok or block.nbytes > 32 * MIB:
            raise Limit
        if self.size + block.nbytes > 14 * MIB or len(self.pending) >= 16:
            self.flush()
        self.pending.append((block.tobytes(), dense))
        self.size += block.nbytes

    def inspect(self, kind, data):
        if kind == 'gif':
            from gif_scan import inspect_gif as decode
        elif kind == 'mp4':
            from mp4_scan import inspect_mp4 as decode
        else:
            raise ValueError('invalid format')
        self.issues.update(decode(data, self.frame, self.text))
        self.flush()
        if not self.frames and not self.issues:
            self.issues.add('motion-decoder')
        return {'views': self.frames, 'unique': len(self.seen), 'codes': sorted(self.issues),
                'texts': list(self.texts.values())}


def main():
    try:
        body = sys.stdin.buffer.read(128 * MIB + 1)
        if not body or len(body) > 128 * MIB:
            raise Limit
        result = Frames().inspect(sys.argv[1], body)
        raw = json.dumps(result, ensure_ascii=False, separators=(',', ':')).encode()
        if len(raw) > 48 * MIB:
            raise Limit
        sys.stdout.buffer.write(raw)
        return 0
    except Limit:
        return 3
    except Exception:
        return 2


if __name__ == '__main__':
    sys.exit(main())
