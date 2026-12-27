"""Regression tests for result precedence, scoped review, cache isolation and real decoding."""
from io import BytesIO
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent / 'skills/github-preflight/scripts'))
import media_gate
from media_gate import MediaGate
import target_scope
import scanner

try:
    import numpy as np
    import cv2
    import av
    from PIL import Image
except ImportError:
    np = None


class MediaChecks(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name).resolve()
        self.slug = 'example/project'
        self.raw = b'\0\0\0\x18ftypisom' + bytes(48)
        self.next = 0
        self.patch('scanner.SKILL', self.root)
        self.patch('scanner.PrivacyRules').return_value.check.return_value = []
        self.tool = self.patch('scanner.checks.run_gitleaks')
        self.tool.return_value = []
        self.signature = self.patch('media_gate.signature')
        self.signature.return_value = 'policy'
        self.private = self.patch('target_scope.confirmed_private')
        self.private.return_value = True
        self.decoder = self.patch('media_gate.inspect')
        self.codes = []
        self.texts = []
        self.decoder.side_effect = lambda *_: dict(views=3, unique=2, codes=self.codes, texts=self.texts)

    def patch(self, *args):
        match = patch(*args)
        self.addCleanup(match.stop)
        return match.start()

    def check(self, data=None, dev=False, manual=None, extra=None, name='presentation.mp4'):
        self.next += 1
        folder = self.root / str(self.next)
        folder.mkdir()
        gate = MediaGate({}, set(), folder)
        gate.media_target = self.slug
        gate.manual = manual
        gate.development = lambda: self.slug if dev else ''
        gate.file(name, self.raw if data is None else data, artifact=not dev)
        if extra:
            gate.file('other.txt', extra)
        return gate.finish()

    def test_clean_result_cache_has_no_extracted_text(self):
        self.texts = ['unique-private-test-string']
        first = self.check()
        self.assertEqual(first['result'], 'PASS')
        repeat = self.check()
        self.assertEqual(first['scope'], repeat['scope'])
        self.assertEqual(repeat['notes']['motion-cache'], 1)
        self.decoder.assert_called_once()
        saved, = (self.root / 'motion-evidence').glob('*.json')
        content = saved.read_text()
        self.assertNotIn(self.texts[0], content)
        self.assertNotIn(self.slug, content)
        saved.write_text('[]')
        self.check()
        self.check(self.raw + b'1')
        self.signature.return_value = 'changed'
        self.check()
        self.slug = 'example/other'
        self.check()
        self.assertEqual(self.decoder.call_count, 5)
        self.private.assert_not_called()

    def test_visual_warning_is_only_deferred_for_verified_private_branch(self):
        self.codes = ['motion-visual']
        self.assertEqual(self.check(dev=True)['notes']['private-visual-deferred'], 1)
        self.assertEqual(self.check()['result'], 'REVIEW')
        self.private.return_value = False
        self.assertEqual(self.check(dev=True)['result'], 'REVIEW')
        self.assertEqual(self.decoder.call_count, 1)
        self.assertEqual(self.private.call_count, 2)

    def test_machine_risks_and_other_files_always_win(self):
        self.codes = ['motion-visual']
        self.texts = ['private' + chr(64) + 'fixture.zz']
        for _ in range(2):
            r = self.check(dev=True)
            self.assertEqual(r['result'], 'BLOCK')
            self.assertNotIn(self.texts[0], json.dumps(r))
        self.assertEqual(self.decoder.call_count, 2)
        self.texts = []
        self.tool.return_value = ['gitleaks:hit']
        self.texts = ['unrelated']
        self.assertEqual(self.check(dev=True)['result'], 'BLOCK')
        self.tool.return_value = []
        self.assertEqual(self.check(dev=True, extra=('E' + ':/Workspace/SampleProject/internal').encode())['result'], 'BLOCK')
        self.private.assert_not_called()

    def test_category_target_and_content_bound_review(self):
        self.codes = ['motion-audio']
        requested = SimpleNamespace(audience='private', reviewed=None, checked=[])
        self.assertEqual(self.check(dev=True)['result'], 'REVIEW')
        ticket, = self.check(manual=requested)['media_reviews']
        requested.reviewed = ticket['id']
        requested.checked = ['visual']
        with self.assertRaises(ValueError):
            self.check(manual=requested)
        requested.checked = ['audio']
        self.assertEqual(self.check(manual=requested)['result'], 'PASS')
        self.assertEqual(self.check(dev=True)['result'], 'PASS')
        self.assertEqual(self.check()['result'], 'REVIEW')
        requested.audience = 'public'
        with self.assertRaises(ValueError):
            self.check(manual=requested)
        self.assertNotIn('media_reviews', self.check(dev=True))
        requested.reviewed, requested.checked = None, []
        requested.reviewed = self.check(manual=requested)['media_reviews'][0]['id']
        requested.checked = ['audio']
        self.assertEqual(self.check(manual=requested)['result'], 'PASS')
        self.assertEqual(self.check()['result'], 'PASS')
        self.assertEqual(self.check(self.raw + b'!')['result'], 'REVIEW')
        self.slug = 'example/elsewhere'
        self.assertEqual(self.check()['result'], 'REVIEW')

    def test_incomplete_scans_and_structural_errors_never_pass(self):
        for code in ('motion-track', 'motion-qr', 'motion-metadata', 'motion-ocr',
                     'motion-location', 'motion-gif-invalid', 'motion-limit', 'motion-decoder'):
            with self.subTest(code=code):
                self.codes = [code]
                result = self.check(dev=True)
                self.assertNotEqual(result['result'], 'PASS')
                self.assertNotIn('media_reviews', result)
        self.private.assert_not_called()

    def test_zip_recurses_and_works_without_extension(self):
        self.texts = ['private' + chr(64) + 'fixture.zz']
        buf = BytesIO()
        with zipfile.ZipFile(buf, 'w') as z:
            z.writestr('demo.dat', self.raw)
        self.assertEqual(self.check(buf.getvalue(), name='archive.zip')['result'], 'BLOCK')
        self.decoder.assert_called_once()

    def test_public_history_binds_only_matching_public_decisions(self):
        import public_history
        from media_store import Store
        for name in ('local.json', 'engine/audit.py', 'scripts/preflight.py', 'rulesets/guard.py'):
            path = self.root / name
            path.parent.mkdir(exist_ok=True)
            path.write_text('{}')
        self.patch('public_history.ROOT', self.root)
        original = public_history.policy(self.slug)
        store = Store(self.root, self.slug, 'policy')
        key = store.key('gif', 'f' * 64)
        store.write(key, {'codes': []})
        store.approve(key, 'private', 'audio')
        Store(self.root, 'example/elsewhere', 'policy').approve(key, 'public', 'audio')
        self.assertEqual(public_history.policy(self.slug), original)
        store.approve(key, 'public', 'audio')
        self.assertNotEqual(public_history.policy(self.slug), original)

    def test_unidentified_target_never_saves_or_reuses(self):
        self.slug = ''
        for _ in range(2):
            self.assertEqual(self.check()['result'], 'PASS')
        self.assertEqual(self.decoder.call_count, 2)
        self.assertFalse((self.root / 'motion-evidence').exists())


@unittest.skipUnless(np is not None, 'requires optional local media libraries')
class WorkerChecks(unittest.TestCase):
    def test_actual_pipe_on_uniform_movies(self):
        from test_preflight_mp4 import clip
        with tempfile.TemporaryDirectory() as directory:
            for sound, expected in ((None, []), (431, ['motion-audio'])):
                result = media_gate.inspect('mp4', clip(sound), directory)
                self.assertEqual(result['codes'], expected)
                self.assertEqual(result['views'], 3)

    def test_visual_text_and_qr_path(self):
        import motion_worker as worker
        blank = np.zeros((180, 500, 3), dtype=np.uint8)
        marker = 'sample' + chr(64) + 'fixture.zz'
        data = blank.copy()
        data[5:40] = 255
        with patch.object(worker.winocr, 'recognize', return_value=[marker]):
            event = worker.Frames()
            for frame in (blank, data, data, blank):
                event.frame(frame)
            event.flush()
            self.assertIn(marker, event.texts.values())
            self.assertEqual(len(event.seen), 2)

    def test_qr_is_scanned_even_when_ocr_is_empty(self):
        import motion_worker as worker
        if not hasattr(cv2, 'QRCodeEncoder_create'):
            self.skipTest('QR encoder unavailable')
        marker = 'demo' + chr(64) + 'unit.zz'
        im = cv2.QRCodeEncoder_create().encode(marker)
        im = np.pad(im, 8, constant_values=255)
        rgb = cv2.cvtColor(cv2.resize(im, None, fx=9, fy=9, interpolation=cv2.INTER_NEAREST),
                           cv2.COLOR_GRAY2RGB)
        with patch.object(worker.winocr, 'recognize', return_value=['']):
            event = worker.Frames()
            event.frame(rgb)
            event.flush()
            self.assertIn(marker, event.texts.values())


if __name__ == '__main__':
    unittest.main()
