"""Disposable installations only. No downloaded tools or user configuration."""
from hashlib import sha256
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent / 'skills/github-preflight/scripts'))
import core_gate
import install
import scanner


class RetirementTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name).resolve()
        self.dest = self.root / 'skill'
        self.config = self.dest / 'local.json'
        self.args = SimpleNamespace(to=self.dest, scratch=self.root / 'scratch', update=False,
                                    gitleaks=Path(sys.executable), git_hooks=False,
                                    fetch_rules=False, guard=None, guardian=None)

    def deploy(self):
        with patch('builtins.print'):
            install.install(self.args)
        self.args.update = True
        return json.loads(self.config.read_bytes())

    def test_core_install_and_upgrade_preserve_other_stores(self):
        cfg = self.deploy()
        self.assertNotIn('reviewed', cfg)
        for name in ('fixture_review.py', 'script_review.py'):
            self.assertTrue((self.dest / 'scripts' / name).is_file())
        ids = ['a' * 64, 'b' * 64, 'a' * 64]
        cfg['feature'] = True
        cfg['tools']['lychee'] = {'sha256': 'c' * 64}
        previous = json.dumps(dict(cfg, reviewed=ids)).encode()
        self.config.write_bytes(previous)
        store = self.dest / 'text-reviews.json'
        evidence = b'{"version":1,"repositories":{}}'
        store.write_bytes(evidence)
        self.assertEqual(self.deploy(), cfg)
        archive, = self.dest.glob('.preflight-retired-*.json')
        self.assertEqual(json.loads(archive.read_bytes()), ids)
        # Retrying a partially completed update must not overwrite any evidence.
        self.config.write_bytes(previous)
        self.assertEqual(self.deploy(), cfg)
        self.assertEqual(list(self.dest.glob('.preflight-retired-*.json')), [archive])
        self.assertEqual(store.read_bytes(), evidence)

    def test_empty_and_invalid_legacy_settings(self):
        cfg = self.deploy()
        self.config.write_text(json.dumps(dict(cfg, reviewed=[])))
        self.assertEqual(self.deploy(), cfg)
        for invalid in ('not-a-list', [None], ['malformed']):
            original = json.dumps(dict(cfg, reviewed=invalid)).encode()
            self.config.write_bytes(original)
            with self.assertRaises(ValueError):
                self.deploy()
            self.assertEqual(self.config.read_bytes(), original)
        self.assertFalse(list(self.dest.glob('.preflight-retired-*.json')))

    def test_full_upgrade_and_stale_config_do_not_load_old_approvals(self):
        cfg = self.deploy()
        original = ['d' * 64]
        self.config.write_text(json.dumps(dict(cfg, reviewed=original)))
        # Only the hash checks run on these inert tool files.
        digest = sha256(b'fixture').hexdigest()
        items = []
        for name in ('gitleaks', 'lychee', 'actionlint', 'zizmor'):
            (self.root / name).write_bytes(b'fixture')
            items.append(dict(file=name, sha256=digest))
        self.args.gitleaks = None
        self.args.tools = self.root / 'manifest.json'
        self.args.tools.write_text(json.dumps(items))
        self.args.guard = self.args.guardian = self.root / 'lychee'
        sources = {k: ('', '', '', digest) for k in ('guard', 'guardian')}
        with patch.object(install, 'SOURCES', sources):
            cfg = self.deploy()
        self.assertNotIn('reviewed', cfg)
        self.assertTrue((self.dest / 'scripts/scanner.py').is_file())
        archive, = self.dest.glob('.preflight-retired-*.json')
        self.assertEqual(json.loads(archive.read_bytes()), original)
        self.config.write_text(json.dumps(dict(cfg, reviewed=original)))
        with patch.object(tempfile, 'tempdir', str(self.root)), \
                patch.object(scanner, 'SKILL', self.dest), patch.object(core_gate, 'ROOT', self.dest):
            self.assertFalse(scanner.configuration()[1])
            self.assertFalse(core_gate.configuration()[1])

    def test_archive_conflict_preserves_config_and_existing_archive(self):
        cfg = self.deploy()
        ids = ['a' * 64]
        install.archive_legacy(self.dest, ids)
        archive, = self.dest.glob('.preflight-retired-*.json')
        archive.write_bytes(b'other')
        original = json.dumps(dict(cfg, reviewed=ids)).encode()
        self.config.write_bytes(original)
        with self.assertRaises(ValueError):
            self.deploy()
        self.assertEqual(self.config.read_bytes(), original)
        self.assertEqual(archive.read_bytes(), b'other')

    def test_changed_settings_are_not_overwritten(self):
        cfg = self.deploy()
        updated = json.dumps(dict(cfg, reviewed=['b' * 64])).encode()
        with patch.object(install, 'archive_legacy', side_effect=lambda *_: self.config.write_bytes(updated)):
            with self.assertRaisesRegex(ValueError, 'configuration changed'):
                self.deploy()
        self.assertEqual(self.config.read_bytes(), updated)

    def test_restored_old_id_cannot_clear_an_identical_file(self):
        body = ('sample' + chr(64) + 'ordinary-fixture.zz').encode()
        key = sha256(b'demo.txt\0' + sha256(body).hexdigest().encode()).hexdigest()
        stamp = sha256((key + '\0email').encode()).hexdigest()
        with patch('scanner.PrivacyRules') as privacy:
            privacy.return_value.check.return_value = []
            for gate_type in (core_gate.CoreGate, scanner.Gate):
                with self.subTest(gate=gate_type.__name__):
                    gate = gate_type({}, {stamp}, self.root)
                    gate.file('demo.txt', body)
                    report = gate.finish()
                    self.assertEqual(report['result'], 'BLOCK')
                    self.assertIn('email', [item['code'] for item in report['issues']])
