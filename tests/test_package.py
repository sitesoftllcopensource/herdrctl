"""Fail-closed archive validation, without downloading or executing tools."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('installer', Path(__file__).resolve().parents[1] / 'container/install-tools.py')
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)


class PackageTests(unittest.TestCase):
    def archive(self, extra=(), metadata=None, omit=None):
        entries = {n: b'elf' for n in installer.REQUIRED_EXECUTABLES}
        entries['codex-package.json'] = json.dumps(metadata or {
            'layoutVersion': 1, 'version': '0.174.0', 'target': 'test', 'variant': 'codex',
            'entrypoint': 'bin/codex', 'execServer': 'bin/codex-exec-server',
            'resourcesDir': 'codex-resources', 'pathDir': 'codex-path'}).encode()
        for n in ('NOTICE.md', 'sources.json', 'manifest.json', 'runtime.json', 'licenses/test.txt'):
            entries['codex-resources/voice/' + n] = b'notice'
        entries.pop(omit, None)
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode='w:gz') as archive:
            for name, data in entries.items():
                item = tarfile.TarInfo(name)
                item.size = len(data)
                item.mode = 0o755 if name in installer.REQUIRED_EXECUTABLES else 0o644
                archive.addfile(item, io.BytesIO(data))
            for item in extra:
                archive.addfile(item)
        return out.getvalue()

    def install(self, data, root, links=None):
        installer.install_package(data, root, {'version': '0.174.0'},
                                  {'sha256': hashlib.sha256(data).hexdigest(),
                                   'target': 'test', 'reviewed_links': links or {}})

    def test_preserves_full_layout(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'package'
            self.install(self.archive(), root)
            self.assertEqual((root / 'codex-resources/voice/licenses/test.txt').read_bytes(), b'notice')
            self.assertEqual((root / 'bin/codex').stat().st_mode & 0o777, 0o755)

    def test_rejects_unsafe_archive_before_writing(self):
        for name, kind, link in [('../escape', tarfile.REGTYPE, ''),
                                 ('.', tarfile.REGTYPE, ''),
                                 ('/escape', tarfile.REGTYPE, ''),
                                 ('pipe', tarfile.FIFOTYPE, ''),
                                 ('link', tarfile.SYMTYPE, '/etc/passwd'),
                                 ('hardlink', tarfile.LNKTYPE, '../escape'),
                                 ('bin', tarfile.SYMTYPE, 'codex-resources'),
                                 ('bin/codex', tarfile.REGTYPE, '')]:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                item = tarfile.TarInfo(name); item.type = kind; item.linkname = link
                root = Path(tmp) / 'package'
                with self.assertRaises(ValueError):
                    self.install(self.archive([item]), root)
                self.assertFalse(root.exists())

    def test_reviewed_internal_link_only(self):
        item = tarfile.TarInfo('bin/alias'); item.type = tarfile.SYMTYPE; item.linkname = 'codex'
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'package'
            self.install(self.archive([item]), root, {'bin/alias': 'codex'})
            self.assertEqual((root / 'bin/alias').read_bytes(), b'elf')
        item.linkname = '../../escape'
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(ValueError):
            self.install(self.archive([item]), Path(tmp) / 'package', {'bin/alias': '../../escape'})

    def test_missing_helper_manifest_mismatch_and_digest(self):
        for data in (self.archive(omit='bin/codex-code-mode-host'), self.archive(metadata={'version': 'wrong'})):
            with tempfile.TemporaryDirectory() as tmp, self.assertRaises(ValueError):
                self.install(data, Path(tmp) / 'package')
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(ValueError):
            installer.install_package(self.archive(), Path(tmp) / 'package', {}, {'sha256': '0' * 64})

    def test_reviewed_hardlink_and_chain_rejection(self):
        item = tarfile.TarInfo('alias'); item.type = tarfile.LNKTYPE; item.linkname = 'bin/codex'
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'package'
            self.install(self.archive([item]), root, {'alias': 'bin/codex'})
            self.assertEqual((root / 'alias').stat().st_ino, (root / 'bin/codex').stat().st_ino)
        chain = tarfile.TarInfo('chain'); chain.type = tarfile.SYMTYPE; chain.linkname = 'alias'
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(ValueError):
            self.install(self.archive([item, chain]), Path(tmp) / 'package',
                         {'alias': 'bin/codex', 'chain': 'alias'})

    def test_rejects_privileged_modes_and_non_directory_parent(self):
        for kind, mode, name in ((tarfile.REGTYPE, 0o4755, 'setuid'),
                                 (tarfile.CHRTYPE, 0o644, 'device'),
                                 (tarfile.REGTYPE, 0o644, 'bin')):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                item = tarfile.TarInfo(name); item.type = kind; item.mode = mode
                root = Path(tmp) / 'package'
                with self.assertRaises(ValueError):
                    self.install(self.archive([item]), root)
                self.assertFalse(root.exists())

    def test_existing_destination_and_dangling_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'package'
            root.mkdir()
            with self.assertRaises(ValueError):
                self.install(self.archive(), root)
            link = Path(tmp) / 'link'
            link.symlink_to('missing')
            with self.assertRaises(ValueError):
                self.install(self.archive(), link)
            self.assertFalse((Path(tmp) / 'missing').exists())
