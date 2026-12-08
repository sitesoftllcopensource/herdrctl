"""Runtime checks must be memory-bounded and observe real helper reads."""
import hashlib
import importlib.util
import io
from pathlib import Path
import tempfile
import unittest


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).resolve().parents[1] / 'scripts' / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


package = load('package_check', 'check-package.py')
native = load('native_check', 'check-native-sandbox.py')


class RuntimeCheckTests(unittest.TestCase):
    def test_hashing_is_bounded(self):
        data = b'a' * (2 * 1024 * 1024 + 7)

        class BoundedReader(io.BytesIO):
            def read(self, size=-1):
                if not 0 < size <= 1024 * 1024:
                    raise AssertionError('unbounded hash read')
                return super().read(size)

        class Source:
            def open(self, mode):
                assert mode == 'rb'
                return BoundedReader(data)

        for module in (package, native):
            self.assertEqual(module.sha256_file(Source()), hashlib.sha256(data).hexdigest())

    def test_helper_observation_excludes_unrelated_reads(self):
        import os
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / 'helper'
            other = Path(tmp) / 'other'
            target.write_bytes(b'helper')
            other.write_bytes(b'other')
            fd = native.watch_helper(target)
            try:
                other.read_bytes()
                self.assertEqual(native.helper_events(fd), 0)
                target.read_bytes()
                flags = native.helper_events(fd)
                self.assertEqual(flags & 0x21, 0x21)
                self.assertEqual(native.helper_events(fd), 0)
            finally:
                os.close(fd)
