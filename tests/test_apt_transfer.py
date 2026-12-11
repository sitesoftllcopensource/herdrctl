import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "experiments/apt-resolution"))
from receive import receive


class TransferTests(unittest.TestCase):
    def attempt(self, payload, status=b"403", code=0, digest=None, error=None):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)

            def curl(args, **kwargs):
                self.assertIn("60", args)
                self.assertIn("33554432", args)
                self.assertNotIn("--location-trusted", args)
                self.assertNotIn("--retry", args)
                self.assertEqual(kwargs["stderr"], subprocess.DEVNULL)
                self.assertEqual(kwargs["timeout"], 65)
                (directory / "bundle.tar").write_bytes(payload)
                if error:
                    raise error
                return subprocess.CompletedProcess(args, code, stdout=status)

            with patch("receive.subprocess.run", side_effect=curl):
                ok = receive("123", digest or "0" * 64, "test-secret", directory)
            text = (directory / "transfer.json").read_text()
            self.assertNotIn("test-secret", text)
            self.assertNotIn("https://", text)
            self.assertEqual((directory / "bundle.tar").exists(), ok)
            return ok, json.loads(text)

    def test_denial_classified_without_remote_text(self):
        ok, record = self.attempt(b'{"message":"Resource not accessible by integration test-secret https://private"}')
        self.assertFalse(ok)
        self.assertEqual(record["error_class"], "resource-not-accessible")
        self.assertEqual(record["http_status"], 403)

    def test_untrusted_error_shapes_are_bounded(self):
        for payload in (b"x" * 16385, b"<html>test-secret</html>", b"{", b"[]",
                        b'{"message":123}', b"[" * 2000):
            with self.subTest(payload_size=len(payload)):
                ok, record = self.attempt(payload)
                self.assertFalse(ok)
                self.assertEqual(record["error_class"], "unknown")

    def test_success_requires_exact_hash_and_http_success(self):
        body = b"verified bundle"
        digest = hashlib.sha256(body).hexdigest()
        ok, record = self.attempt(body, status=b"200", digest=digest)
        self.assertTrue(ok)
        self.assertEqual(record["error_class"], "none")
        self.assertEqual(record["transferred_bytes"], len(body))
        self.assertFalse(self.attempt(body, status=b"200")[0])
        self.assertFalse(self.attempt(body, status=b"403", digest=digest)[0])

    def test_transport_failures_delete_partial_body(self):
        for error in (subprocess.TimeoutExpired("curl", 65), OSError("test-secret")):
            self.assertFalse(self.attempt(b"partial", error=error)[0])
        self.assertFalse(self.attempt(b"partial", status=b"000", code=63)[0])

    def test_invalid_identity_never_invokes_curl(self):
        with tempfile.TemporaryDirectory() as temporary, patch("receive.subprocess.run") as run:
            with self.assertRaises(ValueError):
                receive("../bad", "0" * 64, "test-secret", Path(temporary))
            run.assert_not_called()
