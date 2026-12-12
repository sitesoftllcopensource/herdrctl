"""Bounded local subprocess fixtures only; no Docker, accounts, or providers."""
import importlib.util
import os
from pathlib import Path
import sys
import time
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('checker_stderr', ROOT/'scripts/check-native-sandbox.py')
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)
c.environment = {'PATH': '/usr/bin:/bin', 'LANG': 'C'}


class StderrTests(unittest.TestCase):
    def fixture(self, source, timeout=2):
        return c.capture_native([sys.executable, '-c', source], timeout)

    def test_reaped_pid_or_reused_pgid_is_never_signalled(self):
        for code in (0, 7):
            child = Mock(pid=4321, returncode=None)
            child.stderr.fileno.return_value = 12
            events = []
            def reap(**kwargs):
                events.append('reaped-and-pgid-now-reusable')
                child.returncode = code
                return code
            child.wait.side_effect = reap
            selector = MagicMock()
            selector.__enter__.return_value = selector
            selector.get_map.side_effect = [True, False]
            selector.select.return_value = [(SimpleNamespace(fileobj=child.stderr), 1)]
            with patch.object(c.subprocess, 'Popen', return_value=child), \
                 patch.object(c.selectors, 'DefaultSelector', return_value=selector), \
                 patch.object(c.os, 'set_blocking') as nonblocking, \
                 patch.object(c.os, 'read', return_value=b''), \
                 patch.object(c.os, 'killpg') as kill:
                self.assertEqual(c.capture_native(['fixture'], 1),
                                 ('PASS' if code == 0 else 'NONZERO', code, 'EMPTY'))
                kill.assert_not_called()
                child.wait.assert_called_once()
                child.poll.assert_not_called()
                nonblocking.assert_called_once_with(12, False)
            self.assertEqual(events, ['reaped-and-pgid-now-reusable'])

    def test_nonblocking_read_race_retries_without_reaping_or_signalling(self):
        child = Mock(pid=4321, returncode=None)
        child.stderr.fileno.return_value = 12
        child.wait.return_value = 0
        selector = MagicMock()
        selector.__enter__.return_value = selector
        selector.get_map.side_effect = [True, True, False]
        selector.select.return_value = [(SimpleNamespace(fileobj=child.stderr), 1)]
        with patch.object(c.subprocess, 'Popen', return_value=child), \
             patch.object(c.selectors, 'DefaultSelector', return_value=selector), \
             patch.object(c.os, 'set_blocking'), \
             patch.object(c.os, 'read', side_effect=[BlockingIOError(), b'']) as read, \
             patch.object(c.os, 'killpg') as kill:
            self.assertEqual(c.capture_native(['fixture'], 1), ('PASS', 0, 'EMPTY'))
            self.assertEqual(read.call_count, 2)
            kill.assert_not_called()

    def test_setup_failure_signals_only_before_owned_child_reap(self):
        child = Mock(pid=4321, returncode=None)
        events = []
        def reap(**kwargs):
            events.append('reap')
            child.returncode = -9
            return -9
        child.wait.side_effect = reap
        with patch.object(c.subprocess, 'Popen', return_value=child), \
             patch.object(c.os, 'set_blocking', side_effect=OSError()), \
             patch.object(c.os, 'killpg', side_effect=lambda *a:events.append('kill')):
            with self.assertRaises(OSError): c.capture_native(['fixture'], 1)
        self.assertEqual(events, ['kill', 'reap'])
        child.stderr.close.assert_called_once()

    def test_exact_pinned_messages(self):
        for raw, expected in c.NAMESPACE_ERRORS.items():
            self.assertEqual(c.classify_stderr(raw + b'\n'), expected)
            self.assertEqual(c.classify_stderr(b'prefix ' + raw), 'UNRECOGNIZED')
            self.assertEqual(c.classify_stderr(raw + b' arbitrary private text'), 'UNRECOGNIZED')

    def test_empty_unknown_conflicting_and_boundary(self):
        self.assertEqual(c.classify_stderr(b''), 'EMPTY')
        self.assertEqual(c.classify_stderr(b'private /path token'), 'UNRECOGNIZED')
        self.assertEqual(c.classify_stderr(b'\n'.join(c.NAMESPACE_ERRORS)), 'UNRECOGNIZED')
        self.assertEqual(c.classify_stderr(b'x' * c.STDERR_CAP), 'UNRECOGNIZED')
        self.assertEqual(c.classify_stderr(b'x' * (c.STDERR_CAP + 1)), 'CAP_EXCEEDED')

    def test_actual_private_capture_recognizes_namespace_message(self):
        raw = next(iter(c.NAMESPACE_ERRORS))
        result = self.fixture('import os; os.write(2, ' + repr(raw + b'\n') + '); raise SystemExit(1)')
        self.assertEqual(result, ('NONZERO', 1, 'NAMESPACE_DENIED'))

    def test_actual_success_and_unrecognized_failure(self):
        self.assertEqual(self.fixture('pass'), ('PASS', 0, 'EMPTY'))
        self.assertEqual(self.fixture("import os; os.write(2,b'SECRET'); raise SystemExit(7)"),
                         ('NONZERO', 7, 'UNRECOGNIZED'))

    def test_flood_is_bounded_not_native_returned_nonzero(self):
        result = self.fixture("import os;\nwhile True: os.write(2,b'x'*4096)")
        self.assertEqual(result, ('UNKNOWN', None, 'CAP_EXCEEDED'))

    def test_timeout_is_not_native_returned_nonzero(self):
        started = time.monotonic()
        self.assertEqual(self.fixture('import time; time.sleep(10)', .1),
                         ('TIMEOUT', None, 'TIMEOUT'))
        self.assertLess(time.monotonic() - started, 2)

    def test_closed_stderr_still_obeys_exit_deadline(self):
        self.assertEqual(self.fixture('import os,time; os.close(2); time.sleep(10)', .1),
                         ('TIMEOUT', None, 'TIMEOUT'))

    @unittest.skipUnless(hasattr(os, 'fork'), 'POSIX fixture')
    def test_descendant_inherited_pipe_obeys_deadline(self):
        self.assertEqual(self.fixture('import os,time; p=os.fork();\nif p: os._exit(0)\ntime.sleep(10)', .1),
                         ('TIMEOUT', None, 'TIMEOUT'))


if __name__ == '__main__':
    unittest.main()
