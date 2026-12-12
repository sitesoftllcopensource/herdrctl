#!/usr/bin/env python3
"""Credential-free native sandbox gate, inside the disposable CI container.

Does not invoke an agent, authenticate, disable a sandbox or change privileges.
A host-policy denial fails this gate; it is not converted into a passing skip.
"""
import os
import hashlib
import ctypes
import struct
from pathlib import Path
import subprocess
import sys
import selectors
import signal
import time


STDERR_CAP = 16384
# Exact messages from pinned Codex 2d42293d/vendor/bubblewrap/bubblewrap.c.
# They identify the helper's reported failure, not the denying policy layer.
NAMESPACE_ERRORS = {
    b"bwrap: No permissions to create a new namespace, likely because the kernel does not allow non-privileged user namespaces. On e.g. debian this can be enabled with 'sysctl kernel.unprivileged_userns_clone=1'.": 'NAMESPACE_DENIED',
    b'bwrap: Creating new namespace failed, likely because the kernel does not support user namespaces.  bwrap must be installed setuid on such systems.': 'NAMESPACE_UNSUPPORTED',
    b'bwrap: Creating new namespace failed: nesting depth or /proc/sys/user/max_*_namespaces exceeded (ENOSPC)': 'NAMESPACE_LIMIT',
}


def classify_stderr(raw):
    if len(raw) > STDERR_CAP:
        return 'CAP_EXCEEDED'
    if not raw:
        return 'EMPTY'
    # Whole-line exact matching; never emit arbitrary child text.
    matches = {kind for line in raw.splitlines() if (kind := NAMESPACE_ERRORS.get(line))}
    return next(iter(matches)) if len(matches) == 1 else 'UNRECOGNIZED'


def capture_native(command, timeout):
    """Private bounded memory only; raw stderr never reaches logs or artifacts."""
    raw = bytearray()
    deadline = time.monotonic() + timeout
    child = subprocess.Popen(command, env=environment, stdout=subprocess.DEVNULL,
                             stderr=subprocess.PIPE, start_new_session=True)
    reaped = False
    try:
        with selectors.DefaultSelector() as poll:
            try:
                os.set_blocking(child.stderr.fileno(), False)
                poll.register(child.stderr, selectors.EVENT_READ)
                while poll.get_map():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        return 'TIMEOUT', None, 'TIMEOUT'
                    for key, _ in poll.select(min(remaining, 0.1)):
                        try:
                            chunk = os.read(key.fileobj.fileno(), min(4096, STDERR_CAP + 1 - len(raw)))
                        except BlockingIOError:
                            continue
                        if not chunk:
                            poll.unregister(key.fileobj)
                            break
                        raw.extend(chunk)
                        if len(raw) > STDERR_CAP:
                            return 'UNKNOWN', None, 'CAP_EXCEEDED'
                try:
                    code = child.wait(timeout=max(0, deadline - time.monotonic()))
                    reaped = True
                except subprocess.TimeoutExpired:
                    return 'TIMEOUT', None, 'TIMEOUT'
                return 'PASS' if code == 0 else 'NONZERO', code, classify_stderr(bytes(raw))
            finally:
                # An unreaped child reserves its PID/PGID. Never signal after wait
                # has reaped it: that numeric group ID could have been reused.
                # Descendants after successful reap belong to outer owned-container
                # observation/cleanup; this helper cannot safely signal by old ID.
                if not reaped and child.returncode is None:
                    try:
                        os.killpg(child.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    child.wait(timeout=1)
    finally:
        child.stderr.close()


def run(command, timeout=30, *, observe=None, phase=None, observe_error=None):
    print('+ ' + ' '.join(command), flush=True)
    try:
        if observe_error is not None:
            outcome, code, error = capture_native(command, timeout)
            observe_error(error)
            observe(phase, outcome, code)
            return code if code is not None else 1
        result = subprocess.run(command, env=environment, timeout=timeout, check=False,
                                **({'stdout': subprocess.DEVNULL, 'stderr': subprocess.DEVNULL}
                                   if observe is not None else {}))
        if observe is not None and phase is not None:
            observe(phase, 'PASS' if result.returncode == 0 else 'NONZERO', result.returncode)
        print('exit=' + str(result.returncode), flush=True)
        return result.returncode
    except (OSError, subprocess.TimeoutExpired) as error:
        if observe_error is not None:
            observe_error('TIMEOUT' if isinstance(error, subprocess.TimeoutExpired) else 'OS_ERROR')
        if observe is not None and phase is not None:
            observe(phase, 'TIMEOUT' if isinstance(error, subprocess.TimeoutExpired) else 'OS_ERROR')
        print('probe-failed: ' + type(error).__name__, flush=True)
        return 1


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open('rb') as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def watch_helper(path):
    """Observe the selected inode without ptrace or additional capabilities."""
    libc = ctypes.CDLL(None, use_errno=True)
    libc.inotify_init1.argtypes = [ctypes.c_int]
    libc.inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
    fd = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
    if fd < 0:
        raise OSError(ctypes.get_errno(), 'inotify_init1')
    if libc.inotify_add_watch(fd, os.fsencode(path), 0x20 | 0x01) < 0:
        error = ctypes.get_errno()
        os.close(fd)
        raise OSError(error, 'inotify_add_watch')
    return fd


def helper_events(fd):
    flags = 0
    while True:
        try:
            data = os.read(fd, 4096)
        except BlockingIOError:
            return flags
        if not data:
            return flags
        offset = 0
        while offset < len(data):
            _, mask, _, length = struct.unpack_from('iIII', data, offset)
            assert not mask & 0x4000, 'inotify queue overflow'
            flags |= mask
            offset += 16 + length


def main(observe=None, observe_error=None):
    def phase(name):
        if observe is not None:
            observe(name, "STARTED")
    def passed(name):
        if observe is not None:
            observe(name, "PASS")
    phase("PRECONDITIONS")
    global environment
    environment = {'PATH': '/usr/local/bin:/usr/bin:/bin', 'HOME': '/private/home',
                   'CODEX_HOME': '/private/codex', 'LANG': 'C.UTF-8'}
    assert os.getuid() == 10001
    assert not Path('/private/codex/auth.json').exists(), 'requires credential-free CI home'
    passed('PRECONDITIONS')
    print('uid=' + str(os.getuid()), flush=True)
    for filename in ('/proc/self/status', '/proc/self/attr/current',
                     '/proc/sys/kernel/unprivileged_userns_clone',
                     '/proc/sys/user/max_user_namespaces',
                     '/proc/sys/kernel/apparmor_restrict_unprivileged_userns'):
        path = Path(filename)
        try:
            value = path.read_text()
            if filename.endswith('/status'):
                value = '\n'.join(line for line in value.splitlines()
                                  if line.startswith(('CapEff:', 'NoNewPrivs:', 'Seccomp:')))
            print(filename + ': ' + value.strip(), flush=True)
        except OSError:
            print(filename + ': unavailable', flush=True)
    phase('HELPER_STARTUP')
    helper = Path('/usr/local/libexec/codex').resolve().parent.parent / 'codex-resources/bwrap'
    print('bundled-helper=' + str(helper), flush=True)
    print('bundled-helper-sha256=' + sha256_file(helper), flush=True)
    if run([str(helper), '--version'], observe=observe, phase='HELPER_STARTUP') != 0:
        raise SystemExit('bundled helper startup failed')
    # Separate child: diagnostic only, without changing the native probe's namespace.
    run(['/usr/bin/python3', '-c',
         'import ctypes,os; c=ctypes.CDLL(None,use_errno=True); '
         'r=c.unshare(0x10000000); e=ctypes.get_errno(); '
         'print("unshare(CLONE_NEWUSER):", r, "errno:", e, os.strerror(e)); '
         'raise SystemExit(0 if r == 0 else 1)'], observe=observe)
    binary = '/usr/local/libexec/codex'
    phase('CLI_HELP')
    if run([binary, 'sandbox', '--help'], observe=observe, phase='CLI_HELP') != 0:
        raise SystemExit('native sandbox CLI help failed')
    # Verified syntax for pinned 0.174.0; :workspace is the built-in workspace-write
    # profile, not unrestricted execution. Direct binary use here is only a sandbox
    # diagnostic, never a login workaround. No model prompt or provider is involved.
    phase('WATCH_SETUP')
    marker = Path('/workspace/native-sandbox-probe.txt')
    assert not marker.exists(), 'requires fresh disposable workspace'
    # New watch starts empty, after standalone version/hash checks. Do not inspect
    # the helper while watching. Inotify gives neither PID nor proof of exec.
    watch = watch_helper(helper)
    passed('WATCH_SETUP')
    phase('NATIVE_COMMAND')
    code = run([binary, 'sandbox', '-P', ':workspace', '-C', '/workspace', '--',
                '/bin/sh', '-c', 'printf NATIVE_SANDBOX_OK > native-sandbox-probe.txt'],
               observe=observe, phase='NATIVE_COMMAND', observe_error=observe_error)
    phase('HELPER_OBSERVATION')
    try:
        observed = helper_events(watch)
    finally:
        os.close(watch)
    assert observed & 0x20 and observed & 0x01, 'no open/read events observed on canonical bundled helper during invocation'
    passed('HELPER_OBSERVATION')
    print('OBSERVED: helper-file open/read during sandbox invocation: ' + str(helper), flush=True)
    if code != 0:
        print('FAIL: native sandbox startup; inspect helper and host-policy evidence above', flush=True)
        raise SystemExit(1)
    phase('MARKER_VALIDATION')
    assert marker.read_text() == 'NATIVE_SANDBOX_OK'
    passed('MARKER_VALIDATION')
    print('PASS: native workspace sandbox executed a harmless file write; no provider calls', flush=True)


if __name__ == '__main__':
    main()
