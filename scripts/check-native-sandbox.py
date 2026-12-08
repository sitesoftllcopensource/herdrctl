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


def run(command, timeout=30):
    print('+ ' + ' '.join(command), flush=True)
    try:
        result = subprocess.run(command, env=environment, timeout=timeout, check=False)
        print('exit=' + str(result.returncode), flush=True)
        return result.returncode
    except (OSError, subprocess.TimeoutExpired) as error:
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


def main():
    global environment
    environment = {'PATH': '/usr/local/bin:/usr/bin:/bin', 'HOME': '/private/home',
                   'CODEX_HOME': '/private/codex', 'LANG': 'C.UTF-8'}
    assert os.getuid() == 10001
    assert not Path('/private/codex/auth.json').exists(), 'requires credential-free CI home'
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
    helper = Path('/usr/local/libexec/codex').resolve().parent.parent / 'codex-resources/bwrap'
    print('bundled-helper=' + str(helper), flush=True)
    print('bundled-helper-sha256=' + sha256_file(helper), flush=True)
    if run([str(helper), '--version']) != 0:
        raise SystemExit('bundled helper startup failed')
    # Separate child: diagnostic only, without changing the native probe's namespace.
    run(['/usr/bin/python3', '-c',
         'import ctypes,os; c=ctypes.CDLL(None,use_errno=True); '
         'r=c.unshare(0x10000000); e=ctypes.get_errno(); '
         'print("unshare(CLONE_NEWUSER):", r, "errno:", e, os.strerror(e)); '
         'raise SystemExit(0 if r == 0 else 1)'])
    binary = '/usr/local/libexec/codex'
    if run([binary, 'sandbox', '--help']) != 0:
        raise SystemExit('native sandbox CLI help failed')
    # Verified syntax for pinned 0.174.0; :workspace is the built-in workspace-write
    # profile, not unrestricted execution. Direct binary use here is only a sandbox
    # diagnostic, never a login workaround. No model prompt or provider is involved.
    marker = Path('/workspace/native-sandbox-probe.txt')
    assert not marker.exists(), 'requires fresh disposable workspace'
    # New watch starts empty, after standalone version/hash checks. Do not inspect
    # the helper while watching. Inotify gives neither PID nor proof of exec.
    watch = watch_helper(helper)
    code = run([binary, 'sandbox', '-P', ':workspace', '-C', '/workspace', '--',
                '/bin/sh', '-c', 'printf NATIVE_SANDBOX_OK > native-sandbox-probe.txt'])
    try:
        observed = helper_events(watch)
    finally:
        os.close(watch)
    assert observed & 0x20 and observed & 0x01, 'no open/read events observed on canonical bundled helper during invocation'
    print('OBSERVED: helper-file open/read during sandbox invocation: ' + str(helper), flush=True)
    if code != 0:
        print('FAIL: native sandbox startup; inspect helper and host-policy evidence above', flush=True)
        raise SystemExit(1)
    assert marker.read_text() == 'NATIVE_SANDBOX_OK'
    print('PASS: native workspace sandbox executed a harmless file write; no provider calls', flush=True)


if __name__ == '__main__':
    main()
