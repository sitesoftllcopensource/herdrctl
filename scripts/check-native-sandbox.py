#!/usr/bin/env python3
"""Credential-free native sandbox gate, inside the disposable CI container.

Does not invoke an agent, authenticate, disable a sandbox or change privileges.
A host-policy denial fails this gate; it is not converted into a passing skip.
"""
import os
import hashlib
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
print('bundled-helper-sha256=' + hashlib.sha256(helper.read_bytes()).hexdigest(), flush=True)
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
code = run([binary, 'sandbox', '-P', ':workspace', '-C', '/workspace', '--',
            '/bin/sh', '-c', 'printf NATIVE_SANDBOX_OK > native-sandbox-probe.txt'])
if code != 0:
    print('FAIL: native sandbox startup; inspect helper and host-policy evidence above', flush=True)
    raise SystemExit(1)
assert marker.read_text() == 'NATIVE_SANDBOX_OK'
print('PASS: native workspace sandbox executed a harmless file write; no provider calls', flush=True)
