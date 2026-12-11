#!/usr/bin/env python3
"""Supervise both services; stop Herdr gracefully before exiting the container."""
import os
from pathlib import Path
import shutil
import signal
import subprocess
import time

STOP = False


def stopping(_signum, _frame):
    global STOP
    STOP = True


def initialize():
    os.umask(0o077)
    for directory in ('home', 'codex', 'config/herdr', 'state', 'identity'):
        Path('/private', directory).mkdir(parents=True, exist_ok=True, mode=0o700)
    for source, target in (('herdr.toml', '/private/config/herdr/config.toml'),
                           ('codex.toml', '/private/codex/config.toml')):
        if not Path(target).exists():
            shutil.copyfile('/opt/herdr/' + source, target)
    # Generation occurs only at future runtime, never in image builds or repo tests.
    host_key = Path('/private/identity/ssh_host_ed25519_key')
    if not host_key.exists():
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(host_key)], check=True)
    if not Path('/run/access/authorized_keys').is_file():
        raise RuntimeError('explicit SSH authorized_keys Secret reference is required')
    subprocess.run(['herdr', 'integration', 'install', 'codex'], check=True)
    subprocess.run(['/usr/sbin/sshd', '-t', '-f', '/opt/herdr/sshd_config'], check=True)


def main():
    initialize()
    signal.signal(signal.SIGTERM, stopping)
    signal.signal(signal.SIGINT, stopping)
    services = []
    failed = False
    try:
        services.append(subprocess.Popen(['herdr', 'server']))
        services.append(subprocess.Popen(['/usr/sbin/sshd', '-D', '-e', '-f', '/opt/herdr/sshd_config']))
        while not STOP:
            if any(p.poll() is not None for p in services):
                failed = True
                break
            time.sleep(0.2)
    finally:
        try:
            subprocess.run(['herdr', 'server', 'stop'], timeout=20, check=False)
        except (OSError, subprocess.TimeoutExpired):
            pass
        # Bounded cleanup; tini reaps descendants. Never deletes persistent data.
        for process in services:
            if process.poll() is None:
                process.terminate()
        for process in services:
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
    return int(failed)


if __name__ == '__main__':
    raise SystemExit(main())
