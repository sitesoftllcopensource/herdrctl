#!/usr/bin/env python3
"""No model call, installation, or credential read; protocol-aware local readiness."""
import json
import socket
import subprocess
import sys


def compatible(status):
    if not isinstance(status, dict):
        return False
    caps = status.get('capabilities') or {}
    if not isinstance(caps, dict):
        return False
    return all(status.get(k) is True for k in ('running', 'compatible', 'endpoint_compatible')) and all(
        caps.get(k) is True for k in ('surface_interest', 'health_check'))


def main():
    try:
        result = subprocess.run(['herdr', 'status', 'server', '--json'],
                                capture_output=True, text=True, timeout=3, check=True)
        if not compatible(json.loads(result.stdout)):
            return 1
        with socket.create_connection(('127.0.0.1', 2222), timeout=2) as connection:
            if not connection.recv(256).startswith(b'SSH-2.0-'):
                return 1
        return 0
    except (OSError, ValueError, subprocess.SubprocessError):
        return 1


if __name__ == '__main__':
    sys.exit(main())
