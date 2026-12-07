#!/usr/bin/env python3
"""Replaceable local credential adapter. Never authenticates or calls a provider."""
import os
from pathlib import Path
import sys

MODE_FILE = Path('/run/auth/mode')
KEY_FILE = Path('/run/credentials/api-key')
BINARY = '/usr/local/libexec/codex'
CODEX_HOME = '/private/codex'  # Persistent sessions, NOT ephemeral agent execution.


def credential_status(mode_file=MODE_FILE, key_file=KEY_FILE):
    try:
        mode = mode_file.read_text().strip()
    except (OSError, UnicodeError):
        return 'disconnected'
    if mode == 'disconnected':
        return 'disconnected'
    if mode != 'api-key':
        return 'unsupported-mode'
    try:
        key = key_file.read_text().strip()
    except (OSError, UnicodeError):
        return 'credential-unavailable'
    return 'credential-present-unvalidated' if key and '\x00' not in key else 'credential-unavailable'


def launch(arguments, mode_file=MODE_FILE, key_file=KEY_FILE, environment=None):
    env = dict(os.environ if environment is None else environment)
    # Never accidentally inherit host credentials or an ephemeral session location.
    env.pop('OPENAI_API_KEY', None)
    env['CODEX_HOME'] = CODEX_HOME
    if arguments in (['--version'], ['--help'], ['-h'], ['-V']):
        return [BINARY, *arguments], env
    if '--ephemeral' in arguments:
        raise ValueError('PoC requires persistent conversation state; --ephemeral is not supported')
    status = credential_status(mode_file, key_file)
    if status != 'credential-present-unvalidated':
        raise ValueError('Codex unavailable: ' + status + '; select an approved auth adapter and explicit credential reference')
    env['OPENAI_API_KEY'] = key_file.read_text().strip()
    if not env['OPENAI_API_KEY'] or '\x00' in env['OPENAI_API_KEY']:
        raise ValueError('Codex unavailable: credential-unavailable')
    # Provider choice belongs to the adapter, not persistent session configuration.
    return [BINARY, '-c', 'cli_auth_credentials_store="ephemeral"',
            '-c', 'model_provider="approved_api"',
            '-c', 'model_providers.approved_api={name="Approved API",base_url="https://api.openai.com/v1",env_key="OPENAI_API_KEY",wire_api="responses"}',
            *arguments], env


def main():
    if sys.argv[1:] == ['--credential-status']:
        status = credential_status()
        print(status)  # Never prints key contents or claims successful authentication.
        return 0 if status == 'credential-present-unvalidated' else 1
    try:
        command, environment = launch(sys.argv[1:])
        os.execve(BINARY, command, environment)
    except (OSError, ValueError, UnicodeError):
        # Do not echo argv, filesystem contents or provider credential errors.
        print('Codex unavailable: disconnected, unsupported adapter, missing credential, or unsupported ephemeral execution. Run codex --credential-status.', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
