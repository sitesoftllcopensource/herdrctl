#!/usr/bin/env python3
"""Per-instance auth workflow guard; never chooses a fallback or invokes a model."""
import json
import os
from pathlib import Path
import stat
import sys

MODE_FILE = Path('/run/auth/mode')
KEY_FILE = Path('/run/credentials/api-key')
BINARY = '/usr/local/libexec/codex'
CODEX_HOME = '/private/codex'  # Sessions survive auth changes; never clone this PVC.


def selected_mode(mode_file):
    try:
        return mode_file.read_text().strip()
    except (OSError, UnicodeError):
        return 'disconnected'


def api_key(key_file):
    try:
        key = key_file.read_text().strip()
    except (OSError, UnicodeError) as error:
        raise ValueError('credential-unavailable') from error
    if not key or '\x00' in key:
        raise ValueError('credential-unavailable')
    return key


def subscription_status(home):
    """Local shape/permissions only: expiry/eligibility require Codex/provider checks."""
    path = Path(home) / 'auth.json'
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            return 'subscription-login-required'
        data = json.loads(path.read_text())
        if not isinstance(data, dict):
            return 'subscription-login-required'
        if (any(data.get(k) for k in ('OPENAI_API_KEY', 'personal_access_token', 'agent_identity', 'bedrock_api_key', 'bedrock_access_keys'))
                or data.get('auth_mode') not in (None, 'chatgpt')):
            return 'subscription-wrong-auth-mode'
        tokens = data.get('tokens')
        if not isinstance(tokens, dict) or not all(isinstance(tokens.get(k), str) and tokens[k].strip()
                                                  for k in ('access_token', 'refresh_token', 'id_token')):
            return 'subscription-login-required'
        return 'subscription-present-unvalidated'
    except (OSError, ValueError, UnicodeError):
        return 'subscription-login-required'


def credential_status(mode_file=MODE_FILE, key_file=KEY_FILE, home=None):
    mode = selected_mode(mode_file)
    if mode == 'disconnected':
        return 'disconnected'
    if mode == 'subscription':
        return subscription_status(CODEX_HOME if home is None else home)
    if mode != 'api-key':
        return 'unsupported-mode'
    try:
        api_key(key_file)
        return 'credential-present-unvalidated'
    except (OSError, ValueError, UnicodeError):
        return 'credential-unavailable'


def validate_arguments(arguments, mode):
    # Prevent later global/subcommand overrides from changing auth or session storage.
    # This is a workflow guard, not a sandbox against the instance's own shell user.
    for arg in arguments:
        if arg == '--':
            break
        if (arg.startswith(('-c', '-p')) and not arg.startswith('--') or
            arg.split('=', 1)[0] in ('--config', '--profile', '--oss', '--local-provider', '--ephemeral')):
            raise ValueError('configuration overrides are not supported by this adapter')
    if arguments and arguments[0] in ('login', 'logout'):
        if mode != 'subscription' or arguments not in (['login', '--device-auth'], ['login', 'status'], ['logout']):
            raise ValueError('use subscription login --device-auth, login status, or logout')


def launch(arguments, mode_file=MODE_FILE, key_file=KEY_FILE, environment=None):
    env = dict(os.environ if environment is None else environment)
    # All provider/account/home overrides are dropped, including access-token auth.
    for key in list(env):
        if key.startswith(('OPENAI_', 'CODEX_', 'CHATGPT_', 'AZURE_OPENAI_')):
            env.pop(key)
    env['CODEX_HOME'] = CODEX_HOME
    if arguments in (['--version'], ['--help'], ['-h'], ['-V']):
        return [BINARY, *arguments], env
    mode = selected_mode(mode_file)
    validate_arguments(arguments, mode)
    if mode == 'subscription':
        # Login/recovery are deliberate user actions, never automatic launch retries.
        recovery = arguments in (['login', '--device-auth'], ['login', 'status'], ['logout'])
        if not recovery and subscription_status(CODEX_HOME) != 'subscription-present-unvalidated':
            raise ValueError('subscription-login-required')
        return [BINARY, '-c', 'cli_auth_credentials_store="file"',
                '-c', 'forced_login_method="chatgpt"', '-c', 'model_provider="openai"',
                *arguments], env
    if mode != 'api-key':
        raise ValueError('disconnected or unsupported mode')
    env['OPENAI_API_KEY'] = api_key(key_file)
    return [BINARY, '-c', 'cli_auth_credentials_store="ephemeral"',
            '-c', 'forced_login_method="api"', '-c', 'model_provider="approved_api"',
            '-c', 'model_providers.approved_api={name="Approved API",base_url="https://api.openai.com/v1",env_key="OPENAI_API_KEY",wire_api="responses"}',
            *arguments], env


def main():
    os.umask(0o077)
    if sys.argv[1:] == ['--credential-status']:
        status = credential_status()
        print(status)  # No account identifiers, token contents, or validity claims.
        return 0 if status in ('credential-present-unvalidated', 'subscription-present-unvalidated') else 1
    try:
        command, environment = launch(sys.argv[1:])
        os.execve(BINARY, command, environment)
    except (OSError, ValueError, UnicodeError):
        print('Codex unavailable. Run codex --credential-status. In subscription mode, '
              'use codex logout then codex login --device-auth to recover login; '
              'quota/expiry never selects API mode. API mode requires its explicit key. '
              'Configuration overrides and ephemeral execution are disabled.', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
