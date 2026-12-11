#!/usr/bin/env python3
"""Per-instance auth workflow guard; never chooses a fallback or invokes a model."""
import json
import os
from pathlib import Path
import stat
import sys
import tomllib

MODE_FILE = Path('/run/auth/mode')
KEY_FILE = Path('/run/credentials/api-key')
BINARY = '/usr/local/libexec/codex'
CODEX_HOME = '/private/codex'  # Sessions survive auth changes; never clone this PVC.
SYSTEM_CONFIG_HOME = Path('/etc/codex')


class ConfigurationRejected(ValueError):
    """A local config layer could not be read or violates the adapter contract."""


def validate_config_files(home=None, cwd=None, system_home=None):
    """Fail closed on unapproved local layers, before native config merging.

    Deliberately narrower than Codex's config schema. Never modify user files.
    This is a startup workflow guard, not a defense against same-user races.
    """
    home = Path(CODEX_HOME if home is None else home)
    cwd = Path.cwd() if cwd is None else Path(cwd)
    system_home = SYSTEM_CONFIG_HOME if system_home is None else Path(system_home)
    paths = {home / 'config.toml', system_home / 'config.toml', cwd / 'config.toml'}
    for parent in (cwd.resolve(), *cwd.resolve().parents):
        paths.add(parent / '.codex' / 'config.toml')
    # Managed layers need a separate reviewed integration, not implicit precedence.
    for path in (system_home / 'managed_config.toml', system_home / 'requirements.toml',
                 home / 'managed_config.toml'):
        if path.exists() or path.is_symlink():
            raise ValueError('managed configuration is not supported')
    for path in paths:
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(info.st_mode):
            raise ValueError('configuration must be a regular file')
        data = tomllib.loads(path.read_text())
        allowed = {'approval_policy', 'sandbox_mode', 'cli_auth_credentials_store', 'projects', 'features'}
        if data.keys() - allowed:
            raise ValueError('unapproved configuration fields')
        # Pinned Herdr integration install adds precisely this feature flag.
        # Do not admit arbitrary features or Python's bool/int equality coercion.
        if 'features' in data:
            features = data['features']
            if (not isinstance(features, dict) or set(features) != {'hooks'}
                    or features['hooks'] is not True):
                raise ValueError('unsupported integration features')
        if data.get('cli_auth_credentials_store', 'ephemeral') != 'ephemeral':
            raise ValueError('credential store is selected by the adapter')
        if data.get('approval_policy', 'on-request') != 'on-request':
            raise ValueError('unsupported approval policy')
        if data.get('sandbox_mode', 'workspace-write') not in ('workspace-write', 'read-only'):
            raise ValueError('unsupported sandbox mode')
        projects = data.get('projects', {})
        if not isinstance(projects, dict) or any(
                not isinstance(value, dict) or set(value) != {'trust_level'} or
                value['trust_level'] not in ('trusted', 'untrusted') for value in projects.values()):
            raise ValueError('unsupported project settings')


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
    if arguments and arguments[0].startswith('-'):
        raise ValueError('leading options are not supported; put the command first')
    for arg in arguments:
        if arg == '--':
            break
        if (arg.startswith(('-c', '-p', '-C')) and not arg.startswith('--') or
            arg.split('=', 1)[0] in ('--config', '--profile', '--cd', '--oss', '--local-provider', '--ephemeral')):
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
    try:
        validate_config_files()
    except (OSError, ValueError, UnicodeError) as error:
        raise ConfigurationRejected('local configuration rejected') from error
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
    except ConfigurationRejected:
        print('Codex unavailable [configuration-rejected]. Check readability and TOML syntax of '
              'Codex user/system/project config files. Only the documented baseline, project trust '
              'settings and [features] hooks = true are supported; provider/auth/profile overrides '
              'and managed config are not. Use the corrected image if Herdr startup generated the '
              'config. Preserve config, auth and session data; logout will not fix this error.',
              file=sys.stderr)
        return 1
    except (OSError, ValueError, UnicodeError):
        print('Codex unavailable. Run codex --credential-status. In subscription mode, '
              'use codex login --device-auth when login is required; '
              'quota/expiry never selects API mode. API mode requires its explicit key. '
              'Use command-first arguments; preserve auth and sessions. '
              'Configuration overrides, directory overrides and ephemeral execution are disabled.', file=sys.stderr)
        return 1
    try:
        os.execve(BINARY, command, environment)
    except (OSError, ValueError, UnicodeError):
        print('Codex unavailable [native-exec-failed]. The wrapper could not start the bundled CLI. '
              'Check the image architecture and bundled executable installation/permissions; '
              'rebuild or replace compute with the verified image while retaining both data mounts. '
              'Login/logout or deleting credentials will not repair this startup failure.', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
