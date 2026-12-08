#!/usr/bin/env python3
"""Check real Herdr-generated config; mock only exec, never contact a provider.

CI runs this against the started container's home, not a hand-written fixture.
Optional paths allow the same check against a checksum-verified local install.
"""
import functools
import hashlib
import importlib.util
import io
import os
from pathlib import Path
import sys
import tempfile
import tomllib
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('auth', sys.argv[1] if len(sys.argv) > 1 else '/opt/herdr/auth.py')
auth = importlib.util.module_from_spec(spec)
spec.loader.exec_module(auth)
home = Path(sys.argv[2] if len(sys.argv) > 2 else auth.CODEX_HOME)
config = home / 'config.toml'
assert tomllib.loads(config.read_text())['features'] == {'hooks': True}
assert (home / 'hooks.json').is_file()
assert (home / 'herdr-agent-state.sh').is_file()
# This check is for disposable, credential-free CI homes only.
assert not (home / 'auth.json').exists()
def snapshot():
    # Native CLI startup can leave executable symlinks in its home. Do not load
    # those binaries (or large session files) into memory to check preservation.
    result = {}
    for path in home.rglob('*'):
        if path.is_symlink():
            result[path] = ('symlink', os.readlink(path))
        elif path.is_file():
            with path.open('rb') as stream:
                result[path] = ('file', hashlib.file_digest(stream, 'sha256').hexdigest())
    return result


before = snapshot()
with tempfile.TemporaryDirectory() as directory:
    mode = Path(directory) / 'mode'
    key = Path(directory) / 'api-key'
    key.write_text('synthetic-ci-key')
    for selected, commands in (
            ('subscription', (['login', '--device-auth'], ['login', 'status'], ['logout'])),
            ('api-key', (['resume', 'synthetic-session'],)),
            ('disconnected', (['exec', 'must-not-run'],))):
        mode.write_text(selected)
        for command in commands:
            launch = functools.partial(auth.launch, mode_file=mode, key_file=key)
            with patch.object(auth, 'CODEX_HOME', str(home)), patch.object(auth, 'launch', launch), \
                 patch.object(sys, 'argv', ['codex', *command]), \
                 patch.dict(os.environ, {'OPENAI_API_KEY': 'synthetic-ambient'}, clear=True), \
                 patch.object(auth.os, 'execve') as execute, \
                 patch('sys.stderr', new_callable=io.StringIO):
                result = auth.main()
            if selected == 'disconnected':
                assert result == 1 and execute.call_count == 0
                continue
            assert result is None and execute.call_count == 1
            binary, argv, env = execute.call_args.args
            assert binary == auth.BINARY and argv[-len(command):] == command
            assert env['CODEX_HOME'] == str(home)
            if selected == 'subscription':
                assert 'forced_login_method="chatgpt"' in argv
                assert 'cli_auth_credentials_store="file"' in argv
                assert 'model_provider="openai"' in argv
                assert 'OPENAI_API_KEY' not in env
            else:
                assert 'forced_login_method="api"' in argv
                assert 'model_provider="approved_api"' in argv
                assert 'cli_auth_credentials_store="ephemeral"' in argv
                assert env['OPENAI_API_KEY'] == 'synthetic-ci-key'
assert before == snapshot()
print('PASS: real Herdr config, subscription recovery dispatch, API routing, disconnected refusal; exec mocked, no live auth')
