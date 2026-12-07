"""Offline AC coverage: real adapter main/launch, synthetic files, mocked exec only."""
import functools
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_poc import auth, render, args


class AuthModeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.home = self.root / 'instance-one'
        self.home.mkdir(mode=0o700)
        self.mode = self.root / 'mode'
        self.mode.write_text('subscription')
        self.key = self.root / 'api-key'
        self.cached = self.home / 'auth.json'
        self.history = self.home / 'sessions' / 'saved.jsonl'
        self.history.parent.mkdir()
        self.history.write_text('synthetic conversation history')

    def login(self, **overrides):
        data = {'auth_mode': 'chatgpt', 'OPENAI_API_KEY': None,
                'tokens': {k: 'synthetic-sensitive-' + k for k in ('access_token', 'refresh_token', 'id_token')},
                'last_refresh': '2000-01-01T00:00:00Z'}
        data.update(overrides)
        self.cached.write_text(json.dumps(data))
        self.cached.chmod(0o600)

    def invoke(self, arguments):
        real_launch = functools.partial(auth.launch, mode_file=self.mode, key_file=self.key)
        with patch.object(auth, 'CODEX_HOME', str(self.home)), patch.object(auth, 'launch', real_launch), \
             patch.object(auth.sys, 'argv', ['codex', *arguments]), patch.object(auth.os, 'execve') as execute, \
             patch.dict(os.environ, {'OPENAI_API_KEY': 'synthetic-ambient', 'CODEX_API_KEY': 'synthetic-ambient',
                                     'CODEX_ACCESS_TOKEN': 'synthetic-ambient', 'OPENAI_BASE_URL': 'https://invalid'}, clear=True), \
             patch('sys.stderr', new_callable=io.StringIO) as stderr:
            result = auth.main()
            self.assertNotIn('synthetic-', stderr.getvalue())
            return result, execute.call_args_list, stderr.getvalue()

    def test_subscription_without_key_runs_once_and_scrubs_ambient_auth(self):
        self.login()
        result, calls, _ = self.invoke(['resume', 'explicit-id'])
        self.assertIsNone(result)  # mocked exec returned; real exec replaces process
        self.assertEqual(len(calls), 1)
        binary, argv, env = calls[0].args
        self.assertEqual(binary, auth.BINARY)
        self.assertIn('forced_login_method="chatgpt"', argv)
        self.assertIn('cli_auth_credentials_store="file"', argv)
        self.assertEqual(env, {'CODEX_HOME': str(self.home)})
        self.assertNotIn('synthetic-', ' '.join(argv))
        self.assertFalse(self.key.exists())

    def test_missing_malformed_wrong_mode_or_unsafe_login_never_executes(self):
        cases = [None, '{}', 'not json', json.dumps({'OPENAI_API_KEY': 'synthetic-sensitive-key'})]
        for content in cases:
            with self.subTest(content_kind=type(content).__name__):
                if content is not None:
                    self.cached.write_text(content)
                    self.cached.chmod(0o600)
                result, calls, error = self.invoke(['resume', 'id'])
                self.assertEqual(result, 1)
                self.assertEqual(calls, [])
                self.assertIn('login --device-auth', error)
        self.login(OPENAI_API_KEY='synthetic-sensitive-key')
        self.assertEqual(self.invoke([])[1], [])
        self.login()
        self.cached.chmod(0o644)
        self.assertEqual(self.invoke([])[1], [])

    def test_old_tokens_are_left_for_native_refresh_no_paid_fallback(self):
        self.login()
        before = self.cached.read_bytes()
        _, calls, _ = self.invoke(['resume', 'id'])
        self.assertEqual(len(calls), 1)
        self.assertNotIn('OPENAI_API_KEY', calls[0].args[2])
        self.assertEqual(before, self.cached.read_bytes())
        # No expiry guess: Codex refresh/failure and limits remain live acceptance gates.

    def test_deliberate_login_logout_recovery_preserves_history(self):
        for command in (['login', '--device-auth'], ['login', 'status'], ['logout']):
            _, calls, _ = self.invoke(command)
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0].args[1][-len(command):], command)
            self.assertIn('forced_login_method="chatgpt"', calls[0].args[1])
        self.assertEqual(self.history.read_text(), 'synthetic conversation history')

    def test_no_cross_mode_login_or_configuration_override(self):
        self.login()
        for command in (['login', '--with-api-key'], ['login', '--with-access-token'],
                        ['login'], ['-cforced_login_method="api"'], ['--config=x'],
                        ['resume', '-pother'], ['exec', '--ephemeral'], ['--oss']):
            with self.subTest(command=command):
                self.assertEqual(self.invoke(command)[1], [])
        self.mode.write_text('api-key')
        self.key.write_text('synthetic-selected-key')
        self.assertEqual(self.invoke(['login', '--device-auth'])[1], [])
        self.assertEqual(self.invoke(['logout'])[1], [])

    def test_mode_switch_retains_history_and_never_reuses_other_mode_auth(self):
        self.login()
        before = self.cached.read_bytes(), self.history.read_bytes()
        self.mode.write_text('api-key')
        self.assertEqual(self.invoke(['resume', 'id'])[1], [])  # subscription is not API auth
        self.key.write_text('synthetic-selected-key')
        _, calls, _ = self.invoke(['resume', 'id'])
        self.assertIn('cli_auth_credentials_store="ephemeral"', calls[0].args[1])
        self.assertIn('forced_login_method="api"', calls[0].args[1])
        self.assertEqual(calls[0].args[2]['OPENAI_API_KEY'], 'synthetic-selected-key')
        self.mode.write_text('disconnected')
        self.assertEqual(self.invoke(['resume', 'id'])[1], [])
        self.mode.write_text('subscription')
        _, calls, _ = self.invoke(['resume', 'id'])
        self.assertNotIn('OPENAI_API_KEY', calls[0].args[2])
        self.assertEqual(before, (self.cached.read_bytes(), self.history.read_bytes()))

    def test_other_instance_login_not_discovered_and_same_instance_restart_retains(self):
        self.login()
        _, first, _ = self.invoke(['resume', 'id'])
        _, second, _ = self.invoke(['resume', 'id'])
        self.assertEqual(first, second)
        other = self.root / 'instance-two'
        other.mkdir(mode=0o700)
        self.assertEqual(auth.subscription_status(other), 'subscription-login-required')
        (other / 'auth.json').symlink_to(self.cached)
        self.assertEqual(auth.subscription_status(other), 'subscription-login-required')

    def test_status_is_local_sanitized_and_never_executes(self):
        self.login()
        status = functools.partial(auth.credential_status, mode_file=self.mode,
                                   key_file=self.key, home=str(self.home))
        with patch.object(auth, 'credential_status', status), \
             patch.object(auth.sys, 'argv', ['codex', '--credential-status']), \
             patch.object(auth.os, 'execve') as execute, \
             patch('sys.stdout', new_callable=io.StringIO) as stdout:
            self.assertEqual(auth.main(), 0)
            self.assertEqual(stdout.getvalue(), 'subscription-present-unvalidated\n')
            self.assertNotIn('synthetic-', stdout.getvalue())
            execute.assert_not_called()

    def test_unreadable_api_key_fails_through_real_main(self):
        self.mode.write_text('api-key')
        original = Path.read_text
        def read(path, *args, **kwargs):
            if path == self.key:
                raise PermissionError('synthetic-sensitive-key')
            return original(path, *args, **kwargs)
        with patch.object(Path, 'read_text', read):
            result, calls, _ = self.invoke([])
        self.assertEqual(result, 1)
        self.assertEqual(calls, [])


class ModeManifestTests(unittest.TestCase):
    def test_subscription_has_no_key_mount_and_mode_switch_recreates_compute_only(self):
        settings = args()
        snapshots = []
        for mode in ('disconnected', 'subscription', 'api-key'):
            settings.auth_mode = mode
            settings.credential_secret = 'instance-one-api' if mode == 'api-key' else None
            storage, compute = render.manifests(settings)
            deployment, _, config = compute
            template = deployment['spec']['template']
            snapshots.append((storage, template))
            self.assertTrue(config['immutable'])
            self.assertEqual(config['metadata']['name'], settings.instance + '-auth-' + mode)
            self.assertEqual(template['metadata']['annotations']['herdr.dev/auth-mode'], mode)
            self.assertEqual(deployment['spec']['strategy']['type'], 'Recreate')
            names = [v['name'] for v in template['spec']['volumes']]
            self.assertEqual('credentials' in names, mode == 'api-key')
        self.assertEqual(snapshots[0][0], snapshots[1][0])
        self.assertEqual(snapshots[1][0], snapshots[2][0])
        self.assertNotEqual(snapshots[0][1], snapshots[1][1])

    def test_instance_claims_and_auth_config_do_not_overlap(self):
        settings = args()
        settings.auth_mode, settings.credential_secret = 'subscription', None
        storage_one, compute_one = render.manifests(settings)
        settings.instance = 'poc-two'
        storage_two, compute_two = render.manifests(settings)
        one = {v['persistentVolumeClaim']['claimName'] for v in compute_one[0]['spec']['template']['spec']['volumes'] if 'persistentVolumeClaim' in v}
        two = {v['persistentVolumeClaim']['claimName'] for v in compute_two[0]['spec']['template']['spec']['volumes'] if 'persistentVolumeClaim' in v}
        self.assertFalse(one & two)
        self.assertFalse(any('dataSource' in pvc['spec'] for pvc in storage_one + storage_two))
        settings.credential_secret = 'wrong-mode-key'
        with self.assertRaises(ValueError):
            render.manifests(settings)
