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

    def test_leading_options_cannot_hide_auth_commands(self):
        self.login()
        for mode in ('subscription', 'api-key'):
            self.mode.write_text(mode)
            self.key.write_text('synthetic-selected-key')
            for command in (['--model', 'gpt-5', 'login', '--with-api-key'],
                            ['--model', 'gpt-5', 'logout'],
                            ['-m', 'gpt-5', 'login', '--device-auth'],
                            ['--model=gpt-5', 'logout'], ['resume', '-C/tmp'],
                            ['resume', '--cd=/tmp']):
                with self.subTest(mode=mode, command=command):
                    result, calls, _ = self.invoke(command)
                    self.assertEqual(result, 1)
                    self.assertEqual(calls, [])

    def test_conflicting_user_config_blocks_both_modes_before_exec(self):
        self.login()
        config = self.home / 'config.toml'
        for mode in ('subscription', 'api-key'):
            self.mode.write_text(mode)
            self.key.write_text('synthetic-selected-key')
            for content in ('[model_providers.openai]\nbase_url="https://invalid"',
                            '[model_providers.openai]\nenv_key="OTHER_KEY"',
                            '[model_providers.approved_api]\nhttp_headers={Authorization="other"}',
                            'chatgpt_base_url="https://invalid"', 'profile="other"',
                            '[profiles.other]\nforced_login_method="api"',
                            'forced_login_method="api"', 'not valid toml'):
                with self.subTest(mode=mode, content=content):
                    config.write_text(content)
                    before = self.history.read_bytes(), self.cached.read_bytes()
                    result, calls, _ = self.invoke(['resume', 'id'])
                    self.assertEqual(result, 1)
                    self.assertEqual(calls, [])
                    self.assertEqual(before, (self.history.read_bytes(), self.cached.read_bytes()))

    def test_all_local_config_layers_are_checked(self):
        system = self.root / 'system'
        cwd = self.root / 'project' / 'nested'
        cwd.mkdir(parents=True)
        paths = [system / 'config.toml', cwd / 'config.toml',
                 cwd / '.codex' / 'config.toml', cwd.parent / '.codex' / 'config.toml']
        for path in paths:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('[model_providers.openai]\nenv_key="OTHER_KEY"')
            with self.subTest(path=path), self.assertRaises(ValueError):
                auth.validate_config_files(self.home, cwd, system)
            path.unlink()
        config = self.home / 'config.toml'
        config.write_text('approval_policy="on-request"\nsandbox_mode="workspace-write"\n'
                          'cli_auth_credentials_store="ephemeral"\n'
                          '[projects."/workspace"]\ntrust_level="trusted"')
        auth.validate_config_files(self.home, cwd, system)
        config.unlink()
        config.symlink_to(self.root / 'missing')
        with self.assertRaises(ValueError):
            auth.validate_config_files(self.home, cwd, system)
        config.unlink()
        (system / 'managed_config.toml').write_text('')
        with self.assertRaises(ValueError):
            auth.validate_config_files(self.home, cwd, system)

    def test_herdr_hooks_feature_allows_recovery_without_credentials(self):
        config = self.home / 'config.toml'
        config.write_text('[features]\nhooks=true\n')
        before = config.read_bytes(), self.history.read_bytes()
        for command in (['login', '--device-auth'], ['login', 'status'], ['logout']):
            _, calls, _ = self.invoke(command)
            self.assertEqual(len(calls), 1)
            self.assertIn('forced_login_method="chatgpt"', calls[0].args[1])
            self.assertIn('model_provider="openai"', calls[0].args[1])
            self.assertNotIn('OPENAI_API_KEY', calls[0].args[2])
        self.assertFalse(self.cached.exists())
        self.assertEqual(before, (config.read_bytes(), self.history.read_bytes()))

    def test_configuration_errors_are_actionable_redacted_and_preserve_data(self):
        self.login()
        config = self.home / 'config.toml'
        for content in ('model_provider="synthetic-sensitive-provider"',
                        'synthetic-sensitive-invalid-toml'):
            config.write_text(content)
            before = config.read_bytes(), self.cached.read_bytes(), self.history.read_bytes()
            result, calls, error = self.invoke(['login', '--device-auth'])
            self.assertEqual(result, 1)
            self.assertEqual(calls, [])
            self.assertIn('[configuration-rejected]', error)
            self.assertIn('logout will not fix', error)
            self.assertNotIn('[native-exec-failed]', error)
            self.assertEqual(before, (config.read_bytes(), self.cached.read_bytes(), self.history.read_bytes()))
        with patch.object(auth, 'validate_config_files', side_effect=PermissionError('synthetic-sensitive-path')):
            self.assertIn('[configuration-rejected]', self.invoke(['logout'])[2])

    def test_native_exec_failure_is_distinct_and_never_exposes_exception(self):
        before = self.history.read_bytes()
        launch = functools.partial(auth.launch, mode_file=self.mode, key_file=self.key)
        for failure in (FileNotFoundError('synthetic-sensitive-path'),
                        PermissionError('synthetic-sensitive-path'),
                        OSError(8, 'synthetic-sensitive-format')):
            with self.subTest(failure=type(failure).__name__), \
                 patch.object(auth, 'CODEX_HOME', str(self.home)), \
                 patch.object(auth, 'launch', launch), \
                 patch.object(auth.sys, 'argv', ['codex', 'login', '--device-auth']), \
                 patch.object(auth.os, 'execve', side_effect=failure) as execute, \
                 patch('sys.stderr', new_callable=io.StringIO) as stderr:
                self.assertEqual(auth.main(), 1)
                self.assertEqual(execute.call_count, 1)
                self.assertIn('[native-exec-failed]', stderr.getvalue())
                self.assertIn('image architecture', stderr.getvalue())
                self.assertNotIn('[configuration-rejected]', stderr.getvalue())
                self.assertNotIn('synthetic-sensitive', stderr.getvalue())
        self.assertEqual(before, self.history.read_bytes())
        self.assertFalse(self.cached.exists())

    def test_integration_feature_does_not_relax_other_guards(self):
        self.login()
        config = self.home / 'config.toml'
        invalid = ('features=true', 'features=[]', 'features={}',
                   '[features]\nhooks=false', '[features]\nhooks=1',
                   '[features]\nhooks="true"', '[features]\nhooks=[]',
                   '[features]\nhooks={enabled=true}',
                   '[features]\nhooks=true\ncodex_hooks=true',
                   '[features]\nhooks=true\nother=true',
                   'model_provider="other"\n[features]\nhooks=true',
                   'forced_login_method="api"\n[features]\nhooks=true',
                   '[features]\nhooks=true\n[model_providers.openai]\nbase_url="https://invalid"',
                   '[features]\nhooks=true\n[profiles.other]\nmodel_provider="other"')
        before = self.cached.read_bytes(), self.history.read_bytes()
        for mode in ('subscription', 'api-key'):
            self.mode.write_text(mode)
            self.key.write_text('synthetic-selected-key')
            for content in invalid:
                config.write_text(content)
                for command in (['resume', 'id'], ['login', '--device-auth'], ['logout']):
                    with self.subTest(mode=mode, content=content, command=command):
                        self.assertEqual(self.invoke(command)[1], [])
                        self.assertEqual(config.read_text(), content)
        self.assertEqual(before, (self.cached.read_bytes(), self.history.read_bytes()))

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

    def test_alternating_instances_keep_modes_and_credential_stores_independent(self):
        self.login()
        subscription_home, subscription_mode = self.home, self.mode
        subscription_auth = self.cached.read_bytes()
        subscription_history = self.history.read_bytes()
        api_home = self.root / 'api-instance'
        api_home.mkdir(mode=0o700)
        api_mode = self.root / 'api-mode'
        api_mode.write_text('api-key')
        api_key = self.root / 'api-instance-key'
        api_key.write_text('synthetic-instance-two-key')
        api_history = api_home / 'sessions' / 'saved.jsonl'
        api_history.parent.mkdir()
        api_history.write_text('independent API history')
        # This cached alternate-mode login must not be used by the API instance.
        api_identity = json.loads(subscription_auth)
        api_identity['tokens'] = {
            name: 'synthetic-instance-two-' + name for name in api_identity['tokens']
        }
        api_auth = json.dumps(api_identity).encode()
        self.assertNotEqual(api_auth, subscription_auth)
        (api_home / 'auth.json').write_bytes(api_auth)
        (api_home / 'auth.json').chmod(0o600)
        launches = {}
        for home, mode, key, selected in (
                (subscription_home, subscription_mode, self.key, 'subscription'),
                (api_home, api_mode, api_key, 'api-key'),
                (subscription_home, subscription_mode, self.key, 'subscription'),
                (api_home, api_mode, api_key, 'api-key')):
            with self.subTest(selected=selected), patch.object(auth, 'CODEX_HOME', str(home)):
                command, environment = auth.launch(['resume', 'saved-id'], mode, key,
                                                   {'OPENAI_API_KEY': 'synthetic-ambient'})
                if selected in launches:
                    self.assertEqual((command, environment), launches[selected])
                launches[selected] = command, environment
                self.assertEqual(environment['CODEX_HOME'], str(home))
                if selected == 'subscription':
                    self.assertNotIn('OPENAI_API_KEY', environment)
                    self.assertIn('forced_login_method="chatgpt"', command)
                    self.assertIn('cli_auth_credentials_store="file"', command)
                else:
                    self.assertEqual(environment['OPENAI_API_KEY'], 'synthetic-instance-two-key')
                    self.assertIn('forced_login_method="api"', command)
                    self.assertIn('cli_auth_credentials_store="ephemeral"', command)
        api_key.unlink()
        with patch.object(auth, 'CODEX_HOME', str(api_home)), self.assertRaises(ValueError):
            auth.launch(['resume', 'saved-id'], api_mode, api_key, {})
        with patch.object(auth, 'CODEX_HOME', str(subscription_home)):
            self.assertEqual(auth.launch(['resume', 'saved-id'], subscription_mode, self.key,
                                         {'OPENAI_API_KEY': 'synthetic-ambient'}),
                             launches['subscription'])
        self.assertEqual(self.cached.read_bytes(), subscription_auth)
        self.assertEqual(self.history.read_bytes(), subscription_history)
        # Failure and explicit switching in instance two cannot alter instance one.
        for next_mode in ('disconnected', 'subscription', 'api-key'):
            api_mode.write_text(next_mode)
            with patch.object(auth, 'CODEX_HOME', str(api_home)):
                if next_mode == 'subscription':
                    command, environment = auth.launch(['resume', 'saved-id'], api_mode, api_key, {})
                    self.assertIn('forced_login_method="chatgpt"', command)
                    self.assertNotIn('OPENAI_API_KEY', environment)
                else:
                    with self.assertRaises(ValueError):
                        auth.launch(['resume', 'saved-id'], api_mode, api_key, {})
            with patch.object(auth, 'CODEX_HOME', str(subscription_home)):
                self.assertEqual(auth.launch(['resume', 'saved-id'], subscription_mode, self.key,
                                             {'OPENAI_API_KEY': 'synthetic-ambient'}),
                                 launches['subscription'])
            self.assertEqual(subscription_mode.read_text(), 'subscription')
            self.assertEqual(self.cached.read_bytes(), subscription_auth)
            self.assertEqual(self.history.read_bytes(), subscription_history)
            self.assertEqual((api_home / 'auth.json').read_bytes(), api_auth)
            self.assertEqual(api_history.read_text(), 'independent API history')
        self.assertEqual(self.cached.read_bytes(), subscription_auth)
        self.assertEqual(self.history.read_bytes(), subscription_history)
        self.assertEqual(api_history.read_text(), 'independent API history')
        self.assertEqual((api_home / 'auth.json').read_bytes(), api_auth)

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
