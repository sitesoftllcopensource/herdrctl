import argparse
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[1]


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


render = load('render', 'scripts/render.py')
ready = load('readiness', 'container/readiness.py')
installer = load('installer', 'container/install-tools.py')
entrypoint = load('entrypoint', 'container/entrypoint.py')
auth = load('auth', 'container/auth.py')


def args():
    return argparse.Namespace(namespace='herdr-poc', instance='poc-one', worker='ss-ryz01-n01',
                              image='example.invalid/herdr@sha256:' + 'a' * 64,
                              ssh_secret='ssh-access', credential_secret='agent-credentials', auth_mode='api-key',
                              workspace_size='10Gi', private_size='2Gi')


class ManifestTests(unittest.TestCase):
    def setUp(self):
        self.storage, self.compute = render.manifests(args())
        self.deployment, self.service, self.auth_config = self.compute
        self.pod = self.deployment['spec']['template']['spec']

    def test_storage_is_independent_and_retained(self):
        self.assertEqual([x['kind'] for x in self.storage], ['PersistentVolumeClaim'] * 2)
        for claim in self.storage:
            self.assertNotIn('ownerReferences', claim['metadata'])
            self.assertEqual(claim['spec']['storageClassName'], 'longhorn')
            self.assertEqual(claim['spec']['accessModes'], ['ReadWriteOnce'])
        self.assertFalse(any(x['kind'] == 'PersistentVolumeClaim' for x in self.compute))
        self.assertNotIn('volumeClaimTemplates', self.deployment['spec'])

    def test_single_writer_update_and_explicit_amd64_placement(self):
        self.assertEqual(self.deployment['spec']['replicas'], 1)
        self.assertEqual(self.deployment['spec']['strategy'], {'type': 'Recreate'})
        self.assertEqual(self.pod['nodeSelector'], {
            'kubernetes.io/arch': 'amd64', 'kubernetes.io/hostname': 'ss-ryz01-n01'})
        self.assertNotIn('tolerations', self.pod)
        self.assertNotIn('nodeName', self.pod)

    def test_least_privilege(self):
        self.assertFalse(self.pod['automountServiceAccountToken'])
        self.assertFalse(self.pod['hostNetwork'])
        self.assertTrue(self.pod['securityContext']['runAsNonRoot'])
        self.assertEqual(self.pod['securityContext']['runAsUser'], 10001)
        c = self.pod['containers'][0]
        self.assertFalse(c['securityContext']['allowPrivilegeEscalation'])
        self.assertEqual(c['securityContext']['capabilities']['drop'], ['ALL'])
        self.assertTrue(c['securityContext']['readOnlyRootFilesystem'])
        self.assertEqual(self.service['spec']['type'], 'ClusterIP')
        self.assertNotIn('hostPort', c['ports'][0])
        self.assertNotIn('livenessProbe', c)
        self.assertIn('readiness.py', c['readinessProbe']['exec']['command'][-1])
        self.assertIn('limits', c['resources'])

    def test_credentials_sessions_workspace_separated(self):
        c = self.pod['containers'][0]
        mounts = {m['mountPath']: m for m in c['volumeMounts']}
        self.assertNotEqual(mounts['/workspace']['name'], mounts['/private']['name'])
        self.assertTrue(mounts['/run/credentials']['readOnly'])
        self.assertTrue(mounts['/run/access']['readOnly'])
        self.assertNotIn('envFrom', c)
        self.assertNotIn('env', c)
        self.assertEqual([v['secret']['secretName'] for v in self.pod['volumes'] if 'secret' in v],
                         ['ssh-access', 'agent-credentials'])

    def test_rejects_unapproved_classes_of_nodes(self):
        for node in ('', 'ss-pi01-n01', 'ss-ryz01-n06', 'all', 'ss-ryz01-n01,ss-ryz01-n02'):
            with self.subTest(node=node), self.assertRaises(argparse.ArgumentTypeError):
                render.worker(node)

    def test_rejects_mutable_images_and_invalid_names_sizes(self):
        for image in ('herdr:latest', 'herdr:v1', 'herdr@sha256:bad'):
            with self.assertRaises(argparse.ArgumentTypeError):
                render.image(image)
        for value in ('../escape', '-bad', 'a' * 51, 'Bad', ''):
            with self.assertRaises(argparse.ArgumentTypeError):
                render.name(value)
        for value in ('0Gi', '-1Gi', '10', '$(id)'):
            with self.assertRaises(argparse.ArgumentTypeError):
                render.size(value)

    def test_render_cli_offline_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            cmd = [sys.executable, str(ROOT / 'scripts/render.py')]
            for key, value in vars(args()).items():
                cmd.extend(['--' + key.replace('_', '-'), value])
            cmd.extend(['--output', directory])
            subprocess.run(cmd, check=True, capture_output=True)
            before = (Path(directory) / 'storage.json').read_bytes()
            self.assertEqual(json.loads(before)['kind'], 'List')
            again = subprocess.run(cmd, capture_output=True)
            self.assertNotEqual(again.returncode, 0)
            self.assertEqual(before, (Path(directory) / 'storage.json').read_bytes())

    def test_requires_all_operational_inputs(self):
        with patch('sys.stderr', io.StringIO()), self.assertRaises(SystemExit):
            render.parser().parse_args([])


class ReadinessTests(unittest.TestCase):
    def healthy(self):
        return {'running': True, 'compatible': True, 'endpoint_compatible': True,
                'capabilities': {'health_check': True, 'surface_interest': True}}

    def test_valid_protocol_is_required(self):
        self.assertTrue(ready.compatible(self.healthy()))
        for value in ([], None, 'bad', {'capabilities': [1]}):
            self.assertFalse(ready.compatible(value))
        for key in ('running', 'compatible', 'endpoint_compatible', 'capabilities'):
            data = self.healthy()
            data[key] = None
            self.assertFalse(ready.compatible(data))
        for capability in ('health_check', 'surface_interest'):
            data = self.healthy()
            data['capabilities'][capability] = False
            self.assertFalse(ready.compatible(data))

    def test_checks_ssh_banner_not_just_open_port(self):
        result = subprocess.CompletedProcess([], 0, json.dumps(self.healthy()))
        with patch.object(ready.subprocess, 'run', return_value=result), patch.object(ready.socket, 'create_connection') as connect:
            conn = connect.return_value.__enter__.return_value
            conn.recv.return_value = b'HTTP/1.1 200 OK'
            self.assertEqual(ready.main(), 1)
            conn.recv.return_value = b'SSH-2.0-OpenSSH_9.6\r\n'
            self.assertEqual(ready.main(), 0)

    def test_timeout_and_malformed_status_fail_closed(self):
        with patch.object(ready.subprocess, 'run', side_effect=subprocess.TimeoutExpired('herdr', 3)):
            self.assertEqual(ready.main(), 1)
        with patch.object(ready.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, 'not json')):
            self.assertEqual(ready.main(), 1)


class BuildTests(unittest.TestCase):
    def test_checksum_failure(self):
        self.assertEqual(installer.verified_bytes(b'good', hashlib.sha256(b'good').hexdigest()), b'good')
        with self.assertRaises(ValueError):
            installer.verified_bytes(b'tampered', hashlib.sha256(b'good').hexdigest())

    def test_extracts_only_expected_regular_member(self):
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode='w:gz') as archive:
            good = tarfile.TarInfo('codex')
            good.size = 2
            archive.addfile(good, io.BytesIO(b'ok'))
            bad = tarfile.TarInfo('link')
            bad.type = tarfile.SYMTYPE
            bad.linkname = '/etc/passwd'
            archive.addfile(bad)
        self.assertEqual(installer.payload(data.getvalue(), 'codex'), b'ok')
        with self.assertRaises(ValueError):
            installer.payload(data.getvalue(), 'link')
        with self.assertRaises(KeyError):
            installer.payload(data.getvalue(), 'missing')

    def test_both_architectures_have_exact_verified_asset_locks(self):
        versions = json.loads((ROOT / 'container/versions.json').read_text())
        for tool, lock in versions.items():
            self.assertRegex(lock['source_commit'], r'^[a-f0-9]{40}$')
            for arch in ('amd64', 'arm64'):
                self.assertRegex(lock[arch]['sha256'], r'^[a-f0-9]{64}$')
                self.assertIn(lock['version'], lock[arch]['url'])
                self.assertTrue(lock[arch]['url'].startswith('https://github.com/'))

    def test_ssh_and_auth_defaults(self):
        config = (ROOT / 'container/sshd_config').read_text()
        for setting in ('PasswordAuthentication no', 'PermitRootLogin no', 'AllowTcpForwarding no',
                        'AllowAgentForwarding no', 'UsePAM no', 'StrictModes yes'):
            self.assertIn(setting, config)
        codex = (ROOT / 'container/codex.toml').read_text()
        self.assertIn('cli_auth_credentials_store = "ephemeral"', codex)
        self.assertNotIn('danger-full-access', codex)
        self.assertNotIn('model_provider', codex)
        self.assertEqual(auth.CODEX_HOME, '/private/codex')


class LifecycleTests(unittest.TestCase):
    def test_server_failure_stops_peer_and_returns_failure(self):
        herdr, sshd = MagicMock(), MagicMock()
        herdr.poll.return_value = 1
        sshd.poll.return_value = None
        entrypoint.STOP = False
        with patch.object(entrypoint, 'initialize'), patch.object(entrypoint.signal, 'signal'), \
             patch.object(entrypoint.subprocess, 'Popen', side_effect=[herdr, sshd]), \
             patch.object(entrypoint.subprocess, 'run') as run:
            self.assertEqual(entrypoint.main(), 1)
            run.assert_called_once_with(['herdr', 'server', 'stop'], timeout=20, check=False)
            sshd.terminate.assert_called_once()

    def test_sigterm_requests_graceful_shutdown(self):
        services = [MagicMock(), MagicMock()]
        for process in services:
            process.poll.return_value = None
        entrypoint.STOP = True
        with patch.object(entrypoint, 'initialize'), patch.object(entrypoint.signal, 'signal'), \
             patch.object(entrypoint.subprocess, 'Popen', side_effect=services), \
             patch.object(entrypoint.subprocess, 'run') as run:
            self.assertEqual(entrypoint.main(), 0)
            run.assert_called_once()
            for process in services:
                process.terminate.assert_called_once()
        entrypoint.STOP = False


class AuthBoundaryTests(unittest.TestCase):
    def test_disconnected_default_has_no_agent_credential_mount(self):
        settings = args()
        settings.auth_mode = 'disconnected'
        settings.credential_secret = None
        storage, compute = render.manifests(settings)
        pod = compute[0]['spec']['template']['spec']
        self.assertFalse(any(v['name'] == 'credentials' for v in pod['volumes']))
        self.assertEqual(compute[2]['data']['mode'], 'disconnected')
        self.assertEqual(len(storage), 2)
        self.assertEqual(render.parser().get_default('auth_mode'), 'disconnected')

    def test_auth_configuration_requires_explicit_consistent_reference(self):
        settings = args()
        settings.credential_secret = None
        with self.assertRaises(ValueError):
            render.manifests(settings)
        settings.auth_mode = 'disconnected'
        settings.credential_secret = 'accidental-ref'
        with self.assertRaises(ValueError):
            render.manifests(settings)

    def test_adapter_preserves_sessions_and_does_not_persist_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            mode, key = Path(directory) / 'mode', Path(directory) / 'key'
            mode.write_text('api-key')
            key.write_text('test-only-sentinel')
            before = {p.name: p.read_bytes() for p in Path(directory).iterdir()}
            command, environment = auth.launch(['resume', 'selected-id'], mode, key, {'CODEX_HOME': '/tmp/wrong'})
            self.assertEqual(environment['CODEX_HOME'], '/private/codex')
            self.assertEqual(environment['OPENAI_API_KEY'], 'test-only-sentinel')
            self.assertEqual(command[-2:], ['resume', 'selected-id'])
            self.assertNotIn('test-only-sentinel', ' '.join(command))
            self.assertNotIn('--ephemeral', command)
            self.assertEqual(before, {p.name: p.read_bytes() for p in Path(directory).iterdir()})
            self.assertEqual(auth.credential_status(mode, key), 'credential-present-unvalidated')
            with self.assertRaises(ValueError):
                auth.launch(['exec', '--ephemeral'], mode, key, {})

    def test_unavailable_auth_fails_without_model_calls(self):
        with tempfile.TemporaryDirectory() as directory:
            mode, key = Path(directory) / 'mode', Path(directory) / 'key'
            for mode_value in ('disconnected', 'unknown', 'api-key'):
                mode.write_text(mode_value)
                with self.assertRaises(ValueError):
                    auth.launch(['resume', 'id'], mode, key, {'OPENAI_API_KEY': 'inherited'})
            key.write_text('  ')
            self.assertEqual(auth.credential_status(mode, key), 'credential-unavailable')
            command, environment = auth.launch(['--version'], mode, key, {'OPENAI_API_KEY': 'inherited'})
            self.assertNotIn('OPENAI_API_KEY', environment)
            self.assertEqual(command, [auth.BINARY, '--version'])


    def test_removing_adapter_preserves_both_claims_and_mounts(self):
        settings = args()
        before_storage, before_compute = render.manifests(settings)
        settings.auth_mode = 'disconnected'
        settings.credential_secret = None
        after_storage, after_compute = render.manifests(settings)
        self.assertEqual(before_storage, after_storage)
        def durable_mounts(compute):
            pod = compute[0]['spec']['template']['spec']
            return ([v for v in pod['volumes'] if 'persistentVolumeClaim' in v],
                    [m for m in pod['containers'][0]['volumeMounts'] if m['name'] in ('workspace', 'private')])
        self.assertEqual(durable_mounts(before_compute), durable_mounts(after_compute))

    def test_invalid_local_material_never_uses_ambient_key(self):
        with tempfile.TemporaryDirectory() as directory:
            mode, key = Path(directory) / 'mode', Path(directory) / 'key'
            mode.write_text('api-key')
            for invalid in (b'  ', b'\x00', b'\xff'):
                key.write_bytes(invalid)
                self.assertEqual(auth.credential_status(mode, key), 'credential-unavailable')
                with self.assertRaises(ValueError):
                    auth.launch(['resume', 'id'], mode, key, {'OPENAI_API_KEY': 'synthetic-ambient-value'})

    def test_failure_output_redacts_exception_and_never_starts_codex(self):
        # Synthetic sentinel, not a credential; even unexpected errors stay redacted.
        with patch.object(auth, 'launch', side_effect=ValueError('synthetic-sensitive-sentinel')), \
             patch.object(auth.os, 'execve') as execute, \
             patch.object(auth.sys, 'argv', ['codex', 'resume', 'id']), \
             patch('sys.stderr', new_callable=io.StringIO) as stderr:
            self.assertEqual(auth.main(), 1)
            execute.assert_not_called()
            self.assertIn('Codex unavailable', stderr.getvalue())
            self.assertNotIn('synthetic-sensitive-sentinel', stderr.getvalue())

class AuthProcessTests(unittest.TestCase):
    """Exercise production main/exec boundary in a child, with only synthetic inputs."""

    def run_adapter(self, directory, mode, material, arguments):
        root = Path(directory)
        mode_file, key_file = root / 'mode', root / 'key'
        mode_file.write_text(mode)
        if material is not None:
            key_file.write_bytes(material)
        stub = root / 'codex-stub'
        stub.write_text('#!' + sys.executable + '\n' + '''import json, os, sys
from pathlib import Path
Path(__file__).with_name('executed').write_text('stub-only')
print(json.dumps({'key_matches_fixture': os.environ.get('OPENAI_API_KEY') == 'synthetic-selected-key',
                  'ambient_key_retained': os.environ.get('OPENAI_API_KEY') == 'synthetic-ambient-key',
                  'home': os.environ.get('CODEX_HOME'), 'argv': sys.argv[1:]}))
''')
        stub.chmod(0o755)
        harness = '''import functools, importlib.util, pathlib, sys
spec = importlib.util.spec_from_file_location('adapter', sys.argv[1])
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)
a.BINARY = sys.argv[4]
a.launch = functools.partial(a.launch, mode_file=pathlib.Path(sys.argv[2]), key_file=pathlib.Path(sys.argv[3]))
sys.argv = ['codex', *sys.argv[5:]]
sys.exit(a.main())
'''
        return subprocess.run([sys.executable, '-c', harness, str(ROOT / 'container/auth.py'),
                               str(mode_file), str(key_file), str(stub), *arguments],
                              capture_output=True, text=True, timeout=5,
                              env={'PATH': '/usr/bin:/bin', 'OPENAI_API_KEY': 'synthetic-ambient-key',
                                   'CODEX_HOME': '/tmp/wrong-session-home'})

    def test_disconnected_missing_invalid_and_ephemeral_never_exec(self):
        cases = [('disconnected', None, ['resume', 'selected-id']),
                 ('api-key', None, ['resume', 'selected-id']),
                 ('api-key', b'   ', ['resume', 'selected-id']),
                 ('api-key', b'\x00', ['resume', 'selected-id']),
                 ('api-key', b'\xff', ['resume', 'selected-id']),
                 ('api-key', b'synthetic-selected-key', ['exec', '--ephemeral'])]
        for mode, material, arguments in cases:
            with self.subTest(mode=mode, arguments=arguments, material_kind=type(material).__name__), tempfile.TemporaryDirectory() as directory:
                result = self.run_adapter(directory, mode, material, arguments)
                self.assertEqual(result.returncode, 1)
                self.assertFalse((Path(directory) / 'executed').exists())
                self.assertIn('Codex unavailable', result.stderr)
                self.assertNotIn('synthetic-', result.stdout + result.stderr)
                self.assertEqual(result.stdout, '')

    def test_explicit_adapter_executes_stub_with_persistent_home_and_no_key_in_argv(self):
        with tempfile.TemporaryDirectory() as directory:
            result = self.run_adapter(directory, 'api-key', b'synthetic-selected-key', ['resume', 'selected-id'])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((Path(directory) / 'executed').exists())
            evidence = json.loads(result.stdout)
            self.assertTrue(evidence['key_matches_fixture'])
            self.assertFalse(evidence['ambient_key_retained'])
            self.assertEqual(evidence['home'], '/private/codex')
            self.assertEqual(evidence['argv'][-2:], ['resume', 'selected-id'])
            self.assertNotIn('--ephemeral', evidence['argv'])
            self.assertNotIn('synthetic-', result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
