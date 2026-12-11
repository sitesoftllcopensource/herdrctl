"""Hosted-only install harness. Local validation uses mocked process calls."""
import argparse
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import selectors
import signal
import shutil
import subprocess
import tarfile
import time
import uuid

from compare import compare
from load_adapter import CONFIG, convert
from prepare import read_bundle, build_input

BUNDLE = 'be986faea6c0c38cfcef4ae35af24b1824b3b36f01ddd20095ba67b9fb669ce4'
CAPS = ['CHOWN', 'DAC_OVERRIDE', 'FOWNER', 'FSETID', 'SETGID', 'SETUID', 'SETFCAP', 'SYS_CHROOT']
LOG_LIMIT = 8 * 1024 * 1024
# Exact reviewed input: largest expanded Packages index, rounded to 512 bytes.
STAGING_FILE_LIMIT = 73379328
# Base regular-file bytes + selected signed Installed-Size bytes, rounded to 512.
INSTALL_FILE_LIMIT = 208369664


def bounded(command, input_path=None, seconds=600, limit=LOG_LIMIT, disk=None,
            popen=subprocess.Popen, clock=time.monotonic, usage=shutil.disk_usage):
    deadline = clock() + seconds
    source = open(input_path, 'rb') if input_path else open(os.devnull, 'rb')
    process = popen(command, stdin=source, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    env={'PATH': '/usr/bin:/bin', 'LANG': 'C', 'HOME': '/tmp'})
    data = bytearray()
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while selector.get_map():
                if clock() >= deadline:
                    raise ValueError('time_limit')
                if disk and usage(disk).free < 4 * 1024**3:
                    raise ValueError('disk_limit')
                for key, _ in selector.select(0.1):
                    chunk = os.read(key.fileobj.fileno(), min(65536, limit - len(data) + 1))
                    if not chunk:
                        selector.unregister(key.fileobj)
                    else:
                        data.extend(chunk)
                        if len(data) > limit:
                            raise ValueError('output_limit')
            code = process.wait(timeout=max(0.001, deadline - clock()))
        return code, bytes(data)
    finally:
        if process.poll() is None:
            process.kill()
        process.wait()
        source.close()
        process.stdout.close()


def read_single_tar(data, expected, limit):
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:') as archive:
        members = archive.getmembers()
        if len(members) != 1 or members[0].name != expected or not members[0].isfile() or members[0].size > limit:
            raise ValueError('evidence_archive')
        return archive.extractfile(members[0]).read()


def relocate_sources(path):
    # Exact expected generated source lines only; preserve signature enforcement.
    original = ''.join(
        'deb [check-valid-until=no signed-by=/tmp/solver/keyring.gpg] '
        'https://snapshot.ubuntu.com/ubuntu/20261206T000000Z ' + suite + ' main universe\n'
        for suite in ('noble', 'noble-updates', 'noble-security')
    ).encode()
    if path.read_bytes() != original:
        raise ValueError('source_config')
    path.write_bytes(original.replace(b'/tmp/solver/keyring.gpg', b'/tmp/input/keyring.gpg'))


# Message-pattern labels only, never a claim of root cause. No matched text exported.
SIMULATION_ERRORS = {
    b'E: Unable to correct problems, you have held broken packages.': 'dependencies',
    b'E: Packages need to be removed but remove is disabled.': 'removals_disallowed',
    b'E: There were unauthenticated packages and -y was used without --allow-unauthenticated': 'authentication',
    b'E: Unable to fetch some archives, maybe run apt-get update or try with --fix-missing?': 'archives_unavailable',
}
SIMULATION_CATEGORIES = frozenset(SIMULATION_ERRORS.values()) | {'none', 'unknown'}


def classify_simulation_output(data):
    if (not isinstance(data, bytes) or len(data) > LOG_LIMIT
            or any(c != 10 and not 32 <= c <= 126 for c in data)):
        return 'unknown'
    errors = [line for line in data.split(b'\n') if line.startswith(b'E:')]
    if not errors or any(line not in SIMULATION_ERRORS for line in errors):
        return 'unknown'
    categories = {SIMULATION_ERRORS[line] for line in errors}
    return next(iter(categories)) if len(categories) == 1 else 'unknown'


def cache_map(inventory):
    """Candidate names are NOT trusted until pinned native print-only APT agrees.

    Model upstream QuoteString rules, including lower-case epoch escaping. Never
    use the signed pool basename as the cache filename. Reject unfamiliar data.
    """
    import re
    if not isinstance(inventory, list) or len(inventory) != 51:
        raise ValueError('archive_identity')
    def quoted(value, bad):
        return ''.join('%%%02x' % ord(c) if c in bad or c == '%' else c for c in value)
    names=set(); identities=set(); rows=[]
    for i, item in enumerate(inventory):
        package=item['package']; version=item['version']; architecture=item['architecture']
        if (not isinstance(package,str) or len(package)>128 or not re.fullmatch(r'[a-z0-9][a-z0-9+.-]*',package)
                or not isinstance(version,str) or len(version)>128 or not re.fullmatch(r'[0-9][A-Za-z0-9.+:~\-]*',version)
                or architecture not in ('amd64','all')
                or type(item['size']) is not int or not 0 < item['size'] <= STAGING_FILE_LIMIT
                or not isinstance(item['sha256'],str) or not re.fullmatch(r'[a-f0-9]{64}',item['sha256'])):
            raise ValueError('archive_identity')
        name=quoted(package,'_:')+'_'+quoted(version,'_:')+'_'+quoted(architecture,'_:.')+'.deb'
        identity=(package,version,architecture)
        if name in names or identity in identities:
            raise ValueError('archive_identity')
        names.add(name);identities.add(identity)
        rows.append(f'debs/{i:03}.deb\t{name}\t{item["size"]}\t{item["sha256"]}\t{package}={version}\n')
    return ''.join(rows).encode()



def stage_input(root, work):
    prepared = work / 'prepared'; prepared.mkdir()
    build_input(read_bundle(root / 'metadata.tar', BUNDLE), prepared)
    inventory = json.loads((root / 'inventory.json').read_text())['archives']
    expected = {f'debs/{i:03}.deb' for i in range(51)}
    if {str(p.relative_to(root)) for p in (root / 'debs').iterdir()} != expected:
        raise ValueError('cache_set')
    files = {str(p.relative_to(prepared / 'payload')): p for p in (prepared / 'payload').rglob('*') if p.is_file()}
    files.pop('SHA256SUMS')
    relocate_sources(files['sources.list'])
    files['apt.conf'] = root / 'apt.conf'
    for name in ['base.tsv', 'selected-expected.tsv', 'archive-fields-expected.tsv']:
        files[name] = root / name
    for i, item in enumerate(inventory):
        path = root / f'debs/{i:03}.deb'
        if (path.is_symlink() or path.stat().st_size != item['size']
                or hashlib.sha256(path.read_bytes()).hexdigest() != item['sha256']):
            raise ValueError('cache_identity')
        files[f'debs/{i:03}.deb'] = path
    mapping = work / 'cache-map.tsv'
    mapping.write_bytes(cache_map(inventory))
    files['cache-map.tsv'] = mapping
    if (sum(p.stat().st_size for p in files.values()) > 160 * 1024**2
            or max(p.stat().st_size for p in files.values()) > STAGING_FILE_LIMIT):
        raise ValueError('input_limit')
    checksums = ''.join(hashlib.sha256(p.read_bytes()).hexdigest() + '  ' + name + '\n' for name,p in sorted(files.items())).encode()
    target = work / 'input.tar'
    with tarfile.open(target, 'w:', format=tarfile.USTAR_FORMAT) as archive:
        for name, path in sorted(files.items()):
            member=tarfile.TarInfo(name);member.mode=0o444;member.size=path.stat().st_size
            with path.open('rb') as stream: archive.addfile(member,stream)
        member=tarfile.TarInfo('SHA256SUMS');member.size=len(checksums);member.mode=0o444
        archive.addfile(member,io.BytesIO(checksums))
    return target


def docker_command(name, script):
    command=['docker','run','--name',name,'--pull=never','-i','--platform','linux/amd64',
             '--user','0:0','--network','none','--pids-limit','256','--memory','2g','--memory-swap','2g',
             '--ulimit',f'fsize={INSTALL_FILE_LIMIT}:{INSTALL_FILE_LIMIT}',
             '--cpus','2','--cap-drop','ALL','--security-opt','no-new-privileges:true',
             '--security-opt','apparmor=docker-default',
             '--tmpfs','/tmp:rw,nosuid,nodev,noexec,size=805306368,mode=1777',
             '--tmpfs','/run:rw,nosuid,nodev,noexec,size=67108864,mode=755']
    for cap in CAPS:command+=['--cap-add',cap]
    return command+['--entrypoint','/bin/sh','sha256:'+CONFIG,'-ec',script]


EVIDENCE_ROOT = '/var/lib/offline-install-evidence/'
PHASES = frozenset({'host_preparation', 'launch', 'preflight', 'extraction', 'checksum', 'base_check', 'native_names', 'cache_setup', 'resolution', 'simulation', 'comparison', 'policy', 'install', 'state_capture', 'audit', 'complete'})
EXIT_FIELDS = ('container_exit_code', 'script_exit_code', 'install_exit_code', 'audit_exit_code', 'simulation_exit_code')


class DiagnosticFailure(ValueError):
    def __init__(self, classification, observation):
        super().__init__(classification)
        self.observation = dict(observation)


def parse_exit(value):
    if value == b'-':
        return None
    if not value or len(value) > 3 or any(c not in b'0123456789' for c in value):
        raise ValueError('invalid_phase_status')
    number = int(value)
    if number > 255 or str(number).encode() != value:
        raise ValueError('invalid_phase_status')
    return number


def parse_status(data):
    if len(data) > 128 or not data.endswith(b'\n'):
        raise ValueError('invalid_phase_status')
    fields = data[:-1].split(b'\t')
    if len(fields) != 5:
        raise ValueError('invalid_phase_status')
    phase = fields[0].decode('ascii')
    if phase not in PHASES - {'host_preparation', 'launch'}:
        raise ValueError('invalid_phase_status')
    return dict(zip(('phase', 'script_exit_code', 'install_exit_code', 'audit_exit_code', 'simulation_exit_code'),
                    (phase, *(parse_exit(v) for v in fields[1:]))))


def fixed_classification(error):
    if isinstance(error, ValueError) and len(error.args) == 1 and isinstance(error.args[0], str) and error.args[0] in CLASSIFICATIONS:
        return error.args[0]
    return 'internal_failure'


def run_container(root, work, input_path, execute=bounded):
    name = 'offline-install-' + uuid.uuid4().hex
    observed = {'phase': 'launch', **dict.fromkeys(EXIT_FIELDS), 'simulation_error_category': 'none'}
    failure = None
    result = None
    def capture(filename, limit):
        status, data = execute(['docker', 'cp', name + ':' + EVIDENCE_ROOT + filename, '-'],
                               seconds=15, limit=limit + 10240, disk=work)
        if status:
            raise ValueError('evidence_capture')
        return read_single_tar(data, filename, limit)
    try:
        code, log = execute(docker_command(name, (root/'install.sh').read_text()), input_path=input_path, disk=work)
        if type(code) is int and 0 <= code <= 255:
            observed['container_exit_code'] = code
        try:
            status = capture('status.tsv', 128)
        except ValueError as error:
            if error.args == ('evidence_capture',):
                if code in (125, 126, 127):
                    raise ValueError('launch_or_initialization_failed') from None
                raise ValueError('container_failed_without_status' if code else 'status_capture_failed') from None
            raise
        observed.update(parse_status(status))
        if observed['simulation_exit_code'] not in (None, 0):
            observed['simulation_error_category'] = classify_simulation_output(log)
            raise ValueError('simulation_failed')
        if observed['install_exit_code'] not in (None, 0):
            raise ValueError('install_failed')
        if observed['audit_exit_code'] not in (None, 0):
            raise ValueError('audit_failed')
        if code or observed['script_exit_code'] != 0:
            raise ValueError({'preflight':'preflight_failed', 'extraction':'extraction_failed',
                              'checksum':'checksum_failed', 'base_check':'base_check_failed',
                              'native_names':'native_names_failed', 'cache_setup':'cache_setup_failed',
                              'resolution':'resolution_failed', 'simulation':'simulation_failed',
                              'comparison':'comparison_failed', 'policy':'policy_failed', 'install':'install_failed',
                              'state_capture':'state_capture_failed', 'audit':'audit_failed'}.get(observed['phase'], 'execution_failed'))
        if observed['phase'] != 'complete' or any(observed[k] != 0 for k in EXIT_FIELDS):
            raise ValueError('invalid_phase_status')
        actual = capture('after.tsv', 4*1024**2)
        audit = capture('audit.txt', 4*1024**2)
        result = compare(json.loads((root/'expected.json').read_text()), actual.decode(), audit.decode(), 0)
    except Exception as error:
        failure = fixed_classification(error)
    finally:
        # Raw combined output is never copied into any retained artifact.
        log = None
        try:
            status, _ = execute(['docker', 'rm', '-f', name], seconds=15, limit=4096)
            if status:
                raise ValueError('cleanup_failed_requires_vm_teardown')
        except Exception:
            observed['prior_failure'] = failure or 'none'
            failure = 'cleanup_failed_requires_vm_teardown'
    if failure:
        raise DiagnosticFailure(failure, observed)
    return {**result, **observed}


def main(root,work):
    def interrupted(signum, frame):
        raise ValueError('supervisor_interrupted')
    signal.signal(signal.SIGTERM, interrupted)
    root,work=Path(root).resolve(),Path(work).resolve()
    work.mkdir(mode=0o700,exist_ok=False)
    if shutil.disk_usage(work).free<12*1024**3:raise ValueError('insufficient_disk')
    # No inherited auth/proxy variables reach docker or package code.
    code, info=bounded(['docker','info','--format','{{json .SecurityOptions}}'],seconds=15,limit=4096)
    if code or b'apparmor' not in info or b'seccomp' not in info:raise ValueError('security_profiles_unavailable')
    archive=work/'base-docker.tar'
    convert(root,archive)
    code,_=bounded(['docker','load'],input_path=archive,seconds=120,disk=work)
    if code:raise ValueError('base_load')
    code,data=bounded(['docker','image','inspect','sha256:'+CONFIG,'--format','{{.Id}} {{.Architecture}} {{.Os}}'],seconds=15,limit=4096)
    if code or data.strip()!=('sha256:'+CONFIG+' amd64 linux').encode():raise ValueError('loaded_identity')
    input_path=stage_input(root,work)
    return run_container(root,work,input_path)


# Fixed vocabulary only: never serialize exception messages or package text.
CLASSIFICATIONS = frozenset({
    'launch_or_initialization_failed', 'container_failed_without_status', 'status_capture_failed',
    'extraction_failed', 'checksum_failed', 'base_check_failed', 'resolution_failed',
    'native_names_failed', 'cache_setup_failed', 'archive_identity',
    'simulation_failed', 'comparison_failed', 'policy_failed', 'source_config',
    'invalid_phase_status', 'preflight_failed', 'install_failed', 'audit_failed', 'state_capture_failed',
    'time_limit', 'output_limit', 'disk_limit', 'evidence_archive',
    'evidence_capture', 'execution_failed', 'install_or_audit_failed',
    'duplicate_expected', 'invalid_status', 'duplicate_or_incomplete_status',
    'installed_state_differs', 'cleanup_failed_requires_vm_teardown',
    'supervisor_interrupted', 'insufficient_disk', 'security_profiles_unavailable',
    'base_load', 'loaded_identity', 'cache_set', 'cache_identity', 'input_limit',
})


def copy_observation(target, observed):
    # Never copy arbitrary keys/values, even from internal error objects.
    phase = observed.get('phase')
    if isinstance(phase, str) and phase in PHASES:
        target['phase'] = phase
    for field in EXIT_FIELDS:
        value = observed.get(field)
        if type(value) is int and 0 <= value <= 255:
            target[field] = value
    category = observed.get('simulation_error_category')
    if isinstance(category, str) and category in SIMULATION_CATEGORIES:
        target['simulation_error_category'] = category
    prior = observed.get('prior_failure')
    if isinstance(prior, str) and prior in CLASSIFICATIONS | {'internal_failure', 'none'}:
        target['prior_failure'] = prior


def report_run(root, work, export, operation=main):
    """Only this fresh directory is uploadable; work stays on the disposable VM.

    A free-space watchdog is NOT a hard quota; bursts can exhaust host disk.
    """
    export = Path(export)
    export.mkdir(mode=0o700, exist_ok=False)
    result = {'schema_version': 3, 'status': 'fail',
              'classification': 'internal_failure', 'installed_packages': 0,
              'phase': 'host_preparation', **dict.fromkeys(EXIT_FIELDS), 'prior_failure': 'none', 'simulation_error_category': 'none'}
    # Suppress Python diagnostics, including unexpected exceptions. Child output
    # is separately captured by bounded() and prepare.py, never inherited.
    with open(os.devnull, 'w') as sink, contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
        try:
            checked = operation(root, work)
            if checked.get('installed_packages') != 142 or checked.get('status') != 'pass':
                raise ValueError('installed_state_differs')
            copy_observation(result, checked)
            result.update(status='pass', classification='exact_state_verified', installed_packages=142)
        except Exception as error:
            result['classification'] = fixed_classification(error)
            if type(error) is DiagnosticFailure:
                copy_observation(result, error.observation)
    encoded = json.dumps(result, sort_keys=True) + '\n'
    assert len(encoded) < 512
    (export / 'result.json').write_text(encoded)
    return 0 if result['status'] == 'pass' else 1


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('root'); parser.add_argument('work'); parser.add_argument('export')
    args = parser.parse_args()
    try:
        code = report_run(args.root, args.work, args.export)
    except Exception:
        raise SystemExit('diagnostic_failed') from None
    raise SystemExit(code)
