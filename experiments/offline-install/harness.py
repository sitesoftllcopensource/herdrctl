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


def stage_input(root, work):
    prepared = work / 'prepared'; prepared.mkdir()
    build_input(read_bundle(root / 'metadata.tar', BUNDLE), prepared)
    inventory = json.loads((root / 'inventory.json').read_text())['archives']
    expected = {f'debs/{i:03}.deb' for i in range(51)}
    if {str(p.relative_to(root)) for p in (root / 'debs').iterdir()} != expected:
        raise ValueError('cache_set')
    files = {str(p.relative_to(prepared / 'payload')): p for p in (prepared / 'payload').rglob('*') if p.is_file()}
    files.pop('SHA256SUMS')
    files['apt.conf'] = root / 'apt.conf'
    for name in ['base.tsv', 'selected-expected.tsv', 'archive-fields-expected.tsv']:
        files[name] = root / name
    for i, item in enumerate(inventory):
        path = root / f'debs/{i:03}.deb'
        if (path.is_symlink() or path.stat().st_size != item['size']
                or hashlib.sha256(path.read_bytes()).hexdigest() != item['sha256']):
            raise ValueError('cache_identity')
        files[f'debs/{i:03}.deb'] = path
    if sum(p.stat().st_size for p in files.values()) > 160 * 1024**2:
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
             '--cpus','2','--cap-drop','ALL','--security-opt','no-new-privileges:true',
             '--security-opt','apparmor=docker-default',
             '--tmpfs','/tmp:rw,nosuid,nodev,noexec,size=805306368,mode=1777',
             '--tmpfs','/run:rw,nosuid,nodev,noexec,size=67108864,mode=755']
    for cap in CAPS:command+=['--cap-add',cap]
    return command+['--entrypoint','/bin/sh','sha256:'+CONFIG,'-ec',script]


def run_container(root, work, input_path, execute=bounded):
    name='offline-install-'+uuid.uuid4().hex
    try:
        code, log=execute(docker_command(name,(root/'install.sh').read_text()),input_path=input_path,disk=work)
        # Raw output stays in VM memory only; never part of exported evidence.
        del log
        evidence={}
        for filename,limit in [('after.tsv',4*1024**2),('audit.txt',4*1024**2),
                               ('install-exit.txt',32),('audit-exit.txt',32)]:
            status, data=execute(['docker','cp',name+':/tmp/input/'+filename,'-'],seconds=15,limit=limit+10240,disk=work)
            if status:raise ValueError('evidence_capture')
            evidence[filename]=read_single_tar(data,filename,limit)
        if code or evidence['audit-exit.txt'].strip()!=b'0':raise ValueError('execution_failed')
        result=compare(json.loads((root/'expected.json').read_text()),evidence['after.tsv'].decode(),
                       evidence['audit.txt'].decode(),0 if evidence['install-exit.txt'].strip()==b'0' else 1)
        return result
    finally:
        status,_=execute(['docker','rm','-f',name],seconds=15,limit=4096)
        if status:raise ValueError('cleanup_failed_requires_vm_teardown')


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
    'time_limit', 'output_limit', 'disk_limit', 'evidence_archive',
    'evidence_capture', 'execution_failed', 'install_or_audit_failed',
    'duplicate_expected', 'invalid_status', 'duplicate_or_incomplete_status',
    'installed_state_differs', 'cleanup_failed_requires_vm_teardown',
    'supervisor_interrupted', 'insufficient_disk', 'security_profiles_unavailable',
    'base_load', 'loaded_identity', 'cache_set', 'cache_identity', 'input_limit',
})


def report_run(root, work, export, operation=main):
    """Only this fresh directory is uploadable; work stays on the disposable VM.

    A free-space watchdog is NOT a hard quota; bursts can exhaust host disk.
    """
    export = Path(export)
    export.mkdir(mode=0o700, exist_ok=False)
    result = {'schema_version': 1, 'status': 'fail',
              'classification': 'internal_failure', 'installed_packages': 0}
    # Suppress Python diagnostics, including unexpected exceptions. Child output
    # is separately captured by bounded() and prepare.py, never inherited.
    with open(os.devnull, 'w') as sink, contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
        try:
            checked = operation(root, work)
            if checked != {'installed_packages': 142, 'status': 'pass'}:
                raise ValueError('installed_state_differs')
            result.update(status='pass', classification='exact_state_verified', installed_packages=142)
        except Exception as error:
            if type(error) is ValueError and len(error.args) == 1 and isinstance(error.args[0], str) and error.args[0] in CLASSIFICATIONS:
                result['classification'] = error.args[0]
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
