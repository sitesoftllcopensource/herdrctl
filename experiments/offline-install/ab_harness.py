"""Proposed hosted simulation-only A/B; local tests must mock all native tools."""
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

from load_adapter import CONFIG, convert
from prepare import read_bundle, build_input

BUNDLE = 'be986faea6c0c38cfcef4ae35af24b1824b3b36f01ddd20095ba67b9fb669ce4'
CAPS = ['CHOWN', 'DAC_OVERRIDE', 'FOWNER', 'FSETID', 'SETGID', 'SETUID', 'SETFCAP', 'SYS_CHROOT']
LOG_LIMIT = 8 * 1024 * 1024
STAGING_FILE_LIMIT = 73379328
INSTALL_FILE_LIMIT = 208369664
APT_VERSION = '2.8.4ubuntu0.1'
SIMULATION_ERRORS = {
    b'E: Unable to correct problems, you have held broken packages.': 'dependencies',
    b'E: Packages need to be removed but remove is disabled.': 'removals_disallowed',
    b'E: There were unauthenticated packages and -y was used without --allow-unauthenticated': 'authentication',
    b'E: Unable to fetch some archives, maybe run apt-get update or try with --fix-missing?': 'archives_unavailable',
}
SIMULATION_CATEGORIES = frozenset(SIMULATION_ERRORS.values()) | {'none', 'unknown'}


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


def classify_simulation_output(data):
    if (not isinstance(data, bytes) or len(data) > LOG_LIMIT
            or any(c != 10 and not 32 <= c <= 126 for c in data)):
        return 'unknown'
    errors = [line for line in data.split(b'\n') if line.startswith(b'E:')]
    if not errors or any(line not in SIMULATION_ERRORS for line in errors):
        return 'unknown'
    categories = {SIMULATION_ERRORS[line] for line in errors}
    return next(iter(categories)) if len(categories) == 1 else 'unknown'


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


def parse_exit(value):
    if value == b'-':
        return None
    if not value or len(value) > 3 or any(c not in b'0123456789' for c in value):
        raise ValueError('invalid_phase_status')
    number = int(value)
    if number > 255 or str(number).encode() != value:
        raise ValueError('invalid_phase_status')
    return number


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


VARIANTS = ('empty', 'populated')
PHASES = frozenset({'preflight','extraction','validation','native_names','cache_setup','simulation','selection','complete'})
FAILURES = frozenset({'time_limit','output_limit','disk_limit','supervisor_interrupted',
    'insufficient_disk','security_profiles_unavailable','base_load','loaded_identity',
    'cache_set','cache_identity','input_limit','source_config','archive_identity',
    'invalid_phase_status','evidence_archive','evidence_capture','internal_failure',
    'cleanup_failed','skipped','simulation_failed','selection_failed','native_names_failed',
    'validation_failed','extraction_failed','preflight_failed','cache_setup_failed'})
EVIDENCE_ROOT = '/var/lib/offline-cache-evidence/'


def classify(error):
    if isinstance(error,ValueError) and len(error.args)==1 and isinstance(error.args[0],str) and error.args[0] in FAILURES:
        return error.args[0]
    return 'internal_failure'


def blank(variant):
    return {'schema_version':1,'variant':variant,'classification':'skipped',
        'apt_version_match':False,'archive_count':0,'archive_hash_match':False,
        'native_cache_names_match':False,'simulation_exit':None,
        'simulation_category':'none','exact_selection_match':None,'cleanup':'not_started'}


def parse_ab_status(data, variant):
    if not isinstance(data,bytes) or len(data)>128 or not data.endswith(b'\n'):
        raise ValueError('invalid_phase_status')
    fields=data[:-1].split(b'\t')
    if len(fields)!=9 or fields[0]!=variant.encode():raise ValueError('invalid_phase_status')
    phase=fields[1].decode('ascii')
    if phase not in PHASES:raise ValueError('invalid_phase_status')
    script_code=parse_exit(fields[2]);simulation=parse_exit(fields[7])
    if script_code is None or any(fields[i] not in (b'0',b'1') for i in (3,5,6)) or fields[4] not in (b'0',b'51') or fields[8] not in (b'-',b'0',b'1'):
        raise ValueError('invalid_phase_status')
    result={'apt_version_match':fields[3]==b'1','archive_count':int(fields[4]),
        'archive_hash_match':fields[5]==b'1','native_cache_names_match':fields[6]==b'1',
        'simulation_exit':simulation,'exact_selection_match':None if fields[8]==b'-' else fields[8]==b'1'}
    if phase in ('simulation','selection','complete') and not (result['apt_version_match'] and result['archive_count']==51 and result['archive_hash_match'] and result['native_cache_names_match']):
        raise ValueError('invalid_phase_status')
    if phase in ('selection','complete') and simulation!=0:raise ValueError('invalid_phase_status')
    if phase=='complete' and (script_code!=0 or result['exact_selection_match'] is not True):raise ValueError('invalid_phase_status')
    return phase,script_code,result


def run_variant(root, work, input_path, variant, execute=bounded):
    if variant not in VARIANTS:raise ValueError('invalid_phase_status')
    result=blank(variant);name='offline-cache-'+uuid.uuid4().hex
    try:
        # No install-capable script is read or imported by this diagnostic.
        script='variant='+variant+'\n'+(root/'ab_simulation.sh').read_text()
        code,raw=execute(docker_command(name,script),input_path=input_path,disk=work)
        cp,data=execute(['docker','cp',name+':'+EVIDENCE_ROOT+'status.tsv','-'],seconds=15,limit=128+10240,disk=work)
        if cp:raise ValueError('evidence_capture')
        phase,script_code,observed=parse_ab_status(read_single_tar(data,'status.tsv',128),variant)
        result.update(observed)
        if code!=script_code:raise ValueError('invalid_phase_status')
        if phase=='simulation' and result['simulation_exit'] not in (None,0):
            if script_code!=result['simulation_exit']:raise ValueError('invalid_phase_status')
            result['classification']='simulation_failed'
            result['simulation_category']=classify_simulation_output(raw)
        elif phase=='complete' and code==0:
            result['classification']='exact_selection_verified'
        else:
            result['classification']=phase+'_failed' if phase+'_failed' in FAILURES else 'invalid_phase_status'
    except Exception as error:
        result['classification']=classify(error)
    finally:
        raw=None
        try:
            code,_=execute(['docker','rm','-f',name],seconds=15,limit=4096)
            result['cleanup']='removed' if code==0 else 'failed'
        except Exception:
            result['cleanup']='failed'
        if result['cleanup']=='failed':result['classification']='cleanup_failed'
    return result


def prepare_host(root,work,execute=bounded):
    work.mkdir(mode=0o700,exist_ok=False)
    if shutil.disk_usage(work).free<12*1024**3:raise ValueError('insufficient_disk')
    code,info=execute(['docker','info','--format','{{json .SecurityOptions}}'],seconds=15,limit=4096)
    if code or b'apparmor' not in info or b'seccomp' not in info:raise ValueError('security_profiles_unavailable')
    archive=work/'base-docker.tar';convert(root,archive)
    code,_=execute(['docker','load'],input_path=archive,seconds=120,disk=work)
    if code:raise ValueError('base_load')
    code,data=execute(['docker','image','inspect','sha256:'+CONFIG,'--format','{{.Id}} {{.Architecture}} {{.Os}}'],seconds=15,limit=4096)
    if code or data.strip()!=('sha256:'+CONFIG+' amd64 linux').encode():raise ValueError('loaded_identity')
    return stage_input(root,work)


def save_report(export, result):
    # Revalidate all fields: even internal mock/exception values are untrusted.
    safe=blank(result.get('variant') if result.get('variant') in VARIANTS else 'empty')
    classification=result.get('classification')
    if isinstance(classification,str) and classification in FAILURES | {'exact_selection_verified'}:safe['classification']=classification
    for key in ('apt_version_match','archive_hash_match','native_cache_names_match'):
        if type(result.get(key)) is bool:safe[key]=result[key]
    if type(result.get('archive_count')) is int and result['archive_count'] in (0,51):safe['archive_count']=result['archive_count']
    if type(result.get('simulation_exit')) is int and 0<=result['simulation_exit']<=255:safe['simulation_exit']=result['simulation_exit']
    if type(result.get('exact_selection_match')) is bool:safe['exact_selection_match']=result['exact_selection_match']
    if isinstance(result.get('simulation_category'),str) and result['simulation_category'] in SIMULATION_CATEGORIES:safe['simulation_category']=result['simulation_category']
    if isinstance(result.get('cleanup'),str) and result['cleanup'] in ('not_started','removed','failed'):safe['cleanup']=result['cleanup']
    encoded=json.dumps(safe,sort_keys=True)+'\n'
    assert len(encoded)<512
    (export/(safe['variant']+'.json')).write_text(encoded)


def report_run(root,work,export,prepare=prepare_host,run=run_variant):
    root,work,export=Path(root),Path(work),Path(export)
    export.mkdir(mode=0o700,exist_ok=False)
    results={v:blank(v) for v in VARIANTS}
    for result in results.values():save_report(export,result)
    def interrupted(signum,frame):raise ValueError('supervisor_interrupted')
    signal.signal(signal.SIGTERM,interrupted)
    with open(os.devnull,'w') as sink,contextlib.redirect_stdout(sink),contextlib.redirect_stderr(sink):
        try:
            input_path=prepare(root,work)
            for variant in VARIANTS:
                results[variant]=run(root,work,input_path,variant)
                save_report(export,results[variant])
                if results[variant]['classification'] not in ('simulation_failed','exact_selection_verified') or results[variant]['cleanup']!='removed':break
        except Exception as error:
            # Preserve already completed variant reports on later interruption.
            for variant in VARIANTS:
                if results[variant]['classification']=='skipped':
                    results[variant]['classification']=classify(error)
                    save_report(export,results[variant])
                    break
    return 0 if all(r['classification'] in ('simulation_failed','exact_selection_verified') and r['cleanup']=='removed' for r in results.values()) else 1


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('root');parser.add_argument('work');parser.add_argument('export');args=parser.parse_args()
    try:code=report_run(args.root,args.work,args.export)
    except Exception:raise SystemExit('diagnostic_failed') from None
    raise SystemExit(code)
