#!/usr/bin/env python3
"""One credential-free engine-default native probe; no service/deployment claim.

Private output and observed subprocess waits are bounded. Kernel/daemon effects,
BuildKit storage and hosted-VM destruction are NOT bounded by this program.
"""
import argparse
from dataclasses import dataclass
import json
import inspect
import os
from pathlib import Path
import re
import selectors
import signal
import subprocess
import time
import tempfile
import uuid

DOCKER = '/usr/bin/docker'
MAX_OUTPUT = 4 * 1024 * 1024
MAX_TOTAL = 16 * 1024 * 1024
MAX_JSON = 65536
IMAGE = re.compile(r'sha256:[0-9a-f]{64}\Z')
CID = re.compile(r'[0-9a-f]{64}\Z')
SHA = re.compile(r'[0-9a-f]{64}\Z')
TMPFS = {'/tmp': 'rw,nosuid,nodev,size=268435456,mode=1777',
         '/workspace': 'rw,nosuid,nodev,size=16777216,uid=10001,gid=10001',
         '/private': 'rw,nosuid,nodev,size=16777216,uid=10001,gid=10001'}
SECURITY = ['no-new-privileges:true', 'apparmor=docker-default']


class Unknown(RuntimeError):
    pass


@dataclass(frozen=True)
class Result:
    code: int
    output: bytes
    absent: bool
    classification: str = 'complete'


def strict_json(raw):
    if len(raw) > MAX_JSON:
        raise Unknown('json cap')
    def pairs(items):
        value = {}
        for key, item in items:
            if key in value:
                raise Unknown('duplicate key')
            value[key] = item
        return value
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(Unknown('constant')))


class Commands:
    """Fixed local Docker endpoint; private capped logs; no inherited environment.

    The same owned Popen handle supplies exit evidence. Group absence is a scoped
    observation, not containment of escaped descendants or daemon-side effects.
    """
    def __init__(self, root, private, clock=time.monotonic, *, popen=subprocess.Popen,
                 selector_factory=selectors.DefaultSelector, read=os.read,
                 set_blocking=os.set_blocking, killpg=os.killpg):
        self.root, self.private, self.clock = Path(root), Path(private), clock
        self.popen, self.selector_factory, self.read = popen, selector_factory, read
        self.set_blocking, self.killpg = set_blocking, killpg
        self.total = self.sequence = 0
        self.broken = False
        self.env = {'PATH': '/usr/bin:/bin', 'LANG': 'C', 'LC_ALL': 'C',
                    'HOME': str(self.private), 'DOCKER_CONFIG': str(self.private / 'docker')}
        self.prefix = [DOCKER, '--config', str(self.private / 'docker'),
                       '--host', 'unix:///var/run/docker.sock']

    def absent(self, child):
        try:
            self.killpg(child.pid, 0)
        except ProcessLookupError:
            return True
        except OSError:
            return False
        return False

    def run(self, args, deadline, *, stdin=None):
        if self.broken or self.clock() >= deadline - 5:
            raise Unknown('no command/termination allowance')
        self.sequence += 1
        output = bytearray()
        child = None
        state = 'launch_unknown'
        code = 126
        absent = False
        # This cap includes termination+reap, not an extra budget after deadline.
        work_end = deadline - 5
        try:
            with (self.private / f'command-{self.sequence:03d}.raw').open('xb') as log:
                if self.clock() >= work_end:
                    raise Unknown('log initialization consumed launch allowance')
                child = self.popen(self.prefix + list(args), cwd=str(self.root),
                    env=dict(self.env), stdin=stdin if stdin is not None else subprocess.DEVNULL,
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    close_fds=True, start_new_session=True)
                self.set_blocking(child.stdout.fileno(), False)
                with self.selector_factory() as selector:
                    selector.register(child.stdout, selectors.EVENT_READ)
                    while True:
                        if self.clock() >= work_end:
                            state = 'timeout'
                            break
                        status = child.poll()
                        if not selector.get_map() and status is not None:
                            code, state = status, 'complete'
                            break
                        for key, _ in selector.select(min(0.05, work_end - self.clock())):
                            if self.clock() >= work_end:
                                state = 'timeout'
                                break
                            try:
                                data = self.read(key.fileobj.fileno(), 8192)
                            except BlockingIOError:
                                continue
                            if self.clock() >= work_end:
                                state = 'timeout'
                                break
                            if not data:
                                selector.unregister(key.fileobj)
                                continue
                            if len(output) + len(data) > MAX_OUTPUT or self.total + len(data) > MAX_TOTAL:
                                state = 'output_limit'
                                break
                            self.total += len(data)
                            output.extend(data)
                            log.write(data)
                        if state in ('timeout', 'output_limit'):
                            break
                log.flush()
                if self.clock() >= work_end and state == 'complete':
                    state = 'timeout'
        except Exception:
            state = 'io_unknown'
        finally:
            if child is not None:
                try:
                    # Never signal after poll has reaped the leader. A retained pipe
                    # or surviving group then remains UNKNOWN, not guessed ownership.
                    if child.poll() is None and self.clock() < deadline:
                        self.killpg(child.pid, signal.SIGKILL)
                    if self.clock() < deadline:
                        code = child.wait(timeout=deadline - self.clock())
                        absent = self.clock() < deadline and self.absent(child)
                    child.stdout.close()
                except Exception:
                    absent = False
            if state != 'complete' or not absent or self.clock() >= deadline:
                self.broken = True
        return Result(code, bytes(output), absent,
                      state if state != 'complete' or absent else 'group_unknown')


class Evidence:
    def __init__(self, directory):
        self.directory = Path(directory)

    def write(self, name, value):
        raw = json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()+b'\n'
        if name not in ('initial.json', 'final.json', 'ownership.json') or len(raw) > MAX_JSON:
            raise Unknown('evidence shape')
        path = self.directory / name
        with path.open('xb') as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        if path.read_bytes() != raw:
            raise Unknown('evidence readback')


def context(source, run_id, attempt, token):
    if (not SHA.fullmatch(source) or not re.fullmatch('[1-9][0-9]{0,19}', run_id)
            or not re.fullmatch('[1-9][0-9]{0,5}', attempt)
            or not re.fullmatch('[0-9a-f]{32}', token)):
        raise ValueError('run context')
    return dict(source=source, run_id=run_id, run_attempt=attempt, token=token)


def initial(ctx):
    return dict(schema=3, **ctx, policy='engine-default', image_id=None, native_error='NOT_RUN',
                phases=empty_detail(), detail_status='NOT_RUN', sandbox_invocation='NOT_REACHED',
                build='NOT_RUN', native='NOT_RUN', container_absence='NOT_RUN',
                command_groups='UNKNOWN', stage='initial', internal_result='NONPASS',
                external_run_observation='REQUIRED', classification='incomplete')


def create_args(image, token):
    args = ['create', '-i', '--label', 'herdr.native.run='+token,
            '--user', '10001:10001', '--read-only', '--cap-drop', 'ALL',
            '--security-opt', SECURITY[0], '--security-opt', SECURITY[1],
            '--network', 'none', '--log-driver', 'none', '--pids-limit', '256', '--memory', '1g', '--cpus', '2']
    for path, options in TMPFS.items():
        args.extend(['--tmpfs', path+':'+options])
    return args + ['--entrypoint', '/bin/sh', image, '-ec',
                   'mkdir -p /private/home /private/codex; exec python3 -']


def owned(value, cid, image, token, *, check_policy=False):
    if type(value) is not list or len(value) != 1 or type(value[0]) is not dict:
        raise Unknown('container inspect shape')
    obj = value[0]
    if (obj.get('Id') != cid or obj.get('Image') != image
            or obj.get('Config', {}).get('Labels', {}).get('herdr.native.run') != token):
        raise Unknown('container ownership')
    if check_policy:
        host = obj.get('HostConfig', {})
        if (obj['Config'].get('User') != '10001:10001'
                or host.get('NetworkMode') != 'none' or host.get('ReadonlyRootfs') is not True
                or host.get('Privileged') is not False or host.get('CapDrop') != ['ALL']
                or host.get('CapAdd') not in (None, []) or host.get('Binds') not in (None, [])
                or host.get('Devices') not in (None, []) or host.get('DeviceRequests') not in (None, [])
                or host.get('PidMode') not in (None, '')
                or host.get('IpcMode') not in (None, '', 'private')
                or sorted(host.get('SecurityOpt', [])) != sorted(SECURITY)
                or host.get('LogConfig', {}).get('Type') != 'none'
                or host.get('Tmpfs') != TMPFS or host.get('Memory') != 1073741824
                or host.get('NanoCpus') != 2000000000 or host.get('PidsLimit') != 256
                or obj.get('Mounts') not in (None, [])):
            raise Unknown('runtime policy mismatch')
    return obj


def policy_guard(status, label):
    fields = dict(line.split(':', 1) for line in status.splitlines() if ':' in line)
    if (fields.get('CapEff', '').strip() != '0000000000000000'
            or fields.get('NoNewPrivs', '').strip() != '1'
            or fields.get('Seccomp', '').strip() != '2'
            or label.strip() != 'docker-default (enforce)'):
        raise RuntimeError('effective default policy mismatch')


PHASES = ('POLICY_GUARD', 'PRECONDITIONS', 'HELPER_STARTUP', 'CLI_HELP',
          'WATCH_SETUP', 'NATIVE_COMMAND', 'HELPER_OBSERVATION', 'MARKER_VALIDATION')
OUTCOMES = ('NOT_RUN', 'STARTED', 'PASS', 'NONZERO', 'TIMEOUT', 'OS_ERROR', 'FAIL', 'UNKNOWN')
DETAIL_CAP = 1024
NATIVE_ERRORS = ('NOT_RUN', 'UNKNOWN', 'EMPTY', 'UNRECOGNIZED', 'NAMESPACE_DENIED',
                 'NAMESPACE_UNSUPPORTED', 'NAMESPACE_LIMIT', 'CAP_EXCEEDED', 'TIMEOUT', 'OS_ERROR')


def empty_detail():
    return {phase: dict(outcome='NOT_RUN', exit_code=None) for phase in PHASES}


def validate_detail(detail):
    if type(detail) is not dict or set(detail) != set(PHASES):
        raise ValueError('phase fields')
    for value in detail.values():
        if (type(value) is not dict or set(value) != {'outcome', 'exit_code'}
                or value['outcome'] not in OUTCOMES or value['outcome'] == 'STARTED'
                or (value['exit_code'] is not None and
                    (type(value['exit_code']) is not int or not -255 <= value['exit_code'] <= 255))
                or (value['exit_code'] is not None and value['outcome'] not in ('PASS', 'NONZERO'))
                or (value['outcome'] == 'PASS' and value['exit_code'] not in (None, 0))
                or (value['outcome'] == 'NONZERO' and value['exit_code'] in (None, 0))):
            raise ValueError('phase outcome')
    return detail


def invocation_outcome(detail):
    outcome = detail['NATIVE_COMMAND']['outcome']
    return {'NOT_RUN': 'NOT_REACHED', 'PASS': 'RETURNED_ZERO',
            'NONZERO': 'RETURNED_NONZERO', 'OS_ERROR': 'OS_ERROR',
            'TIMEOUT': 'TIMEOUT'}.get(outcome, 'UNKNOWN')


def validate_native_error(detail, error):
    outcome = detail['NATIVE_COMMAND']['outcome']
    allowed = {'NOT_RUN': ('NOT_RUN',), 'TIMEOUT': ('TIMEOUT',),
               'OS_ERROR': ('OS_ERROR',), 'UNKNOWN': ('UNKNOWN', 'CAP_EXCEEDED'),
               'FAIL': ('UNKNOWN',)}.get(outcome,
                   ('EMPTY', 'UNRECOGNIZED', 'NAMESPACE_DENIED', 'NAMESPACE_UNSUPPORTED', 'NAMESPACE_LIMIT'))
    if error not in allowed:
        raise ValueError('native stderr status')


def classified_probe(checker, ctx, guard):
    # Only the fixed envelope reaches attach stdout. Child output is discarded by
    # the checker's optional observer mode; ordinary callers retain their behavior.
    import contextlib
    detail = empty_detail()
    active = 'POLICY_GUARD'
    native_error = 'NOT_RUN'
    def observe_error(value):
        nonlocal native_error
        if value not in NATIVE_ERRORS:
            raise ValueError('native stderr enum')
        native_error = value
    def observe(phase, outcome, code=None):
        nonlocal active, native_error
        if phase not in detail or outcome not in OUTCOMES:
            raise ValueError('phase')
        active = phase
        if phase == 'NATIVE_COMMAND' and outcome == 'STARTED':
            native_error = 'UNKNOWN'
        detail[phase] = dict(outcome=outcome, exit_code=code)
    code = 1
    with open('/dev/null', 'w') as sink, contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
        try:
            observe('POLICY_GUARD', 'STARTED')
            guard()
            observe('POLICY_GUARD', 'PASS')
            namespace = {'__name__': 'native_classified_checker'}
            exec(compile(checker, '<native-checker>', 'exec'), namespace)
            namespace['main'](observe=observe, observe_error=observe_error)
            code = 0
        except BaseException as error:
            # Preserve already recorded NONZERO/TIMEOUT and all earlier phases.
            if detail[active]['outcome'] == 'STARTED':
                detail[active] = dict(outcome='OS_ERROR' if isinstance(error, OSError) else 'FAIL', exit_code=None)
    for phase in detail:
        if detail[phase]['outcome'] == 'STARTED':
            detail[phase] = dict(outcome='UNKNOWN', exit_code=None)
    envelope = dict(schema=2, **ctx, phases=validate_detail(detail), native_error=native_error)
    raw = json.dumps(envelope, sort_keys=True, separators=(',', ':'))
    if len(raw.encode()) > DETAIL_CAP:
        return 1
    print(raw, flush=True)
    return code


def probe_source(checker, ctx):
    if len(checker) > MAX_JSON:
        raise ValueError('checker size')
    prefix = ('from pathlib import Path\nimport json\n' +
              'PHASES = ' + repr(PHASES) + '\nOUTCOMES = ' + repr(OUTCOMES) +
              '\nDETAIL_CAP = ' + repr(DETAIL_CAP) + '\n' +
              'NATIVE_ERRORS = ' + repr(NATIVE_ERRORS) + '\n' +
              ''.join(inspect.getsource(f) for f in
                      (empty_detail, validate_detail, policy_guard, classified_probe)) +
              "\ndef guard():\n    policy_guard(Path('/proc/self/status').read_text(), "
              "Path('/proc/self/attr/current').read_text())\n" +
              'raise SystemExit(classified_probe(' + repr(checker) + ', ' + repr(ctx) + ', guard))\n')
    return prefix.encode()


def parse_detail(raw, ctx):
    if len(raw) > DETAIL_CAP:
        raise ValueError('detail cap')
    value = strict_json(raw)
    if (type(value) is not dict or set(value) != {'schema', *ctx, 'phases', 'native_error'}
            or type(value['schema']) is not int or value['schema'] != 2
            or value['native_error'] not in NATIVE_ERRORS
            or any(value[k] != v for k, v in ctx.items())):
        raise ValueError('detail context')
    validate_detail(value['phases'])
    validate_native_error(value['phases'], value['native_error'])
    return value


class Diagnostic:
    def __init__(self, commands, evidence, ctx, clock=time.monotonic):
        self.commands, self.evidence, self.ctx, self.clock = commands, evidence, ctx, clock
        self.started = clock()
        self.report = initial(ctx)
        self.quarantined = False

    def call(self, args, deadline, *, stdin=None, allow_failure=False):
        caps = {'buildx':600, 'image':15, 'create':20, 'inspect':15,
                'start':100, 'rm':20, 'ps':15}
        deadline = min(deadline, self.clock() + caps[args[0]])
        if self.quarantined or self.clock() >= deadline:
            raise Unknown('operation closed')
        self.report['command_groups'] = 'UNKNOWN'
        result = self.commands.run(args, deadline, stdin=stdin)
        if (result.classification != 'complete' or result.absent is not True
                or self.clock() >= deadline):
            self.quarantined = True
            raise Unknown('command observation unknown')
        self.report['command_groups'] = 'PASS'
        if result.code != 0 and not allow_failure:
            raise Unknown('command failed')
        return result

    def execute(self, checker):
        try:
            self.evidence.write('initial.json', self.report)
            # All deadlines originate before the first persistence/build operation.
            self.report['stage'] = 'build'
            tag = 'herdr-native:'+self.ctx['token']
            build_end = self.started + 600
            built = self.call(['buildx', 'build', '--builder', 'default', '--platform', 'linux/amd64',
                '--progress', 'plain', '-f', 'container/Dockerfile', '--label',
                'herdr.native.source='+self.ctx['source'], '-t', tag, '--load', '.'],
                build_end, allow_failure=True)
            if built.code != 0:
                self.report['build'] = 'FAIL'
                raise Unknown('build failed')
            # Tag is consulted once to get the build output; runtime NEVER uses it.
            observed = strict_json(self.call(['image', 'inspect', tag], self.started+615).output)
            if type(observed) is not list or len(observed) != 1:
                raise Unknown('image shape')
            image = observed[0]
            image_id = image.get('Id')
            if (not isinstance(image_id, str) or not IMAGE.fullmatch(image_id)
                    or image.get('Architecture') != 'amd64' or image.get('Os') != 'linux'
                    or image.get('Config', {}).get('User') != '10001:10001'
                    or image.get('Config', {}).get('Volumes') not in (None, {})
                    or image.get('Config', {}).get('Labels', {}).get('herdr.native.source') != self.ctx['source']):
                raise Unknown('image binding')
            self.report.update(build='PASS', image_id=image_id, stage='create')
            self.report['container_absence'] = 'UNKNOWN'  # before create; no CID is never NOT_CREATED
            created = self.call(create_args(image_id, self.ctx['token']), self.started+635)
            cid = created.output.decode('ascii').strip()
            if not CID.fullmatch(cid):
                self.quarantined = True
                raise Unknown('CID missing')
            self.evidence.write('ownership.json', dict(schema=1, **self.ctx, image_id=image_id, cid=cid))
            obj = strict_json(self.call(['inspect', cid], self.started+650).output)
            owned(obj, cid, image_id, self.ctx['token'], check_policy=True)
            self.report['stage'] = 'native'
            self.report['detail_status'] = 'INVALID'
            self.report['phases'] = {phase: dict(outcome='UNKNOWN', exit_code=None) for phase in PHASES}
            self.report['sandbox_invocation'] = 'UNKNOWN'
            self.report['native_error'] = 'UNKNOWN'
            ran = self.call(['start', '--attach', '--interactive', cid], self.started+750,
                            stdin=checker, allow_failure=True)
            obj = owned(strict_json(self.call(['inspect', cid], self.started+765).output),
                        cid, image_id, self.ctx['token'], check_policy=True)
            state = obj.get('State', {})
            if state.get('Running') is not False or type(state.get('ExitCode')) is not int:
                raise Unknown('container exit unknown')
            self.report['native'] = 'PASS' if ran.code == state['ExitCode'] == 0 else 'FAIL'
            try:
                detail = parse_detail(ran.output, self.ctx)
                self.report['phases'] = detail['phases']
                self.report['native_error'] = detail['native_error']
                self.report['detail_status'] = 'VALID'
                self.report['sandbox_invocation'] = invocation_outcome(self.report['phases'])
            except Exception:
                self.report['detail_status'] = 'INVALID'
                self.report['sandbox_invocation'] = 'UNKNOWN'
                self.report['native_error'] = 'UNKNOWN'
            if ran.code != state['ExitCode']:
                self.report['detail_status'] = 'EXIT_STATUS_MISMATCH'
                self.report['sandbox_invocation'] = 'UNKNOWN'
                self.report['native_error'] = 'UNKNOWN'
            if self.report['detail_status'] != 'VALID' or (self.report['native'] == 'PASS' and
                    any(v['outcome'] != 'PASS' for v in self.report['phases'].values())):
                self.report['native'] = 'FAIL'
            self.report['stage'] = 'cleanup'
            # Same exact ID+label+image was freshly observed immediately above.
            self.call(['rm', cid], self.started+785)
            remaining = self.call(['ps', '-a', '--no-trunc', '--format', '{{.ID}}'], self.started+800)
            ids = remaining.output.decode('ascii').splitlines()
            if any(not CID.fullmatch(item) for item in ids) or cid in ids:
                raise Unknown('container absence unknown')
            self.report.update(container_absence='PASS', stage='complete', classification='complete')
            if self.report['native'] == 'PASS':
                self.report['internal_result'] = 'PASS'
        except Exception:
            self.report['classification'] = 'unknown' if self.quarantined else 'failed'
            # No retry, guessed CID, broad deletion, image prune or second cleanup.
        try:
            if self.clock() >= self.started+805:
                return 1
            self.evidence.write('final.json', self.report)
            if self.clock() >= self.started+805:
                return 1
        except Exception:
            return 1  # immutable initial remains; no fallback overwrite
        return 0 if self.report['internal_result'] == 'PASS' else 1


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', required=True)
    parser.add_argument('--run-id', required=True)
    parser.add_argument('--attempt', required=True)
    parser.add_argument('--private', required=True)
    parser.add_argument('--reports', required=True)
    args = parser.parse_args()
    os.umask(0o077)
    ctx = context(args.source, args.run_id, args.attempt, uuid.uuid4().hex)
    root = Path(__file__).resolve().parents[2]
    private, reports = Path(args.private), Path(args.reports)
    # Exclusive directories; no reusing a stale attempt's state/config/output.
    private.mkdir(mode=0o700)
    (private/'docker').mkdir(mode=0o700)
    reports.mkdir(mode=0o700)
    commands = Commands(root, private)
    diagnostic = Diagnostic(commands, Evidence(reports), ctx)
    with (root/'scripts/check-native-sandbox.py').open('rb') as source:
        payload = probe_source(source.read(MAX_JSON+1), ctx)
    with tempfile.TemporaryFile(dir=private) as checker:
        checker.write(payload)
        checker.seek(0)
        return diagnostic.execute(checker)


if __name__ == '__main__':
    raise SystemExit(main())
