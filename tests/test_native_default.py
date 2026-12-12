"""Native diagnostic source with synthetic Docker/process/file boundaries only."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import signal
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import contextlib
import io

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT/'experiments/native-default'
spec = importlib.util.spec_from_file_location('diagnostic', SOURCE/'diagnostic.py')
d = importlib.util.module_from_spec(spec)
sys.modules['diagnostic'] = d
spec.loader.exec_module(d)
spec = importlib.util.spec_from_file_location('native_export', SOURCE/'export.py')
e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e)
CTX = d.context('a'*64, '12345', '1', 'b'*32)
IMAGE = 'sha256:'+'c'*64
CID = 'd'*64

def phases():
    return {p: dict(outcome='PASS', exit_code=None) for p in d.PHASES}

def envelope(detail=None, ctx=CTX):
    detail = phases() if detail is None else detail
    error = {'NOT_RUN': 'NOT_RUN', 'TIMEOUT': 'TIMEOUT', 'OS_ERROR': 'OS_ERROR',
             'UNKNOWN': 'UNKNOWN', 'FAIL': 'UNKNOWN'}.get(detail['NATIVE_COMMAND']['outcome'], 'EMPTY')
    return json.dumps(dict(schema=2, **ctx, phases=detail,
                           native_error=error), separators=(',', ':')).encode()


class Clock:
    def __init__(self): self.now = 0
    def __call__(self): return self.now


def image():
    return dict(Id=IMAGE, Architecture='amd64', Os='linux',
                Config=dict(User='10001:10001', Labels={'herdr.native.source': CTX['source']}))


def container(exit_code=0):
    return dict(Id=CID, Image=IMAGE,
        Config=dict(User='10001:10001', Labels={'herdr.native.run': CTX['token']}),
        HostConfig=dict(NetworkMode='none', ReadonlyRootfs=True, Privileged=False,
            CapDrop=['ALL'], CapAdd=None, Binds=None, SecurityOpt=d.SECURITY,
            Tmpfs=d.TMPFS, LogConfig={'Type':'none'}, Memory=1073741824, NanoCpus=2000000000, PidsLimit=256),
        Mounts=[], State=dict(Running=False, ExitCode=exit_code))


class Store:
    def __init__(self): self.values = {}; self.fail = None
    def write(self, name, value):
        if name == self.fail: raise OSError('synthetic persistence failure')
        if name in self.values: raise FileExistsError(name)
        self.values[name] = copy.deepcopy(value)


class Docker:
    def __init__(self):
        self.calls = []; self.faults = {}; self.exit = 0
    def run(self, args, deadline, *, stdin=None):
        self.calls.append((list(args), deadline, stdin))
        op = args[0]
        if op in self.faults: return self.faults[op](args, deadline)
        if op == 'buildx': output = b'private build output'
        elif op == 'image': output = json.dumps([image()]).encode()
        elif op == 'create': output = (CID+'\n').encode()
        elif op == 'inspect': output = json.dumps([container(self.exit)]).encode()
        elif op == 'start': return d.Result(self.exit, envelope(), True)
        elif op in ('rm', 'ps'): output = b''
        else: raise AssertionError(op)
        return d.Result(0, output, True)


class DiagnosticTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock(); self.docker = Docker(); self.store = Store()
        self.owner = d.Diagnostic(self.docker, self.store, CTX, self.clock)
        self.stdin = object()
    def run_case(self): return self.owner.execute(self.stdin)
    def operations(self): return [args[0] for args, deadline, stdin in self.docker.calls]

    def test_connected_build_identity_native_cleanup_fixed_evidence(self):
        self.assertEqual(self.run_case(), 0)
        self.assertEqual(self.operations(), ['buildx','image','create','inspect','start','inspect','rm','ps'])
        self.assertEqual(self.store.values['initial.json'], d.initial(CTX))
        final = self.store.values['final.json']
        self.assertEqual(final['internal_result'], 'PASS')
        self.assertEqual(final['external_run_observation'], 'REQUIRED')
        self.assertEqual(final['image_id'], IMAGE)
        create = self.docker.calls[2][0]
        self.assertIn(IMAGE, create)
        self.assertNotIn('herdr-native:'+CTX['token'], create)
        self.assertIs(self.docker.calls[4][2], self.stdin)
        self.assertNotIn('private', json.dumps(final))
        self.assertEqual([x[1] for x in self.docker.calls], [600,15,20,15,100,15,20,15])

    def test_no_policy_expansion_or_host_mounts(self):
        args = d.create_args(IMAGE, CTX['token'])
        for forbidden in ('--privileged','--cap-add','--volume','-v','--mount','--publish','-p'):
            self.assertNotIn(forbidden, args)
        self.assertFalse(any('seccomp=' in x or 'unconfined' in x for x in args))
        self.assertEqual(args.count('--tmpfs'), 3)
        self.assertIn('apparmor=docker-default', args)
        self.assertIn('no-new-privileges:true', args)

    def test_effective_policy_guard_requires_all_original_restrictions(self):
        status='CapEff: 0000000000000000\nNoNewPrivs: 1\nSeccomp: 2\n'
        d.policy_guard(status,'docker-default (enforce)')
        for bad in (status.replace('Seccomp: 2','Seccomp: 0'),
                    status.replace('NoNewPrivs: 1','NoNewPrivs: 0'),
                    status.replace('0000000000000000','0000000000000001')):
            with self.assertRaises(RuntimeError):d.policy_guard(bad,'docker-default (enforce)')
        with self.assertRaises(RuntimeError):d.policy_guard(status,'unconfined')
        checker=b'print("existing checker fixture")\n'
        payload=d.probe_source(checker,CTX)
        self.assertIn(repr(checker).encode(),payload)
        self.assertIn(b"policy_guard(Path('/proc/self/status')",payload)
        with self.assertRaises(ValueError):d.probe_source(b'x'*(d.MAX_JSON+1),CTX)

    def test_native_failure_cannot_pass_but_known_owner_is_cleaned(self):
        self.docker.exit = 1
        self.assertEqual(self.run_case(), 1)
        final = self.store.values['final.json']
        self.assertEqual((final['native'],final['container_absence'],final['internal_result']), ('FAIL','PASS','NONPASS'))
        self.assertIn('rm', self.operations())

    def test_initial_persistence_failure_never_builds(self):
        self.store.fail = 'initial.json'
        self.assertEqual(self.run_case(), 1)
        self.assertEqual(self.docker.calls, [])

    def test_build_failure_skips_native_and_preserves_nonpass(self):
        self.docker.faults['buildx'] = lambda *a:d.Result(100,b'private apt error',True)
        self.assertEqual(self.run_case(), 1)
        self.assertEqual(self.operations(), ['buildx'])
        self.assertEqual(self.store.values['final.json']['native'], 'NOT_RUN')

    def test_wrong_image_revision_prevents_create(self):
        obj = image(); obj['Config']['Labels']['herdr.native.source']='e'*64
        self.docker.faults['image'] = lambda *a:d.Result(0,json.dumps([obj]).encode(),True)
        self.assertEqual(self.run_case(), 1)
        self.assertNotIn('create', self.operations())

    def test_no_cid_quarantines_without_inspect_remove_or_retry(self):
        for output in (b'', b'name', b'f'*64+b'\n'+b'e'*64):
            with self.subTest(output=output):
                self.setUp()
                self.docker.faults['create'] = lambda *a:d.Result(0,output,True)
                self.assertEqual(self.run_case(), 1)
                self.assertEqual(self.operations(), ['buildx','image','create'])
                self.assertEqual(self.store.values['final.json']['container_absence'], 'UNKNOWN')
                self.assertTrue(self.owner.quarantined)

    def test_unknown_or_late_command_blocks_every_following_resource_operation(self):
        for op in ('buildx','create','start','rm'):
            for classification, absent in [('timeout',True),('complete',False)]:
                with self.subTest(op=op,classification=classification,absent=absent):
                    self.setUp()
                    self.docker.faults[op] = lambda *a:d.Result(0,b'',absent,classification)
                    self.assertEqual(self.run_case(), 1)
                    self.assertEqual(self.operations()[-1], op)
                    self.assertEqual(self.store.values['final.json']['command_groups'], 'UNKNOWN')

    def test_fast_build_cannot_give_native_the_unused_build_budget(self):
        self.assertEqual(self.run_case(),0)
        start=[x for x in self.docker.calls if x[0][0]=='start'][0]
        self.assertEqual(start[1],100)
        self.assertLess(start[1],750)

    def test_late_result_never_becomes_success(self):
        def late(args,deadline):
            self.clock.now=deadline
            return d.Result(0,(CID+'\n').encode(),True)
        self.docker.faults['create']=late
        self.assertEqual(self.run_case(),1)
        self.assertEqual(self.operations()[-1],'create')

    def test_wrong_owned_id_label_image_or_policy_prevents_start_and_remove(self):
        for field in ('id','label','image','policy'):
            with self.subTest(field=field):
                self.setUp(); obj=container()
                if field=='id':obj['Id']='f'*64
                elif field=='label':obj['Config']['Labels']['herdr.native.run']='f'*32
                elif field=='image':obj['Image']='sha256:'+'f'*64
                else:obj['HostConfig']['Privileged']=True
                self.docker.faults['inspect']=lambda *a:d.Result(0,json.dumps([obj]).encode(),True)
                self.assertEqual(self.run_case(),1)
                self.assertNotIn('start',self.operations());self.assertNotIn('rm',self.operations())

    def test_ownership_persistence_failure_stops_before_start(self):
        self.store.fail='ownership.json'
        self.assertEqual(self.run_case(),1)
        self.assertEqual(self.operations()[-1],'create')

    def test_final_publication_failure_retains_immutable_initial(self):
        self.store.fail='final.json'
        self.assertEqual(self.run_case(),1)
        self.assertEqual(self.store.values['initial.json'],d.initial(CTX))
        self.assertNotIn('final.json',self.store.values)

    def test_remaining_container_or_malformed_list_never_passes(self):
        for output in ((CID+'\n').encode(), b'untrusted line'):
            with self.subTest(output=output):
                self.setUp();self.docker.faults['ps']=lambda *a:d.Result(0,output,True)
                self.assertEqual(self.run_case(),1)
                self.assertEqual(self.store.values['final.json']['container_absence'],'UNKNOWN')


class Selector:
    def __init__(self): self.items={}
    def __enter__(self): return self
    def __exit__(self,*args): pass
    def register(self,stream,event): self.items[stream]=SimpleNamespace(fileobj=stream)
    def unregister(self,stream): self.items.pop(stream)
    def get_map(self): return self.items
    def select(self,timeout): return [(item,1) for item in self.items.values()]


class CommandTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.clock=Clock(); self.stream=Mock(); self.stream.fileno.return_value=44
        self.child=Mock(pid=123,stdout=self.stream);self.child.poll.return_value=0;self.child.wait.return_value=0
        self.spawn=Mock(return_value=self.child)
        self.kill=Mock(side_effect=ProcessLookupError())
        self.chunks=iter([b'bounded private data',b''])
        self.runner=d.Commands('/trusted',self.tmp.name,self.clock,popen=self.spawn,
            selector_factory=Selector,read=lambda *a:next(self.chunks),set_blocking=Mock(),killpg=self.kill)

    def test_fixed_tools_environment_cwd_owned_wait_and_private_log(self):
        result=self.runner.run(['version'],20)
        self.assertEqual(result,d.Result(0,b'bounded private data',True))
        args=self.spawn.call_args.args[0];kw=self.spawn.call_args.kwargs
        self.assertEqual(args[0],'/usr/bin/docker')
        self.assertIn('unix:///var/run/docker.sock',args)
        self.assertEqual(kw['cwd'],'/trusted')
        self.assertEqual(set(kw['env']),{'PATH','LANG','LC_ALL','HOME','DOCKER_CONFIG'})
        self.assertTrue(kw['start_new_session']);self.assertTrue(kw['close_fds'])
        self.assertEqual(self.child.wait.call_args.kwargs,{'timeout':20})
        self.assertEqual((Path(self.tmp.name)/'command-001.raw').read_bytes(),b'bounded private data')

    def test_timeout_after_pipe_remains_open_has_no_unbounded_wait(self):
        def blocked(*args):self.clock.now=15;return b''
        self.runner.read=blocked
        result=self.runner.run(['version'],20)
        self.assertEqual(result.classification,'timeout')
        self.child.wait.assert_called_once_with(timeout=5)
        self.assertTrue(self.runner.broken)
        with self.assertRaises(d.Unknown):self.runner.run(['ps'],30)
        self.assertEqual(self.spawn.call_count,1)

    def test_output_cap_no_full_unbounded_capture(self):
        self.runner.total=d.MAX_TOTAL
        result=self.runner.run(['version'],20)
        self.assertEqual(result.classification,'output_limit')
        self.assertEqual(result.output,b'')
        self.assertEqual((Path(self.tmp.name)/'command-001.raw').stat().st_size,0)

    def test_unknown_group_is_not_success(self):
        self.kill.side_effect=PermissionError()
        result=self.runner.run(['version'],20)
        self.assertFalse(result.absent)
        self.assertEqual(result.classification,'group_unknown')
        self.assertTrue(self.runner.broken)

    def test_expired_budget_never_launches(self):
        with self.assertRaises(d.Unknown):self.runner.run(['version'],5)
        self.spawn.assert_not_called()

    def test_late_launch_keeps_handle_but_never_accepts(self):
        def spawn(*args,**kw):self.clock.now=21;return self.child
        self.runner.popen=spawn
        result=self.runner.run(['version'],20)
        self.assertEqual(result.classification,'timeout')
        self.child.wait.assert_not_called();self.kill.assert_not_called()
        self.assertFalse(result.absent)

    def test_late_read_is_not_written_or_acknowledged(self):
        def late_read(*args):self.clock.now=16;return b'late private bytes'
        self.runner.read=late_read
        result=self.runner.run(['version'],20)
        self.assertEqual(result.classification,'timeout')
        self.assertEqual(result.output,b'')
        self.assertEqual((Path(self.tmp.name)/'command-001.raw').stat().st_size,0)

    def test_termination_wait_failure_stays_unknown(self):
        self.child.wait.side_effect=TimeoutError()
        result=self.runner.run(['version'],20)
        self.assertFalse(result.absent);self.assertTrue(self.runner.broken)


class ConnectedLowLevelTests(unittest.TestCase):
    def test_actual_command_runner_to_diagnostic_with_mocked_process_only(self):
        for fail_start in (False, True):
            with self.subTest(fail_start=fail_start), tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp);private=root/'private';private.mkdir();reports=root/'reports';reports.mkdir()
                clock=Clock();docker=Docker();buffers={};launched=[]
                def popen(argv,**kwargs):
                    args=argv[5:]
                    response=docker.run(args,0,stdin=kwargs['stdin'])
                    fd=50+len(launched)
                    stream=Mock();stream.fileno.return_value=fd
                    child=Mock(pid=100+fd,stdout=stream)
                    child.poll.return_value=response.code;child.wait.return_value=response.code
                    buffers[fd]=[response.output,b'']
                    launched.append((args,kwargs,child))
                    return child
                def read(fd,size):
                    if fail_start and launched[-1][0][0]=='start':clock.now=746
                    return buffers[fd].pop(0)
                commands=d.Commands('/trusted',private,clock,popen=popen,selector_factory=Selector,
                    read=read,set_blocking=Mock(),killpg=Mock(side_effect=ProcessLookupError()))
                owner=d.Diagnostic(commands,d.Evidence(reports),CTX,clock)
                self.assertEqual(owner.execute(object()),1 if fail_start else 0)
                observed=json.loads((reports/'final.json').read_text())
                self.assertEqual(observed['internal_result'],'NONPASS' if fail_start else 'PASS')
                self.assertEqual(launched[-1][0][0],'start' if fail_start else 'ps')
                self.assertEqual(json.loads((reports/'initial.json').read_text()),d.initial(CTX))
                self.assertTrue(all(call[1]['env']==commands.env for call in launched))


class ExportTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        (self.root/'native-reports').mkdir();(self.root/'native-launch-reports').mkdir()
        self.expected={k:CTX[k] for k in ('source','run_id','run_attempt')}
        self.launch=dict(schema=1,**self.expected,state='INCOMPLETE',outer_exit=None)
        self.outer=dict(schema=1,**self.expected,outer_exit=0)
        self.initial=d.initial(CTX)
        self.final=dict(self.initial,build='PASS',native='PASS',container_absence='PASS',command_groups='PASS',
                        image_id=IMAGE,stage='complete',classification='complete',internal_result='PASS',
                        phases=phases(),detail_status='VALID',sandbox_invocation='RETURNED_ZERO',native_error='EMPTY')
        for name,value in [('launch.json',self.launch),('outer.json',self.outer),
                           ('initial.json',self.initial),('final.json',self.final)]:self.write(name,value)
    def write(self,name,value):
        parent='native-launch-reports' if name in ('launch.json','outer.json') else 'native-reports'
        (self.root/parent/name).write_text(json.dumps(value))
    def export(self):return e.export(self.root,CTX['source'],CTX['run_id'],CTX['run_attempt'])

    def test_fixed_allowlist_never_exports_private_or_ownership(self):
        (self.root/'native-reports'/'ownership.json').write_text('private')
        (self.root/'private.raw').write_text('secret fixture')
        result=self.export()
        self.assertEqual(set(result),{'launch.json','outer.json','initial.json','final.json'})
        self.assertEqual(set(p.name for p in (self.root/'native-export').iterdir()),set(result))

    def test_stale_context_extra_field_contradiction_and_arbitrary_text_rejected(self):
        mutations=[{'run_id':'999'},{'token':'f'*32},{'raw':'private'},
                   {'native':'FAIL'},{'stage':'private secret'},{'image_id':'secret'}]
        for delta in mutations:
            with self.subTest(delta=delta),self.assertRaises((ValueError,d.Unknown)):
                e.validate(dict(self.final,**delta),'final.json',self.expected,CTX['token'])

    def test_nonzero_or_missing_exit_never_exports_pass(self):
        self.write('outer.json',dict(self.outer,outer_exit=124))
        with self.assertRaises(ValueError):self.export()
        self.assertFalse((self.root/'native-export'/'final.json').exists())

    def test_initial_missing_cannot_substitute_final(self):
        (self.root/'native-reports'/'initial.json').unlink()
        with self.assertRaises(ValueError):self.export()

    def test_missing_final_stays_incomplete(self):
        (self.root/'native-reports'/'final.json').unlink()
        self.assertNotIn('final.json',self.export())

    def test_duplicate_json_symlink_and_oversized_report_rejected(self):
        path=self.root/'input'
        for raw in (b'{"schema":1,"schema":1}',b'x'*(d.MAX_JSON+1)):
            path.write_bytes(raw)
            with self.assertRaises((ValueError,d.Unknown)):e.read(path)
        link=self.root/'link';link.symlink_to(path)
        with self.assertRaises(OSError):e.read(link)

    def test_evidence_initial_exclusive_and_exact_readback(self):
        path=self.root/'fresh';path.mkdir()
        evidence=d.Evidence(path);evidence.write('initial.json',self.initial)
        before=(path/'initial.json').read_bytes()
        with self.assertRaises(FileExistsError):evidence.write('initial.json',self.final)
        self.assertEqual((path/'initial.json').read_bytes(),before)


class ClassificationTests(unittest.TestCase):
    def invoke(self, source, guard=lambda: None):
        out=io.StringIO()
        with contextlib.redirect_stdout(out):
            code=d.classified_probe(source, CTX, guard)
        return code, d.parse_detail(out.getvalue().encode(), CTX)['phases']

    def test_each_failure_boundary_is_fixed_and_redacted(self):
        for phase in d.PHASES:
            with self.subTest(phase=phase):
                if phase == 'POLICY_GUARD':
                    def guard():raise RuntimeError('SECRET /private/path')
                    code,detail=self.invoke(b'',guard)
                else:
                    source=('def main(observe, observe_error):\n    observe('+repr(phase)+', "STARTED")\n'
                            '    print("SECRET /private/path")\n    raise RuntimeError("SECRET")\n').encode()
                    code,detail=self.invoke(source)
                self.assertEqual(code,1)
                self.assertEqual(detail[phase],dict(outcome='FAIL',exit_code=None))
                self.assertNotIn('SECRET',json.dumps(detail))

    def test_existing_failure_outcomes_preserved_without_precedence_loss(self):
        source=b"""def main(observe, observe_error):
    observe_error('UNRECOGNIZED')
    observe('NATIVE_COMMAND', 'NONZERO', 7)
    observe('HELPER_OBSERVATION', 'STARTED')
    raise AssertionError('private')
"""
        code,detail=self.invoke(source)
        self.assertEqual(code,1)
        self.assertEqual(detail['NATIVE_COMMAND'],dict(outcome='NONZERO',exit_code=7))
        self.assertEqual(detail['HELPER_OBSERVATION']['outcome'],'FAIL')
        self.assertEqual(detail['MARKER_VALIDATION']['outcome'],'NOT_RUN')

    def test_os_error_and_recorded_timeout_are_static(self):
        code,detail=self.invoke(b"def main(observe, observe_error):\n observe('WATCH_SETUP','STARTED')\n raise OSError('secret')")
        self.assertEqual(detail['WATCH_SETUP']['outcome'],'OS_ERROR')
        code,detail=self.invoke(b"def main(observe, observe_error):\n observe_error('TIMEOUT')\n observe('NATIVE_COMMAND','TIMEOUT')\n raise SystemExit(1)")
        self.assertEqual(detail['NATIVE_COMMAND']['outcome'],'TIMEOUT')

    def test_invocation_outcome_never_conflates_launch_timeout_and_exit(self):
        for outcome,expected in [('NOT_RUN','NOT_REACHED'),('PASS','RETURNED_ZERO'),
                                 ('NONZERO','RETURNED_NONZERO'),('OS_ERROR','OS_ERROR'),
                                 ('TIMEOUT','TIMEOUT'),('UNKNOWN','UNKNOWN')]:
            detail=phases();detail['NATIVE_COMMAND']['outcome']=outcome
            self.assertEqual(d.invocation_outcome(detail),expected)
        self.assertLessEqual(len(envelope()),1024)

    def test_strict_whole_envelope_context_and_bounds(self):
        bad=[b'',b'x'*(d.DETAIL_CAP+1),envelope()+envelope(),envelope()+b'private',
             envelope(ctx=dict(CTX,token='f'*32)),envelope(ctx=dict(CTX,source='f'*64)),
             envelope(ctx=dict(CTX,run_id='9')),envelope(ctx=dict(CTX,run_attempt='2')),
             envelope().replace(b'"schema":2',b'"schema":2,"schema":2')]
        for value in bad:
            with self.subTest(value=value[:30]),self.assertRaises((ValueError,d.Unknown)):
                d.parse_detail(value,CTX)
        for delta in [dict(outcome='private',exit_code=None),dict(outcome='PASS',exit_code=1),
                      dict(outcome='NONZERO',exit_code=0),dict(outcome='NONZERO',exit_code=999),
                      dict(outcome='NONZERO',exit_code=True),dict(outcome='STARTED',exit_code=None)]:
            detail=phases();detail['NATIVE_COMMAND']=delta
            with self.assertRaises(ValueError):d.parse_detail(envelope(detail),CTX)

    def test_generated_payload_compiles_without_execution(self):
        source=(ROOT/'scripts/check-native-sandbox.py').read_bytes()
        compile(d.probe_source(source,CTX),'<generated>','exec')

    def test_stderr_classification_is_fixed_context_bound_and_redacted(self):
        source=b'''def main(observe, observe_error):
    observe('NATIVE_COMMAND', 'STARTED')
    print('PRIVATE RAW ERROR')
    observe_error('NAMESPACE_DENIED')
    observe('NATIVE_COMMAND', 'NONZERO', 1)
    raise SystemExit(1)
'''
        out=io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(d.classified_probe(source,CTX,lambda:None),1)
        self.assertNotIn('PRIVATE',out.getvalue())
        value=d.parse_detail(out.getvalue().encode(),CTX)
        self.assertEqual(value['native_error'],'NAMESPACE_DENIED')
        for error in ['private raw text','NOT_RUN']:
            value['native_error']=error
            with self.assertRaises(ValueError):
                d.parse_detail(json.dumps(value).encode(),CTX)

    def test_invalid_detail_cannot_export_fabricated_stderr_classification(self):
        value=dict(d.initial(CTX), detail_status='INVALID',sandbox_invocation='UNKNOWN',
                   native_error='NAMESPACE_DENIED',classification='unknown')
        with self.assertRaises(ValueError):
            e.validate(value,'final.json',{k:CTX[k] for k in ('source','run_id','run_attempt')},CTX['token'])

    def test_checker_command_mode_suppresses_child_output_and_classifies(self):
        spec=importlib.util.spec_from_file_location('checker',ROOT/'scripts/check-native-sandbox.py')
        checker=importlib.util.module_from_spec(spec);spec.loader.exec_module(checker)
        checker.environment={}
        for result,expected in [(SimpleNamespace(returncode=7),('NONZERO',7)),
                                (SimpleNamespace(returncode=0),('PASS',0)),
                                (d.subprocess.TimeoutExpired(['fixture'],30),('TIMEOUT',None)),
                                (OSError('SECRET'),('OS_ERROR',None))]:
            observe=Mock()
            with patch.object(checker.subprocess,'run') as run,contextlib.redirect_stdout(io.StringIO()):
                if isinstance(result,Exception):run.side_effect=result
                else:run.return_value=result
                checker.run(['fixture'],observe=observe,phase='NATIVE_COMMAND')
                self.assertEqual(run.call_args.kwargs['stdout'],d.subprocess.DEVNULL)
                self.assertEqual(run.call_args.kwargs['stderr'],d.subprocess.DEVNULL)
                self.assertEqual(observe.call_args.args[:2],('NATIVE_COMMAND',expected[0]))
                if expected[1] is not None:self.assertEqual(observe.call_args.args[2],expected[1])
        observe=Mock()
        with patch.object(checker.subprocess,'run',return_value=SimpleNamespace(returncode=1)),contextlib.redirect_stdout(io.StringIO()):
            checker.run(['informational-unshare'],observe=observe)
        observe.assert_not_called()

    def test_actual_checker_phase_order_and_informational_unshare(self):
        spec=importlib.util.spec_from_file_location('checker_flow',ROOT/'scripts/check-native-sandbox.py')
        checker=importlib.util.module_from_spec(spec);spec.loader.exec_module(checker)
        class FakePath:
            def __init__(self,name):self.name=name
            def __truediv__(self,name):return FakePath(self.name+'/'+name)
            @property
            def parent(self):return self
            def resolve(self):return self
            def exists(self):return False
            def read_text(self):return 'NATIVE_SANDBOX_OK' if self.name.endswith('.txt') else ''
            def __str__(self):return self.name
        for failing in (None,'HELPER_STARTUP','CLI_HELP','NATIVE_COMMAND','HELPER_OBSERVATION','MARKER_VALIDATION'):
            with self.subTest(failing=failing):
                events=[];commands=[]
                def observe(phase,outcome,code=None):events.append((phase,outcome,code))
                def command(args,**kwargs):
                    commands.append(args)
                    phase='HELPER_STARTUP' if args[-1]=='--version' else ('CLI_HELP' if args[-1]=='--help' else 'NATIVE_COMMAND')
                    # The existing unshare diagnostic fails but remains non-gating.
                    code=1 if args[0]=='/usr/bin/python3' or phase==failing else 0
                    return SimpleNamespace(returncode=code)
                def read_text(path):
                    if path.name.endswith('.txt'):return 'wrong' if failing=='MARKER_VALIDATION' else 'NATIVE_SANDBOX_OK'
                    return ''
                with patch.object(checker,'Path',FakePath),patch.object(FakePath,'read_text',read_text),\
                     patch.object(checker.os,'getuid',return_value=10001),\
                     patch.object(checker,'sha256_file',return_value='a'*64),\
                     patch.object(checker,'watch_helper',return_value=123),\
                     patch.object(checker,'helper_events',return_value=0 if failing=='HELPER_OBSERVATION' else 0x21),\
                     patch.object(checker.os,'close'),patch.object(checker.subprocess,'run',side_effect=command),\
                     contextlib.redirect_stdout(io.StringIO()):
                    if failing is None:checker.main(observe)
                    else:
                        with self.assertRaises((SystemExit,AssertionError)):checker.main(observe)
                if failing is None:
                    starts=[phase for phase,outcome,_ in events if outcome=='STARTED']
                    self.assertEqual(starts,list(d.PHASES[1:]))
                    self.assertEqual(len(commands),4)
                    self.assertIn(('MARKER_VALIDATION','PASS',None),events)
                elif failing in ('HELPER_STARTUP','CLI_HELP','NATIVE_COMMAND'):
                    self.assertIn((failing,'NONZERO',1),events)

    def test_invalid_detail_or_host_disagreement_cannot_pass_or_skip_cleanup(self):
        for output,exit_code,status in [(b'private',0,'INVALID'),(envelope(),1,'EXIT_STATUS_MISMATCH')]:
            docker=Docker();store=Store();owner=d.Diagnostic(docker,store,CTX,Clock())
            docker.faults['start']=lambda *args:d.Result(exit_code,output,True)
            self.assertEqual(owner.execute(object()),1)
            final=store.values['final.json']
            self.assertEqual(final['detail_status'],status)
            self.assertEqual(final['native'],'FAIL')
            self.assertEqual(final['container_absence'],'PASS')

    def test_absent_unusable_detail_after_start_is_unknown_not_not_reached(self):
        raw_cases=[b'',b'{"schema":',b'x'*(d.DETAIL_CAP+1),
                   envelope(ctx=dict(CTX,run_id='99'))]
        expected={k:CTX[k] for k in ('source','run_id','run_attempt')}
        for raw in raw_cases:
            with self.subTest(raw=raw[:20]):
                docker=Docker();store=Store();owner=d.Diagnostic(docker,store,CTX,Clock())
                docker.faults['start']=lambda *args:d.Result(0,raw,True)
                self.assertEqual(owner.execute(object()),1)
                final=store.values['final.json']
                self.assertEqual(final['sandbox_invocation'],'UNKNOWN')
                self.assertEqual(final['detail_status'],'INVALID')
                self.assertTrue(all(v['outcome']=='UNKNOWN' for v in final['phases'].values()))
                e.validate(final,'final.json',expected,CTX['token'])
                with self.assertRaises(ValueError):
                    e.validate(dict(final,sandbox_invocation='NOT_REACHED'),'final.json',expected,CTX['token'])

    def test_valid_precondition_failure_remains_not_reached(self):
        detail=d.empty_detail();detail['POLICY_GUARD']=dict(outcome='PASS',exit_code=None)
        detail['PRECONDITIONS']=dict(outcome='FAIL',exit_code=None)
        docker=Docker();docker.exit=1;store=Store();owner=d.Diagnostic(docker,store,CTX,Clock())
        docker.faults['start']=lambda *args:d.Result(1,envelope(detail),True)
        self.assertEqual(owner.execute(object()),1)
        final=store.values['final.json']
        self.assertEqual(final['detail_status'],'VALID')
        self.assertEqual(final['sandbox_invocation'],'NOT_REACHED')
        e.validate(final,'final.json',{k:CTX[k] for k in ('source','run_id','run_attempt')},CTX['token'])

    def test_unknown_start_and_status_mismatch_stay_unknown(self):
        for result in [d.Result(1,b'',False,'timeout'),d.Result(1,envelope(),True)]:
            docker=Docker();store=Store();owner=d.Diagnostic(docker,store,CTX,Clock())
            docker.faults['start']=lambda *args:result
            self.assertEqual(owner.execute(object()),1)
            final=store.values['final.json']
            self.assertEqual(final['sandbox_invocation'],'UNKNOWN')
            e.validate(final,'final.json',{k:CTX[k] for k in ('source','run_id','run_attempt')},CTX['token'])

    def test_guest_phase_failure_never_promotes_host_success(self):
        detail=phases();detail['POLICY_GUARD']=dict(outcome='FAIL',exit_code=None)
        docker=Docker();store=Store();owner=d.Diagnostic(docker,store,CTX,Clock())
        docker.faults['start']=lambda *args:d.Result(0,envelope(detail),True)
        self.assertEqual(owner.execute(object()),1)
        self.assertEqual(store.values['final.json']['native'],'FAIL')


class WorkflowTests(unittest.TestCase):
    def test_manual_exact_source_pins_limits_and_export(self):
        text=(ROOT/'.github/workflows/native-default.yml').read_text()
        self.assertIn('workflow_dispatch:',text)
        self.assertNotIn('pull_request:',text);self.assertNotIn('\n  push:',text)
        self.assertIn("github.ref == 'refs/heads/experiment/ss-24-userns'",text)
        self.assertIn('persist-credentials: false',text)
        self.assertIn('GIT_DEFAULT_HASH: sha256',text)
        self.assertIn('test "$(git rev-parse HEAD)" = "$EVENT_HEAD"',text)
        self.assertIn('test "$EVENT_HEAD" = "$APPROVED_HEAD"',text)
        self.assertIn("always() && steps.source.outcome == 'success'",text)
        self.assertIn('timeout-minutes: 20',text)
        self.assertIn('--kill-after=5 815',text)
        upload=text.split('path: |')[-1]
        self.assertEqual(len(upload.strip().splitlines()),4)
        self.assertNotIn('*',upload);self.assertNotIn('private',upload)
        self.assertNotIn('setup-buildx-action',text)
        self.assertNotIn('userns-only',text)
        self.assertIn('contents: read',text)
        for line in text.splitlines():
            if 'uses:' in line:self.assertRegex(line,r'@[0-9a-f]{40}$')


if __name__=='__main__':unittest.main()
