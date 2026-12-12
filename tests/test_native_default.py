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
from unittest.mock import Mock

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
        elif op == 'start': return d.Result(self.exit, b'private native output', True)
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
        payload=d.probe_source(checker)
        self.assertTrue(payload.endswith(checker))
        self.assertIn(b"policy_guard(Path('/proc/self/status')",payload)
        with self.assertRaises(ValueError):d.probe_source(b'x'*(d.MAX_JSON+1))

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
                        image_id=IMAGE,stage='complete',classification='complete',internal_result='PASS')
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
