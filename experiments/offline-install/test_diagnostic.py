import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import compare
import harness
import load_adapter
import transport


class StateTests(unittest.TestCase):
    def test_exact_state_and_failure_paths(self):
        expected=[{'package':'base','version':'1','architecture':'amd64','status':'install ok installed'}]
        text='base\t1\tamd64\tinstall ok installed\n'
        self.assertEqual(compare.compare(expected,text,'',0)['installed_packages'],1)
        for actual,audit,code in [(text,'problem',0),(text,'',1),(text.replace('\t1\t','\t2\t'),'',0),
                                  ('','',0),(text+text,'',0),(text.replace('installed','unpacked'),'',0)]:
            with self.subTest(actual=actual,audit=audit,code=code),self.assertRaises(ValueError):
                compare.compare(expected,actual,audit,code)

    def test_root_resolution_gate_matches_exact_selections(self):
        # Exercise the exact shell normalization without APT/container execution.
        script="sed -n '/^Inst /p' | sed -E 's/^Inst ([^ ]+)( \\[[^]]+\\])? \\(([^ ]+) .*\\[([^]]+)\\]\\)$/\\1\\t\\3/' | sort"
        output=subprocess.check_output(['sh','-c',script],input=b'Inst base [1] (2 Local [amd64])\n')
        self.assertEqual(output,b'base\t2\n')
        self.assertNotEqual(output,b'base\t3\n')
        body=Path(__file__).with_name('install.sh').read_text()
        self.assertLess(body.index('cmp selected.tsv'),body.index('apt-get -y'))
        self.assertIn("grep -E '^(Remv|Purg) '",body)
        subprocess.run(['sh','-n',str(Path(__file__).with_name('install.sh'))],check=True)


class ArchiveTests(unittest.TestCase):
    def tar(self,name='safe',kind=tarfile.REGTYPE,data=b'abc',duplicate=False):
        output=io.BytesIO()
        with tarfile.open(fileobj=output,mode='w:') as archive:
            for _ in range(2 if duplicate else 1):
                member=tarfile.TarInfo(name);member.type=kind;member.size=len(data) if kind==tarfile.REGTYPE else 0
                archive.addfile(member,io.BytesIO(data) if member.isfile() else None)
        return output.getvalue()

    def test_exact_transport_and_malformed_members(self):
        manifest={'safe':{'size':3,'sha256':hashlib.sha256(b'abc').hexdigest()}}
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);source=root/'input.tar';source.write_bytes(self.tar())
            transport.unpack(source,root/'ok',manifest)
            self.assertEqual((root/'ok/safe').read_bytes(),b'abc')
            cases=[self.tar('../safe'),self.tar(kind=tarfile.SYMTYPE),self.tar(duplicate=True),
                   self.tar(data=b'abcd'),self.tar(data=b'xyz'),self.tar('extra')]
            for i,data in enumerate(cases):
                source.write_bytes(data)
                with self.subTest(i=i),self.assertRaises(ValueError):transport.unpack(source,root/str(i),manifest)
            source.write_bytes(self.tar())
            with self.assertRaises(ValueError):transport.unpack(source,root/'missing',{**manifest,'other':manifest['safe']})

    def test_evidence_member_allowlist(self):
        self.assertEqual(harness.read_single_tar(self.tar(),'safe',3),b'abc')
        for data in [self.tar('../safe'),self.tar(kind=tarfile.SYMTYPE),self.tar(duplicate=True),self.tar(data=b'abcd')]:
            with self.assertRaises(ValueError):harness.read_single_tar(data,'safe',3)

    def test_layer_bounded_diff_id_and_corruption(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);source=root/'layer.gz';source.write_bytes(gzip.compress(b'abc'))
            digest=hashlib.sha256(b'abc').hexdigest()
            self.assertEqual(load_adapter.expand_layer(source,root/'ok',digest,3),3)
            with self.assertRaises(ValueError):load_adapter.expand_layer(source,root/'big',digest,2)
            with self.assertRaises(ValueError):load_adapter.expand_layer(source,root/'bad','0'*64,3)
            source.write_bytes(b'not gzip')
            with self.assertRaises(OSError):load_adapter.expand_layer(source,root/'corrupt',digest,3)

    def test_missing_extra_cache_set_rejected(self):
        # Mock metadata preparation only; never invoke gpg or tar extraction in this test.
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'debs').mkdir();(root/'inventory.json').write_text('[]')
            for case in ('missing','extra'):
                work=root/case;work.mkdir()
                (root/'inventory.json').write_text(json.dumps({'archives':[]}))
                if case=='extra':(root/'debs/extra.deb').write_bytes(b'x')
                with patch.object(harness,'read_bundle',return_value={}),patch.object(harness,'build_input'),self.assertRaises(ValueError):
                    harness.stage_input(root,work)


class TransportTests(unittest.TestCase):
    def test_only_fixed_https_hosts_and_no_credentials(self):
        for url in ['https://github.com/sitesoftllcopensource/herdrctl/releases/download/t/a',
                    'https://release-assets.githubusercontent.com/path?sig=public-test']:
            transport.validate_url(url)
        for url in ['http://github.com/a','https://evil.test/a','https://u:p@github.com/a',
                    'https://github.com:444/a','https://github.com/a#fragment']:
            with self.assertRaises(ValueError):transport.validate_url(url)
        with self.assertRaises(ValueError):transport.validate_url('https://github.com/other/repo',initial=True)

    def test_download_mock_size_digest_status(self):
        class Response(io.BytesIO):status=200
        class Opener:
            def __init__(self,body,status=200):self.body=body;self.status=status
            def open(self,request,timeout):
                assert not request.has_header('Authorization')
                response=Response(self.body);response.status=self.status;return response
        with tempfile.TemporaryDirectory() as directory:
            url='https://github.com/sitesoftllcopensource/herdrctl/releases/download/t/a';digest=hashlib.sha256(b'abc').hexdigest()
            transport.download(url,Path(directory)/'ok',3,digest,Opener(b'abc'))
            for i,(body,status) in enumerate([(b'abcd',200),(b'ab',200),(b'xyz',200),(b'abc',404)]):
                with self.assertRaises(ValueError):transport.download(url,Path(directory)/str(i),3,digest,Opener(body,status))


class SupervisorTests(unittest.TestCase):
    def local(self,script,**kwargs):
        def fake(command,**options):return subprocess.Popen([sys.executable,'-c',script],**options)
        return harness.bounded(['not-docker'],popen=fake,**kwargs)

    def test_time_output_and_disk_bounds(self):
        code,output=self.local("print('ok')",seconds=2,limit=10);self.assertEqual((code,output),(0,b'ok\n'))
        for script,kwargs in [("import time;time.sleep(30)",{'seconds':0.03}),
                              ("print('x'*10000)",{'seconds':2,'limit':10}),
                              ("import time;time.sleep(30)",{'seconds':2,'disk':'x','usage':lambda _:type('Usage',(),{'free':0})()})]:
            with self.assertRaises(ValueError):self.local(script,**kwargs)

    def test_cleanup_on_every_limit_or_run_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'install.sh').write_text('true')
            for failure in ['time_limit','output_limit','disk_limit','other_failure']:
                calls=[]
                def execute(command,**kwargs):
                    calls.append(command)
                    if command[:3]==['docker','rm','-f']:return 0,b''
                    raise ValueError(failure)
                with self.subTest(failure=failure),self.assertRaises(ValueError):
                    harness.run_container(root,root,root/'unused',execute)
                self.assertEqual(calls[-1][:3],['docker','rm','-f'])
                self.assertEqual(calls[0][3],calls[-1][3])

    def test_success_and_failed_audit_both_cleanup(self):
        def tar_bytes(name,data):
            stream=io.BytesIO()
            with tarfile.open(fileobj=stream,mode='w:') as archive:
                member=tarfile.TarInfo(name);member.size=len(data);archive.addfile(member,io.BytesIO(data))
            return stream.getvalue()
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'install.sh').write_text('true')
            (root/'expected.json').write_text(json.dumps([{'package':'base','version':'1','architecture':'amd64','status':'install ok installed'}]))
            for audit in (b'',b'problem'):
                calls=[]
                def execute(command,**kwargs):
                    calls.append(command)
                    if command[1]=='run':return 0,b''
                    if command[1]=='rm':return 0,b''
                    filename=command[2].split('/')[-1]
                    data={'after.tsv':b'base\t1\tamd64\tinstall ok installed\n',
                          'audit.txt':audit,'status.tsv':b'complete\t0\t0\t0\t0\n','install.log':b'install output'}[filename]
                    return 0,tar_bytes(filename,data)
                if audit:
                    with self.assertRaises(ValueError):harness.run_container(root,root,root/'unused',execute)
                else:self.assertEqual(harness.run_container(root,root,root/'unused',execute)['status'],'pass')
                self.assertEqual(calls[-1][:3],['docker','rm','-f'])

    def test_no_host_mounts_socket_or_privilege_expansion(self):
        command=harness.docker_command('test','true')
        self.assertNotIn('--privileged',command);self.assertNotIn('-v',command);self.assertNotIn('--mount',command)
        self.assertEqual(command[command.index('--network')+1],'none')
        self.assertNotIn('SYS_ADMIN',command);self.assertIn('--pull=never',command)
        self.assertIn('no-new-privileges:true',command);self.assertIn('apparmor=docker-default',command)


class DisclosureTests(unittest.TestCase):
    SECRETS = [b'-----BEGIN PRIVATE KEY-----fake-private-material',
               b'ghp_syntheticTokenDoNotExport123',
               b'https://example.test/asset?X-Amz-Signature=synthetic-secret']

    def test_package_text_never_reaches_export_or_console(self):
        import contextlib
        expected = json.loads(Path(__file__).with_name('expected.json').read_text())
        state = ''.join('\t'.join(row[k] for k in ('package','version','architecture','status'))+'\n' for row in expected).encode()
        for secret in self.SECRETS:
            for location in ('container', 'install.log', 'audit.txt', 'after.tsv', 'status.tsv', 'exception', 'cleanup'):
                with self.subTest(location=location, secret=secret), tempfile.TemporaryDirectory() as directory:
                    root=Path(directory); work=root/'work';work.mkdir()
                    (root/'install.sh').write_text('true')
                    (root/'expected.json').write_text(json.dumps(expected))
                    calls=[]
                    def execute(command, **kwargs):
                        calls.append(command)
                        if command[1]=='run':
                            if location=='exception':raise ValueError(secret.decode())
                            return 0,secret
                        if command[1]=='rm':return (1 if location=='cleanup' else 0),secret
                        filename=command[2].split('/')[-1]
                        values={'after.tsv':state,'audit.txt':b'', 'status.tsv':b'complete\t0\t0\t0\t0\n','install.log':secret}
                        data=secret if filename==location else values[filename]
                        stream=io.BytesIO()
                        with tarfile.open(fileobj=stream,mode='w:') as archive:
                            member=tarfile.TarInfo(filename);member.size=len(data);archive.addfile(member,io.BytesIO(data))
                        return 0,stream.getvalue()
                    stdout=io.StringIO();stderr=io.StringIO()
                    with contextlib.redirect_stdout(stdout),contextlib.redirect_stderr(stderr):
                        code=harness.report_run(root,work,root/'export',operation=lambda r,w:harness.run_container(r,w,root/'unused',execute))
                    artifacts=list((root/'export').iterdir())
                    self.assertEqual([x.name for x in artifacts],['result.json'])
                    content=artifacts[0].read_bytes()
                    for marker in self.SECRETS:self.assertNotIn(marker,content+stdout.getvalue().encode()+stderr.getvalue().encode())
                    self.assertEqual(stdout.getvalue()+stderr.getvalue(),'')
                    report=json.loads(content)
                    self.assertEqual(set(report),{'schema_version','status','classification','installed_packages','phase','container_exit_code','script_exit_code','install_exit_code','audit_exit_code','simulation_exit_code','simulation_error_category','prior_failure'})
                    self.assertLess(len(content),512)
                    self.assertEqual(code,0 if location in ('container','install.log') else 1)
                    self.assertFalse(list(work.iterdir()))
                    self.assertFalse(any('install.log' in ' '.join(c) for c in calls))
                    self.assertEqual(calls[-1][:3],['docker','rm','-f'])

    def test_unexpected_error_and_output_are_suppressed(self):
        import contextlib
        for secret in self.SECRETS:
            with tempfile.TemporaryDirectory() as directory:
                def fail(*args):
                    print(secret.decode());print(secret.decode(),file=sys.stderr)
                    raise RuntimeError(secret.decode())
                output=io.StringIO()
                with contextlib.redirect_stdout(output),contextlib.redirect_stderr(output):
                    self.assertEqual(harness.report_run('unused','unused',Path(directory)/'export',fail),1)
                self.assertEqual(output.getvalue(),'')
                self.assertEqual(json.loads((Path(directory)/'export/result.json').read_text())['classification'],'internal_failure')

    def test_workflow_upload_boundary_and_subprocess_capture(self):
        workflow=Path(__file__).with_name('install-workflow.yml').read_text()
        self.assertEqual(workflow.split('          path: ')[1].strip(),'export/result.json')
        self.assertIn('inputs transient-work export',workflow)
        for name in ('install.log','container.log','audit.txt','after.tsv','comparison.json'):
            self.assertNotIn(name,workflow)
        import ast
        tree=ast.parse(Path(__file__).with_name('prepare.py').read_text())
        calls=[n for n in ast.walk(tree) if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr=='run']
        self.assertTrue(calls)
        for call in calls:
            self.assertTrue({'stdout','stderr'} <= {k.arg for k in call.keywords})


class PhaseEvidenceTests(unittest.TestCase):
    def exercise(self, code=0, status=b'complete\t0\t0\t0\t0\n', missing=None, cleanup=0, output=b'arbitrary secret raw container text'):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'install.sh').write_text('true')
            expected=json.loads(Path(__file__).with_name('expected.json').read_text())
            (root/'expected.json').write_text(json.dumps(expected))
            actual=''.join('\t'.join(row[k] for k in ('package','version','architecture','status'))+'\n' for row in expected).encode()
            calls=[]
            stopped=False
            def execute(command, **kwargs):
                nonlocal stopped
                calls.append(command)
                if command[1]=='run':
                    stopped=True
                    return code,output
                if command[1]=='rm':return cleanup,b'arbitrary secret cleanup text'
                self.assertTrue(stopped)
                # Model tmpfs disappearance on stop; overlay files remain until rm.
                if ':/tmp/' in command[2]:return 1,b'tmpfs unavailable'
                self.assertIn(':'+harness.EVIDENCE_ROOT,command[2])
                filename=command[2].split('/')[-1]
                if filename==missing:return 1,b'arbitrary secret cp text'
                data={'status.tsv':status,'after.tsv':actual,'audit.txt':b''}[filename]
                stream=io.BytesIO()
                with tarfile.open(fileobj=stream,mode='w:') as archive:
                    member=tarfile.TarInfo(filename);member.size=len(data);archive.addfile(member,io.BytesIO(data))
                return 0,stream.getvalue()
            rc=harness.report_run(root,root,root/'export',operation=lambda r,w:harness.run_container(r,w,root/'unused',execute))
            report=json.loads((root/'export/result.json').read_text())
            self.assertLess((root/'export/result.json').stat().st_size,512)
            self.assertEqual(calls[-1][:3],['docker','rm','-f'])
            return rc, report, calls

    def test_overlay_lifetime_model_and_success(self):
        rc,result,calls=self.exercise()
        self.assertEqual(rc,0);self.assertEqual(result['installed_packages'],142)
        self.assertEqual(result['phase'],'complete')
        self.assertTrue(all(result[k]==0 for k in harness.EXIT_FIELDS))
        self.assertEqual([c[2].split('/')[-1] for c in calls if c[1]=='cp'],['status.tsv','after.tsv','audit.txt'])

    def test_launch_early_preflight_install_audit_and_capture(self):
        cases=[
            ({'code':125,'missing':'status.tsv'},'launch_or_initialization_failed','launch',None),
            ({'code':1,'missing':'status.tsv'},'container_failed_without_status','launch',None),
            ({'missing':'status.tsv'},'status_capture_failed','launch',None),
            ({'code':7,'status':b'preflight\t7\t-\t-\t-\n'},'preflight_failed','preflight',7),
            ({'code':1,'status':b'complete\t1\t100\t0\t0\n'},'install_failed','complete',1),
            ({'code':1,'status':b'audit\t1\t0\t2\t0\n'},'audit_failed','audit',1),
            ({'code':9,'status':b'state_capture\t9\t0\t-\t0\n'},'state_capture_failed','state_capture',9),
            ({'missing':'after.tsv'},'evidence_capture','complete',0),
            ({'status':b'install\t0\t-\t-\t-\n'},'invalid_phase_status','install',0),
        ]
        for options,classification,phase,script in cases:
            with self.subTest(classification=classification):
                rc,result,calls=self.exercise(**options)
                self.assertEqual(rc,1);self.assertEqual(result['classification'],classification)
                self.assertEqual(result['phase'],phase);self.assertEqual(result['script_exit_code'],script)
                self.assertEqual(result['container_exit_code'],options.get('code',0))
                self.assertEqual(result['installed_packages'],0)
                if classification in ('preflight_failed','install_failed','audit_failed','state_capture_failed'):
                    self.assertEqual(len([c for c in calls if c[1]=='cp']),1)

    def test_cleanup_failure_preserves_prior_fixed_observation(self):
        rc,result,_=self.exercise(code=7,status=b'preflight\t7\t-\t-\t-\n',cleanup=1)
        self.assertEqual(result['classification'],'cleanup_failed_requires_vm_teardown')
        self.assertEqual(result['prior_failure'],'preflight_failed')
        self.assertEqual(result['script_exit_code'],7)

    def test_phase_protocol_rejects_unbounded_or_untrusted_values(self):
        for data in [b'complete\t0\t0\t256\t0\n',b'complete\t0\t0\t-1\t0\n',b'complete\t0\t0\t00\t0\n',
                     b'complete\t0\t0\t0',b'complete\t0\t0\t0\nextra',b'x'*129,
                     b'ghp_secret\t0\t0\t0\t-\n',b'complete\tsecret\t0\t0\t0\n']:
            with self.subTest(data=data),self.assertRaises((ValueError,UnicodeError)):
                harness.parse_status(data)

    def test_export_revalidates_even_internal_failure_fields(self):
        for secret in DisclosureTests.SECRETS:
            with tempfile.TemporaryDirectory() as directory:
                def operation(*args):
                    raise harness.DiagnosticFailure('evidence_capture',{'phase':secret.decode(),
                        'script_exit_code':secret.decode(),'container_exit_code':999,'prior_failure':secret.decode()})
                target=Path(directory)/'export'
                self.assertEqual(harness.report_run('unused','unused',target,operation),1)
                data=(target/'result.json').read_bytes();self.assertNotIn(secret,data)
                result=json.loads(data);self.assertIsNone(result['container_exit_code'])
                self.assertEqual(result['phase'],'host_preparation')

    def test_shell_exit_trap_records_early_failure_without_package_execution(self):
        body=Path(__file__).with_name('install.sh').read_text()
        subprocess.run(['sh','-n'],input=body.encode(),check=True)
        # Execute only the standalone status writer and trap in a temp directory.
        # Never execute extraction, dpkg, APT, Docker or a package script.
        prefix=body.split('mkdir -p /tmp/input')[0]
        for phase in ('preflight','install','state_capture','audit'):
            with tempfile.TemporaryDirectory() as directory:
                destination=Path(directory)/'evidence'
                synthetic=prefix.replace('evidence=/var/lib/offline-install-evidence','evidence='+str(destination))
                synthetic+='\nphase='+phase+'\nexit 7\n'
                process=subprocess.run(['sh','-c',synthetic],capture_output=True)
                self.assertEqual(process.returncode,7)
                observed=harness.parse_status((destination/'status.tsv').read_bytes())
                self.assertEqual(observed['phase'],phase);self.assertEqual(observed['script_exit_code'],7)
                self.assertIsNone(observed['install_exit_code'])


class ScopedLimitTests(unittest.TestCase):
    def child_limits(self):
        import resource
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_FSIZE, (harness.INSTALL_FILE_LIMIT, harness.INSTALL_FILE_LIMIT))

    def prefix(self, root):
        body=Path(__file__).with_name('install.sh').read_text()
        return body.split('mkdir -p empty')[0].replace('/var/lib/offline-install-evidence',str(root/'evidence')).replace('/tmp/input',str(root/'input'))

    def synthetic_archive(self, root, size, valid_checksum=True):
        # Only synthetic zeros: never extract a package or base filesystem.
        source=root/'synthetic'; archive=root/'synthetic.tar'
        with source.open('wb') as out:out.truncate(size)
        with source.open('rb') as inp:sha=hashlib.file_digest(inp,'sha256').hexdigest()
        sums=((sha if valid_checksum else '0'*64)+'  synthetic\n').encode()
        with tarfile.open(archive,'w:') as tar:
            tar.add(source,arcname='synthetic',recursive=False)
            member=tarfile.TarInfo('SHA256SUMS');member.size=len(sums)
            tar.addfile(member,io.BytesIO(sums))
        return archive

    def run_extract(self, root, archive, old=False):
        body=self.prefix(root)
        if old:body=body.replace('(ulimit -S -f 143319; exec tar','(ulimit -S -f 8192; exec tar')
        # Observe parent after successful extraction; child soft raise must not leak.
        body+='\npython3 -c "import resource; print(resource.getrlimit(resource.RLIMIT_FSIZE))"\n'
        with archive.open('rb') as stream:
            return subprocess.run(['sh','-c',body],stdin=stream,capture_output=True,preexec_fn=self.child_limits)

    def test_real_synthetic_index_crosses_old_cap_and_scoped_extraction_succeeds(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);archive=self.synthetic_archive(root,73379142)
            for old in (True,False):
                work=root/str(old);work.mkdir()
                process=self.run_extract(work,archive,old)
                status=harness.parse_status((work/'evidence/status.tsv').read_bytes())
                if old:
                    self.assertNotEqual(process.returncode,0)
                    self.assertEqual(status['phase'],'extraction')
                    self.assertLessEqual((work/'input/synthetic').stat().st_size,4194304)
                else:
                    self.assertEqual(process.returncode,0,process.stderr)
                    self.assertEqual((work/'input/synthetic').stat().st_size,73379142)
                    self.assertIn(f'(4194304, {harness.INSTALL_FILE_LIMIT})'.encode(),process.stdout)
                    self.assertEqual(status['phase'],'base_check')

    def test_real_staging_overflow_and_checksum_failure_have_distinct_phases(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            for label,size,checksum,phase in [('oversize',harness.STAGING_FILE_LIMIT+1,True,'extraction'),
                                               ('checksum',1024,False,'checksum')]:
                case=root/label;case.mkdir();archive=self.synthetic_archive(case,size,checksum)
                work=case/'work';work.mkdir();process=self.run_extract(work,archive)
                self.assertNotEqual(process.returncode,0)
                observed=harness.parse_status((work/'evidence/status.tsv').read_bytes())
                self.assertEqual(observed['phase'],phase)
                self.assertIsNone(observed['install_exit_code'])
                self.assertLessEqual((work/'input/synthetic').stat().st_size,harness.STAGING_FILE_LIMIT)

    def test_real_synthetic_write_install_boundary_and_parent_limit_restored(self):
        body=Path(__file__).with_name('install.sh').read_text()
        scope=body[body.index('(ulimit -S -f 406972'):body.index('\ncode=$?')]
        scope_prefix=scope.split('\n exec apt-get',1)[0]
        self.assertIn('|| exit 33',scope_prefix)
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            for size,success in [(harness.INSTALL_FILE_LIMIT,True),(harness.INSTALL_FILE_LIMIT+1,False)]:
                path=root/str(size)
                # Sparse synthetic seek/write crosses actual kernel RLIMIT boundary.
                writer="import os; f=os.open(%r,os.O_CREAT|os.O_WRONLY,0o600); os.lseek(f,%d,0); os.write(f,b'x')" % (str(path),size-1)
                import shlex
                script='ulimit -S -f 8192\n'+scope_prefix+'\nexec python3 -c '+shlex.quote(writer)+')\ncode=$?\npython3 -c "import resource; print(resource.getrlimit(resource.RLIMIT_FSIZE))"\nexit "$code"\n'
                process=subprocess.run(['sh','-c',script],capture_output=True,preexec_fn=self.child_limits)
                self.assertEqual(process.returncode==0,success)
                self.assertLessEqual(path.stat().st_size,harness.INSTALL_FILE_LIMIT)
                self.assertIn(f'(4194304, {harness.INSTALL_FILE_LIMIT})'.encode(),process.stdout)
            # Parent diagnostic output remains under 4 MiB even with higher hard cap.
            script="ulimit -S -f 8192; python3 -c \"import os; f=os.open('ordinary',os.O_CREAT|os.O_WRONLY,0o600); os.lseek(f,4194304,0); os.write(f,b'x')\""
            process=subprocess.run(['sh','-c',script],cwd=root,capture_output=True,preexec_fn=self.child_limits)
            self.assertNotEqual(process.returncode,0)

    def test_phase_reports_and_cleanup_remain_fixed(self):
        helper=PhaseEvidenceTests()
        for phase in ('extraction','checksum','base_check','resolution'):
            rc,result,calls=helper.exercise(code=153,status=(phase+'\t153\t-\t-\t-\n').encode())
            self.assertEqual(rc,1);self.assertEqual(result['classification'],phase+'_failed')
            self.assertEqual(result['phase'],phase);self.assertEqual(result['script_exit_code'],153)
            self.assertIsNone(result['install_exit_code'])
            self.assertEqual(calls[-1][:3],['docker','rm','-f'])

    def test_byte_exact_docker_hard_limit_and_no_raw_install_file(self):
        command=harness.docker_command('synthetic','true')
        self.assertEqual(command[command.index('--ulimit')+1],f'fsize={harness.INSTALL_FILE_LIMIT}:{harness.INSTALL_FILE_LIMIT}')
        body=Path(__file__).with_name('install.sh').read_text()
        self.assertNotIn('> install.log',body)
        for option in ['Dir::Log::Terminal=/dev/null','Dir::Log::History=/dev/null','Dpkg::Options::=--log=/dev/null']:
            self.assertIn(option,body)
        for phase in ('extraction','checksum','base_check','simulation','comparison','policy'):
            self.assertIn('phase='+phase+'\nwrite_status -',body)


if __name__=='__main__':unittest.main()
