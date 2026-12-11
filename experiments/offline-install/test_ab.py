"""Only synthetic tools/data or mocked Docker. Never invoke native APT/dpkg."""
import ast
import hashlib
import io
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import ab_harness as h

HERE=Path(__file__).parent
BODY=(HERE/'ab_simulation.sh').read_text()
SECRET=b'ghp_SYNTHETIC_not_a_real_credential'


def inventory():
    return [{'package':f'pkg{i:02}','version':'1:2.0-1' if i<5 else '2.0-1',
        'architecture':'amd64' if i%2 else 'all','size':3,'sha256':hashlib.sha256(b'abc').hexdigest()} for i in range(51)]


def archive(data):
    out=io.BytesIO()
    with tarfile.open(fileobj=out,mode='w:') as tar:
        member=tarfile.TarInfo('status.tsv');member.size=len(data);tar.addfile(member,io.BytesIO(data))
    return out.getvalue()


class MappingTests(unittest.TestCase):
    def test_epoch_names_from_identity_not_pool_basename(self):
        inv=inventory()
        for item in inv:item['filename']='pool/irrelevant-do-not-use.deb'
        rows=h.cache_map(inv).decode().splitlines()
        self.assertEqual(len(rows),51)
        self.assertEqual(len(set(row.split('\t')[1] for row in rows)),51)
        self.assertIn('pkg00_1%3a2.0-1_all.deb',rows[0])
        self.assertIn('pkg01_1%3a2.0-1_amd64.deb',rows[1])
        self.assertNotIn('irrelevant', '\n'.join(rows))
        self.assertTrue(rows[0].endswith('pkg00=1:2.0-1'))

    def test_duplicate_missing_and_hostile_metadata_fail(self):
        cases=[]
        cases.append(inventory()[:-1]);dup=inventory();dup[1]=dup[0];cases.append(dup)
        for field,value in [('package','../secret'),('version','1\nsecret'),('size',True),('sha256','secret'),('architecture','arm64')]:
            inv=inventory();inv[0][field]=value;cases.append(inv)
        for inv in cases:
            with self.assertRaises(ValueError):h.cache_map(inv)

    def test_mock_staging_authenticates_map_with_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);work=root/'work';work.mkdir();(root/'debs').mkdir()
            inv=inventory();(root/'inventory.json').write_text(json.dumps({'archives':inv}))
            for i in range(51):(root/f'debs/{i:03}.deb').write_bytes(b'abc')
            for name in ('apt.conf','base.tsv','selected-expected.tsv','archive-fields-expected.tsv'):(root/name).write_bytes(b'synthetic')
            def build(contents,target):
                payload=target/'payload';payload.mkdir()
                sources=''.join('deb [check-valid-until=no signed-by=/tmp/solver/keyring.gpg] https://snapshot.ubuntu.com/ubuntu/20261206T000000Z '+s+' main universe\n' for s in ('noble','noble-updates','noble-security'))
                (payload/'sources.list').write_text(sources)
                (payload/'SHA256SUMS').write_bytes(b'replaced')
            with patch.object(h,'read_bundle',return_value={}),patch.object(h,'build_input',side_effect=build):
                path=h.stage_input(root,work)
            with tarfile.open(path) as tar:
                mapping=tar.extractfile('cache-map.tsv').read()
                self.assertEqual(mapping,h.cache_map(inv))
                self.assertIn(hashlib.sha256(mapping).hexdigest().encode()+b'  cache-map.tsv\n',tar.extractfile('SHA256SUMS').read())



class ProtocolTests(unittest.TestCase):
    def test_strict_variant_and_validation_gates(self):
        status=b'empty\tsimulation\t100\t1\t51\t1\t1\t100\t-\n'
        phase,code,report=h.parse_ab_status(status,'empty')
        self.assertEqual((phase,code,report['simulation_exit']),('simulation',100,100))
        for bad in [status.replace(b'empty',b'populated'),status.replace(b'\t51\t',b'\t50\t'),
                    status.replace(b'\t1\t51',b'\t0\t51'),status.replace(b'100',b'256'),status[:-1],b'x'*129,
                    b'empty\tcomplete\t0\t1\t51\t1\t1\t100\t1\n']:
            with self.assertRaises(ValueError):h.parse_ab_status(bad,'empty')

    def test_output_categories_unknown_and_oversize(self):
        for message,category in h.SIMULATION_ERRORS.items():self.assertEqual(h.classify_simulation_output(message+b'\n'),category)
        for raw in [SECRET,b'\xff',b'E: unknown',b'x'*(h.LOG_LIMIT+1)]:self.assertEqual(h.classify_simulation_output(raw),'unknown')

    def test_export_revalidation_only_fixed_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            result={**h.blank('empty'),'classification':SECRET.decode(),'simulation_category':SECRET.decode(),
                'simulation_exit':True,'archive_count':999,'apt_version_match':SECRET.decode(),'extra':SECRET.decode()}
            h.save_report(Path(directory),result)
            data=(Path(directory)/'empty.json').read_bytes();self.assertNotIn(SECRET,data);self.assertLess(len(data),512)
            actual=json.loads(data);self.assertEqual(set(actual),set(h.blank('empty')))
            self.assertIsNone(actual['simulation_exit']);self.assertFalse(actual['apt_version_match'])


class ContainerMockTests(unittest.TestCase):
    def run_case(self,status,code=100,cleanup=0,missing=False,error=None):
        calls=[]
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'ab_simulation.sh').write_text('true')
            def execute(command,**kwargs):
                calls.append(command)
                if command[1]=='run':
                    if error:raise ValueError(error)
                    return code,b'E: Unable to fetch some archives, maybe run apt-get update or try with --fix-missing?\n'+SECRET+b'\n'
                if command[1]=='cp':return (1,SECRET) if missing else (0,archive(status))
                return cleanup,SECRET
            result=h.run_variant(root,root,root/'unused','empty',execute)
        self.assertEqual(calls[-1][:3],['docker','rm','-f'])
        self.assertEqual(calls[0][3],calls[-1][3])
        self.assertNotIn(SECRET,json.dumps(result).encode())
        return result,calls

    def test_simulation_only_failure_and_cleanup(self):
        status=b'empty\tsimulation\t100\t1\t51\t1\t1\t100\t-\n'
        result,calls=self.run_case(status)
        self.assertEqual(result['classification'],'simulation_failed')
        self.assertEqual(result['simulation_category'],'archives_unavailable')
        self.assertIsNone(result['exact_selection_match']);self.assertEqual(result['cleanup'],'removed')
        self.assertEqual(len([c for c in calls if c[1]=='cp']),1)
        result,_=self.run_case(status,cleanup=1)
        self.assertEqual(result['classification'],'cleanup_failed');self.assertEqual(result['simulation_exit'],100)

    def test_native_mismatch_missing_status_limits_stop(self):
        result,_=self.run_case(b'empty\tnative_names\t1\t1\t51\t1\t0\t-\t-\n',code=1)
        self.assertEqual(result['classification'],'native_names_failed');self.assertIsNone(result['simulation_exit'])
        result,_=self.run_case(b'',missing=True);self.assertEqual(result['classification'],'evidence_capture')
        for error in ('time_limit','output_limit','disk_limit','supervisor_interrupted'):
            result,_=self.run_case(b'',error=error);self.assertEqual(result['classification'],error)

    def test_two_clean_variants_and_preserved_early_report(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);calls=[]
            def run(r,w,p,variant):
                calls.append(variant)
                result=h.blank(variant);result.update(classification='simulation_failed',cleanup='removed',simulation_exit=100)
                if variant=='populated':raise ValueError('supervisor_interrupted')
                return result
            rc=h.report_run(root,root/'work',root/'out',prepare=lambda *a:root/'synthetic',run=run)
            self.assertEqual(calls,['empty','populated']);self.assertEqual(rc,1)
            self.assertEqual(json.loads((root/'out/empty.json').read_text())['simulation_exit'],100)
            self.assertEqual(json.loads((root/'out/populated.json').read_text())['classification'],'supervisor_interrupted')
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);calls=[]
            def run(r,w,p,v):calls.append(v);return {**h.blank(v),'classification':'native_names_failed','cleanup':'removed'}
            h.report_run(root,root/'w',root/'out',prepare=lambda *a:root/'s',run=run)
            self.assertEqual(calls,['empty'])
            self.assertEqual(json.loads((root/'out/populated.json').read_text())['classification'],'skipped')


class SyntheticShellTests(unittest.TestCase):
    def run_script(self,variant,native_mode='valid'):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'debs').mkdir();(root/'cache/archives/partial').mkdir(parents=True)
            mapping=h.cache_map(inventory());(root/'cache-map.tsv').write_bytes(mapping)
            expected=''.join(f'pkg{i:02}\t'+('1:2.0-1' if i<5 else '2.0-1')+'\n' for i in range(51))
            (root/'selected-expected.tsv').write_text(expected)
            for i in range(51):(root/f'debs/{i:03}.deb').write_bytes(b'abc')
            # Native APT never runs: this Python-only fake prints synthetic URI
            # records or a synthetic simulation. Invocation flags are recorded.
            stub=root/'apt-get'
            stub.write_text('#!'+sys.executable+'\n'+'''import pathlib,sys,json
root=pathlib.Path.cwd()
with (root/'calls').open('a') as f:f.write(json.dumps(sys.argv[1:])+'\\n')
if '--print-uris' in sys.argv:
    mode='''+repr(native_mode)+'''
    if mode=='selection_mismatch':(root/'mismatch').write_text('synthetic')
    rows=(root/'cache-map.tsv').read_text().splitlines()
    if mode=='malformed':print('secret unknown output');sys.exit(0)
    if mode=='missing':rows=rows[:-1]
    if mode=='duplicate':rows[-1]=rows[0]
    if mode=='oversized':print('x'*(5*1024*1024));sys.exit(0)
    for row in rows:
        source,name,size,sha,selector=row.split('\\t')
        if mode=='wrong_name':name='guessed.deb'
        if mode=='wrong_hash':sha='0'*64
        print("'https://snapshot.ubuntu.com/ubuntu/20261206T000000Z/pool/synthetic.deb'",name,size,'SHA256:'+sha)
    sys.exit(0)
if '--simulate' not in sys.argv:sys.exit(99)
if len(list((root/'cache/archives').glob('*.deb')))!=51:
    print('E: Unable to fetch some archives, maybe run apt-get update or try with --fix-missing?',file=sys.stderr)
    sys.exit(100)
print('1 upgraded, 50 newly installed, 0 to remove and 7 not upgraded.')
for row in (root/'selected-expected.tsv').read_text().splitlines():
    name,version=row.split('\\t')
    if (root/'mismatch').exists():version='999'
    print('Inst '+name+' ('+version+' Local [amd64])')
''')
            stub.chmod(0o700)
            prefix=BODY.split('mkdir -p /tmp/input')[0].replace('evidence=/var/lib/offline-cache-evidence','evidence='+str(root/'evidence'))
            block=BODY[BODY.index('phase=native_names\n'):].replace('/tmp/input/debs/',str(root/'debs')+'/')
            script='variant='+variant+'\n'+prefix+'\napt_match=1\narchive_count=51\nhash_match=1\nPATH='+str(root)+':/usr/bin:/bin\n'+block
            def limits():resource.setrlimit(resource.RLIMIT_CORE,(0,0))
            process=subprocess.run(['sh','-c',script],cwd=root,capture_output=True,preexec_fn=limits)
            phase,code,status=h.parse_ab_status((root/'evidence/status.tsv').read_bytes(),variant)
            calls=[json.loads(line) for line in (root/'calls').read_text().splitlines()]
            count=len(list((root/'cache/archives').glob('*.deb')))
            return process.returncode,phase,status,calls,count

    def test_only_population_differs_and_simulation_arguments_identical(self):
        empty=self.run_script('empty');populated=self.run_script('populated')
        self.assertEqual(empty[0],100);self.assertEqual(populated[0],0)
        self.assertEqual((empty[4],populated[4]),(0,51))
        self.assertIsNone(empty[2]['exact_selection_match']);self.assertTrue(populated[2]['exact_selection_match'])
        for result in (empty,populated):
            args=result[3][-1]
            self.assertEqual(args[:5],['--simulate','--no-download','--no-remove','--no-install-recommends','install'])
            self.assertEqual([Path(v).name for v in args[5:]],[f'{i:03}.deb' for i in range(51)])
            self.assertEqual(result[3][0][:4],['--print-uris','-o','Acquire::ForceHash=SHA256','download'])
        self.assertEqual(empty[3][0],populated[3][0])

    def test_native_unknown_malformed_missing_duplicate_mismatch_oversize_stop(self):
        for mode in ('malformed','missing','duplicate','wrong_name','wrong_hash','oversized'):
            with self.subTest(mode=mode):
                code,phase,status,calls,count=self.run_script('populated',mode)
                self.assertNotEqual(code,0);self.assertEqual(phase,'native_names')
                self.assertIsNone(status['simulation_exit']);self.assertEqual(len(calls),1);self.assertEqual(count,0)

    def test_selection_mismatch_fails_without_install_path(self):
        code,phase,status,calls,count=self.run_script('populated','selection_mismatch')
        self.assertNotEqual(code,0)
        self.assertEqual(phase,'selection')
        self.assertEqual(status['simulation_exit'],0)
        self.assertFalse(status['exact_selection_match'])
        self.assertEqual(len(calls),2)

    def test_no_installation_or_package_script_path(self):
        subprocess.run(['sh','-n'],input=BODY.encode(),check=True)
        commands=[line for line in BODY.splitlines() if line.startswith('apt-get ')]
        self.assertEqual(len(commands),2)
        self.assertTrue(commands[0].startswith('apt-get --print-uris '))
        self.assertTrue(commands[1].startswith('apt-get --simulate --no-download --no-remove '))
        for forbidden in ('apt-get -y','dpkg -i','dpkg --unpack','policy-rc.d','systemctl','service '):self.assertNotIn(forbidden,BODY)
        tree=ast.parse((HERE/'ab_harness.py').read_text())
        imports=[n.module for n in ast.walk(tree) if isinstance(n,ast.ImportFrom)]
        self.assertNotIn('harness',imports)
        self.assertNotIn('install.sh',(HERE/'ab_harness.py').read_text())
        command=h.docker_command('synthetic','true')
        self.assertEqual(command[command.index('--network')+1],'none')
        self.assertEqual(command[command.index('--ulimit')+1],'fsize=208369664:208369664')
        for flag in ('--privileged','--mount','-v'):self.assertNotIn(flag,command)


if __name__=='__main__':unittest.main()
