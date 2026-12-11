"""Synthetic-only cache integration tests. No real APT, dpkg or Docker."""
import hashlib
import json
import resource
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import harness as h
import test_diagnostic

HERE=Path(__file__).parent
BODY=(HERE/'install.sh').read_text()

def inventory():
    return [{'package':f'pkg{i:02}','version':'1:2.0+3-1' if i<5 else '2.0-1',
        'architecture':'amd64' if i%2 else 'all','size':3,'sha256':hashlib.sha256(b'abc').hexdigest()} for i in range(51)]

class MappingTests(unittest.TestCase):
    def test_epoch_names_from_identity_not_pool_basename(self):
        inv=inventory()
        for item in inv:item['filename']='pool/irrelevant-do-not-use.deb'
        rows=h.cache_map(inv).decode().splitlines()
        self.assertEqual(len(rows),51)
        self.assertEqual(len(set(row.split('\t')[1] for row in rows)),51)
        self.assertIn('pkg00_1%3a2.0+3-1_all.deb',rows[0])
        self.assertIn('pkg01_1%3a2.0+3-1_amd64.deb',rows[1])
        self.assertNotIn('irrelevant', '\n'.join(rows))
        self.assertTrue(rows[0].endswith('pkg00=1:2.0+3-1'))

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



class ShellGates(unittest.TestCase):
    def exercise(self, mode='valid'):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            (root/'debs').mkdir(); (root/'cache/archives/partial').mkdir(parents=True)
            inv=inventory()
            (root/'cache-map.tsv').write_bytes(h.cache_map(inv))
            (root/'selected-expected.tsv').write_text(''.join(x['package']+'\t'+x['version']+'\n' for x in inv))
            for i in range(51): (root/f'debs/{i:03}.deb').write_bytes(b'abc')
            if mode=='dirty_cache': (root/'cache/archives/unexpected').write_text('synthetic')
            if mode=='corrupt_archive': (root/'debs/000.deb').write_bytes(b'bad')
            stub=root/'apt-get'
            stub.write_text('#!'+sys.executable+'\n'+'''import pathlib,sys,json
root=pathlib.Path.cwd()
mode='''+repr(mode)+'''
with (root/'calls').open('a') as f:f.write(json.dumps(sys.argv[1:])+'\\n')
if '--print-uris' in sys.argv:
    if mode=='native_exit':sys.exit(100)
    if mode=='malformed':print('secret invalid output');sys.exit(0)
    rows=(root/'cache-map.tsv').read_text().splitlines()
    if mode=='missing':rows=rows[:-1]
    if mode=='duplicate':rows[-1]=rows[0]
    if mode=='oversized':print('x'*(5*1024*1024));sys.exit(0)
    for row in rows:
        source,name,size,sha,selector=row.split('\\t')
        if mode=='wrong_name':name='guessed.deb'
        if mode=='wrong_size':size='999'
        if mode=='wrong_hash':sha='0'*64
        if mode=='unknown_character':name=name.replace('.deb','~.deb')
        print("'https://snapshot.ubuntu.com/ubuntu/20261206T000000Z/pool/synthetic.deb'",name,size,'SHA256:'+sha)
    sys.exit(0)
# Never run an installation: this fake rejects every non-simulation command.
if '--simulate' not in sys.argv:sys.exit(99)
if mode=='simulation_exit':sys.exit(100)
assert len(list((root/'cache/archives').glob('*.deb')))==51
print('1 upgraded, 50 newly installed, 0 to remove and '+('8' if mode=='wrong_summary' else '7')+' not upgraded.')
if mode=='removal':print('Remv unexpected [1]')
for row in (root/'selected-expected.tsv').read_text().splitlines():
    name,version=row.split('\\t')
    if mode=='wrong_selection':version='999'
    print('Inst '+name+' ('+version+' Local [amd64])')
''')
            stub.chmod(0o700)
            prefix=BODY.split('mkdir -p /tmp/input')[0].replace('evidence=/var/lib/offline-install-evidence','evidence='+str(root/'evidence'))
            # Execute exact native/cache/simulation/comparison block only; truncate
            # BEFORE policy creation and installation, replacing them with a marker.
            block=BODY[BODY.index('phase=native_names\n'):BODY.index('phase=policy\n')]
            block=block.replace('/tmp/input/debs/',str(root/'debs')+'/')
            script=prefix+'\nPATH='+str(root)+':/usr/bin:/bin\n'+block+'\nprintf reached > eligible-for-install\n'
            def limits(): resource.setrlimit(resource.RLIMIT_CORE,(0,0))
            run=subprocess.run(['sh','-c',script],cwd=root,capture_output=True,preexec_fn=limits)
            calls=[json.loads(x) for x in (root/'calls').read_text().splitlines()]
            status=h.parse_status((root/'evidence/status.tsv').read_bytes())
            linked=[(root/f'debs/{i:03}.deb').stat().st_ino==(root/'cache/archives'/row.split('\t')[1]).stat().st_ino for i,row in enumerate(h.cache_map(inv).decode().splitlines()) if (root/'cache/archives'/row.split('\t')[1]).exists()]
            return run.returncode,status,calls,(root/'eligible-for-install').exists(),linked

    def test_only_verified_names_and_bytes_reach_simulation_with_same_local_arguments(self):
        code,status,calls,reached,linked=self.exercise()
        self.assertEqual(code,0); self.assertTrue(reached); self.assertEqual(linked,[True]*51)
        self.assertEqual(status['simulation_exit_code'],0)
        self.assertEqual(calls[0][:4],['--print-uris','-o','Acquire::ForceHash=SHA256','download'])
        self.assertEqual(calls[0][4:],[x['package']+'='+x['version'] for x in inventory()])
        self.assertEqual(calls[1][:5],['--simulate','--no-download','--no-remove','--no-install-recommends','install'])
        self.assertEqual([Path(x).name for x in calls[1][5:]],[f'{i:03}.deb' for i in range(51)])
        self.assertEqual(len(calls),2)

    def test_native_failures_stop_before_cache_simulation_and_install(self):
        for mode in ('native_exit','malformed','missing','duplicate','oversized','wrong_name','wrong_size','wrong_hash','unknown_character'):
            with self.subTest(mode=mode):
                code,status,calls,reached,linked=self.exercise(mode)
                self.assertNotEqual(code,0); self.assertFalse(reached); self.assertEqual(linked,[])
                self.assertEqual(status['phase'],'native_names'); self.assertIsNone(status['simulation_exit_code'])
                self.assertIsNone(status['install_exit_code']); self.assertEqual(len(calls),1)

    def test_cache_failures_stop_before_simulation_and_install(self):
        for mode in ('dirty_cache','corrupt_archive'):
            code,status,calls,reached,linked=self.exercise(mode)
            self.assertNotEqual(code,0); self.assertFalse(reached)
            self.assertEqual(status['phase'],'cache_setup'); self.assertEqual(len(calls),1)
            self.assertIsNone(status['simulation_exit_code']); self.assertIsNone(status['install_exit_code'])

    def test_simulation_and_exact_selection_failures_prevent_install(self):
        for mode in ('simulation_exit','wrong_selection','wrong_summary','removal'):
            code,status,calls,reached,linked=self.exercise(mode)
            self.assertNotEqual(code,0); self.assertFalse(reached); self.assertEqual(len(calls),2)
            self.assertEqual(status['phase'],'simulation' if mode=='simulation_exit' else 'comparison')
            self.assertIsNone(status['install_exit_code'])

    def test_all_51_preserved_identities_with_synthetic_payloads(self):
        rows=[line.split('\t') for line in (HERE/'archive-fields-expected.tsv').read_text().splitlines()]
        inv=[{'package':n,'version':v,'architecture':a,'size':3,'sha256':hashlib.sha256(b'abc').hexdigest()} for n,v,a in rows]
        self.assertEqual(len(inv),51)
        self.assertEqual(sum('%3a' in row.split('\t')[1] for row in h.cache_map(inv).decode().splitlines()),5)
        with patch(__name__+'.inventory',return_value=inv):
            code,status,calls,reached,linked=self.exercise()
        self.assertEqual(code,0);self.assertTrue(reached);self.assertEqual(linked,[True]*51)

    def test_shell_syntax_and_preserved_limits_and_gate_order(self):
        subprocess.run(['sh','-n'],input=BODY.encode(),check=True)
        positions=[BODY.index(x) for x in ('phase=native_names','phase=cache_setup','phase=simulation','phase=comparison','phase=policy','phase=install','phase=state_capture','phase=audit')]
        self.assertEqual(positions,sorted(positions))
        for literal in ('ulimit -S -f 8192','ulimit -S -f 143319','ulimit -S -f 406972','exit 101','--no-download --no-remove --no-install-recommends install "$@")'):
            self.assertIn(literal,BODY)
        command=h.docker_command('synthetic','true')
        self.assertEqual(command[command.index('--network')+1],'none')
        self.assertEqual(command[command.index('--ulimit')+1],'fsize=208369664:208369664')
        for forbidden in ('--privileged','--mount','-v'):self.assertNotIn(forbidden,command)

class ReportGates(unittest.TestCase):
    def test_new_phases_fail_closed_preserve_null_install_and_cleanup(self):
        helper=test_diagnostic.PhaseEvidenceTests()
        for phase in ('native_names','cache_setup'):
            for cleanup in (0,1):
                code,report,calls=helper.exercise(code=42,status=(phase+'\t42\t-\t-\t-\n').encode(),cleanup=cleanup)
                self.assertEqual(code,1)
                self.assertEqual(report['classification'],'cleanup_failed_requires_vm_teardown' if cleanup else phase+'_failed')
                self.assertIsNone(report['install_exit_code']); self.assertIsNone(report['simulation_exit_code'])
                self.assertEqual([c[2].split('/')[-1] for c in calls if c[1]=='cp'],['status.tsv'])
                self.assertLess(len(json.dumps(report)),512)

if __name__=='__main__':unittest.main()
