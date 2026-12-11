"""Synthetic/mock-only tests: never invoke real APT, package tools or Docker."""
import hashlib
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import harness
import test_diagnostic


class SimulationTests(unittest.TestCase):
    def test_fixed_categories_unknown_malformed_and_oversized(self):
        for line, category in harness.SIMULATION_ERRORS.items():
            self.assertEqual(harness.classify_simulation_output(line+b'\n'), category)
            self.assertEqual(harness.classify_simulation_output(b'public notice\n'+line+b'\n'), category)
        known=next(iter(harness.SIMULATION_ERRORS))
        for data in (b'', b'E: unrecognized\n', known+b' secret suffix\n',
                     known+b'\nE: unknown second error\n', b'\x00'+known,
                     b'\xff'+known, known+b'\r\n', b'x'*(harness.LOG_LIMIT+1),
                     b'\n'.join(harness.SIMULATION_ERRORS), 'not bytes'):
            self.assertEqual(harness.classify_simulation_output(data),'unknown')

    def test_simulation_failure_preserved_and_never_exports_raw(self):
        helper=test_diagnostic.PhaseEvidenceTests()
        for line,category in list(harness.SIMULATION_ERRORS.items())+[(b'E: fake unknown token','unknown')]:
            output=b'\n'.join(test_diagnostic.DisclosureTests.SECRETS)+b'\n'+line+b'\n'
            for cleanup in (0,1):
                rc,result,calls=helper.exercise(code=100,status=b'simulation\t100\t-\t-\t100\n',output=output,cleanup=cleanup)
                self.assertEqual(rc,1)
                self.assertEqual(result['classification'],'cleanup_failed_requires_vm_teardown' if cleanup else 'simulation_failed')
                self.assertEqual(result['prior_failure'],'simulation_failed' if cleanup else 'none')
                self.assertEqual(result['simulation_error_category'],category)
                self.assertEqual(result['simulation_exit_code'],100)
                self.assertIsNone(result['install_exit_code'])
                self.assertEqual([c[2].split('/')[-1] for c in calls if c[1]=='cp'],['status.tsv'])
                for secret in test_diagnostic.DisclosureTests.SECRETS:
                    self.assertNotIn(secret,json.dumps(result).encode())

    def test_comparison_policy_and_malformed_status_stay_distinct(self):
        helper=test_diagnostic.PhaseEvidenceTests()
        for phase in ('comparison','policy'):
            rc,result,_=helper.exercise(code=1,status=(phase+'\t1\t-\t-\t0\n').encode())
            self.assertEqual(result['classification'],phase+'_failed')
            self.assertEqual(result['simulation_exit_code'],0)
            self.assertEqual(result['simulation_error_category'],'none')
        for status in (b'simulation\t100\t-\t-\n', b'simulation\t100\t-\t-\t256\n',
                       b'simulation\t100\t-\t-\tsecret\n', b'x'*129):
            rc,result,calls=helper.exercise(code=100,status=status)
            self.assertEqual(rc,1)
            self.assertIsNone(result['simulation_exit_code'])
            self.assertEqual(result['simulation_error_category'],'none')

    def test_shell_stub_records_simulation_exit_and_stops_before_comparison(self):
        body=Path(__file__).with_name('install.sh').read_text()
        prefix=body.split('mkdir -p /tmp/input')[0]
        block=body[body.index('phase=simulation\n'):body.index('phase=comparison\n')]
        for code in (0,1,100,153):
            with tempfile.TemporaryDirectory() as directory:
                root=Path(directory)
                script=prefix.replace('evidence=/var/lib/offline-install-evidence','evidence='+str(root/'evidence'))
                # A synthetic executable shadows apt-get; no package tool is invoked.
                stub=root/'apt-get'
                stub.write_text('#!/bin/sh\nprintf "synthetic output\\n"\nexit '+str(code)+'\n')
                stub.chmod(0o700)
                script+='\nPATH='+str(root)+':/usr/bin:/bin\n'
                script+=block+'\nprintf reached > next-gate\n'
                process=subprocess.run(['sh','-c',script],cwd=root,capture_output=True)
                self.assertEqual(process.returncode,code)
                status=harness.parse_status((root/'evidence/status.tsv').read_bytes())
                self.assertEqual(status['phase'],'simulation')
                self.assertEqual(status['simulation_exit_code'],code)
                self.assertEqual(status['script_exit_code'],code)
                self.assertEqual((root/'next-gate').exists(),code==0)

    def test_staging_relocates_exact_sources_before_checksums(self):
        sources=''.join('deb [check-valid-until=no signed-by=/tmp/solver/keyring.gpg] https://snapshot.ubuntu.com/ubuntu/20261206T000000Z '+s+' main universe\n' for s in ('noble','noble-updates','noble-security'))
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);work=root/'work';work.mkdir();(root/'debs').mkdir()
            data=b'synthetic-not-a-package';digest=hashlib.sha256(data).hexdigest()
            for i in range(51):(root/f'debs/{i:03}.deb').write_bytes(data)
            (root/'inventory.json').write_text(json.dumps({'archives':[{'package':f'pkg{i:02}','version':'1.0','architecture':'all','size':len(data),'sha256':digest} for i in range(51)]}))
            for name in ('apt.conf','base.tsv','selected-expected.tsv','archive-fields-expected.tsv'):(root/name).write_text('synthetic')
            def prepare(contents,target):
                payload=target/'payload';payload.mkdir()
                (payload/'sources.list').write_text(sources)
                (payload/'keyring.gpg').write_bytes(b'synthetic-keyring')
                (payload/'SHA256SUMS').write_text('replaced')
            with patch.object(harness,'read_bundle',return_value={}),patch.object(harness,'build_input',side_effect=prepare):
                archive=harness.stage_input(root,work)
            with tarfile.open(archive) as tar:
                new=tar.extractfile('sources.list').read()
                sums=tar.extractfile('SHA256SUMS').read()
                self.assertEqual(new,sources.replace('/tmp/solver/','/tmp/input/').encode())
                self.assertIn(hashlib.sha256(new).hexdigest().encode()+b'  sources.list\n',sums)
                self.assertEqual(tar.extractfile('keyring.gpg').read(),b'synthetic-keyring')
            for invalid in (sources+'# extra\n',sources.replace('signed-by','trusted'),sources.replace('https:','http:')):
                path=root/'bad-sources';path.write_text(invalid)
                with self.assertRaisesRegex(ValueError,'source_config'):harness.relocate_sources(path)
                self.assertEqual(path.read_text(),invalid)

    def test_report_revalidates_category_and_simulation_exit(self):
        for invalid in ('ghp_fakeSecret',{'bad':'value'},None):
            with tempfile.TemporaryDirectory() as directory:
                def operation(*args):
                    raise harness.DiagnosticFailure('simulation_failed',{'phase':'simulation',
                        'simulation_exit_code':True,'simulation_error_category':invalid})
                path=Path(directory)/'export'
                self.assertEqual(harness.report_run('unused','unused',path,operation),1)
                result=json.loads((path/'result.json').read_text())
                self.assertEqual(result['schema_version'],3)
                self.assertEqual(result['simulation_error_category'],'none')
                self.assertIsNone(result['simulation_exit_code'])

    def test_flags_and_gate_order_preserved(self):
        body=Path(__file__).with_name('install.sh').read_text()
        self.assertIn('apt-get --simulate --no-download --no-remove --no-install-recommends install "$@" > simulation.txt',body)
        self.assertIn('--no-download --no-remove --no-install-recommends install "$@")',body)
        positions=[body.index(s) for s in ('phase=simulation','phase=comparison','cmp selected.tsv','phase=policy','phase=install')]
        self.assertEqual(positions,sorted(positions))
        self.assertNotIn('allow-unauthenticated',body)
        self.assertNotIn('trusted=yes',body)
        subprocess.run(['sh','-n'],input=body.encode(),check=True)


if __name__=='__main__':unittest.main()
