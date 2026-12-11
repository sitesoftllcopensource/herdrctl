import contextlib
import hashlib
import io
import json
from pathlib import Path
import ssl
import subprocess
import tarfile
import tempfile
import unittest
import urllib.error
from unittest.mock import patch

import transport

URL='https://github.com/sitesoftllcopensource/herdrctl/releases/download/test/asset.tar'
SECRETS=('-----BEGIN PRIVATE KEY-----synthetic', 'ghp_syntheticSecret123', 'https://release-assets.githubusercontent.com/a?sig=synthetic-secret')

class Response(io.BytesIO):
    status=200

class Opener:
    def __init__(self, body=b'', error=None, status=200):
        self.body=body;self.error=error;self.status=status;self.calls=0
    def open(self, request, timeout):
        self.calls+=1
        assert not request.has_header('Authorization')
        assert timeout==15
        if self.error:raise self.error
        response=Response(self.body);response.status=self.status;return response

def bundle():
    stream=io.BytesIO()
    with tarfile.open(fileobj=stream,mode='w:') as archive:
        member=tarfile.TarInfo('safe');member.size=3;archive.addfile(member,io.BytesIO(b'abc'))
    return stream.getvalue()

class ReportingTests(unittest.TestCase):
    def exercise(self, opener=None, url=URL, size=None, digest=None, manifest=None):
        raw=bundle();opener=opener or Opener(raw)
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);report=root/'result.json';meta=root/'manifest.json'
            meta.write_text(json.dumps(manifest if manifest is not None else {'safe':{'size':3,'sha256':hashlib.sha256(b'abc').hexdigest()}}))
            stdout=io.StringIO();stderr=io.StringIO()
            with contextlib.redirect_stdout(stdout),contextlib.redirect_stderr(stderr):
                rc=transport.transfer(url,root/'asset.tar',len(raw) if size is None else size,
                    hashlib.sha256(raw).hexdigest() if digest is None else digest,root/'inputs',meta,report,opener)
            content=report.read_bytes();result=json.loads(content)
            self.assertLess(len(content),512)
            self.assertEqual(set(result),{'schema_version','status','classification','stage','http_status','bytes_received'})
            self.assertEqual(stdout.getvalue()+stderr.getvalue(),'')
            for marker in SECRETS:self.assertNotIn(marker.encode(),content)
            return rc,result,(root/'asset.tar').exists(),opener.calls

    def test_verified_success(self):
        rc,result,exists,calls=self.exercise()
        self.assertEqual(rc,0);self.assertTrue(exists);self.assertEqual(calls,1)
        self.assertEqual(result,{'schema_version':1,'status':'pass','classification':'verified','stage':'unpack','http_status':200,'bytes_received':len(bundle())})

    def test_url_and_expected_identity_fail_before_network(self):
        for url in ('http://github.com/a','https://evil.test/a','https://u:p@github.com/a','https://github.com:secret/a','https://github.com/a#fragment'):
            rc,result,_,calls=self.exercise(url=url)
            self.assertEqual(result['classification'],'url_validation_failed');self.assertEqual(calls,0)
        rc,result,_,calls=self.exercise(size=0)
        self.assertEqual(result['classification'],'invalid_expected_identity');self.assertEqual(calls,0)

    def test_http_numeric_status_no_response_body_or_headers(self):
        for secret in SECRETS:
            for status in (403,404,429,500):
                error=urllib.error.HTTPError(secret,status,secret,{'Location':secret},io.BytesIO(secret.encode()))
                rc,result,exists,calls=self.exercise(Opener(error=error))
                self.assertEqual(result['classification'],'http_failure');self.assertEqual(result['http_status'],status)
                self.assertFalse(exists);self.assertEqual(calls,1)
        rc,result,exists,_=self.exercise(Opener(b'secret',status=403))
        self.assertEqual(result['http_status'],403);self.assertFalse(exists)

    def test_tls_network_and_timeout_without_exception_text(self):
        for secret in SECRETS:
            for error,classification in ((TimeoutError(secret),'network_timeout'),
                 (urllib.error.URLError(TimeoutError(secret)),'network_timeout'),
                 (ssl.SSLError(secret),'tls_failure'),
                 (urllib.error.URLError(ssl.SSLError(secret)),'tls_failure'),
                 (urllib.error.URLError(secret),'network_failure'),
                 (RuntimeError(secret),'internal_failure')):
                rc,result,exists,calls=self.exercise(Opener(error=error))
                self.assertEqual(result['classification'],classification);self.assertEqual(result['stage'],'download')
                self.assertFalse(exists);self.assertEqual(calls,1)

    def test_short_oversized_and_hash_mismatch_remove_partial(self):
        for body,size,digest,classification in ((b'ab',3,hashlib.sha256(b'abc').hexdigest(),'size_mismatch'),
              (b'abcd',3,hashlib.sha256(b'abc').hexdigest(),'size_mismatch'),
              (b'xyz',3,hashlib.sha256(b'abc').hexdigest(),'hash_mismatch')):
            rc,result,exists,_=self.exercise(Opener(body),size=size,digest=digest)
            self.assertEqual(result['classification'],classification);self.assertFalse(exists)
            self.assertLessEqual(result['bytes_received'],size+1)

    def test_unpack_validation_is_separate(self):
        for manifest in ({},{'safe':{'size':4,'sha256':'0'*64}},{'safe':{'size':3,'sha256':'0'*64}},[]):
            rc,result,exists,_=self.exercise(manifest=manifest)
            self.assertEqual(result['classification'],'unpack_validation_failed');self.assertEqual(result['stage'],'unpack')
            self.assertTrue(exists)
        raw=b'not a tar'
        rc,result,_,_=self.exercise(Opener(raw),size=len(raw),digest=hashlib.sha256(raw).hexdigest())
        self.assertEqual(result['classification'],'unpack_validation_failed')

    def test_existing_target_not_deleted(self):
        with tempfile.TemporaryDirectory() as directory:
            target=Path(directory)/'asset';target.write_bytes(b'preserve')
            with self.assertRaises(FileExistsError):
                transport.download(URL,target,3,hashlib.sha256(b'abc').hexdigest(),Opener(b'abc'))
            self.assertEqual(target.read_bytes(),b'preserve')

    def test_interruption_keeps_stage_checkpoint(self):
        class Interrupted(BaseException):pass
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);report=root/'result.json'
            with self.assertRaises(Interrupted):
                transport.transfer(URL,root/'asset',3,hashlib.sha256(b'abc').hexdigest(),root/'inputs',root/'meta',report,Opener(error=Interrupted()))
            result=json.loads(report.read_text())
            self.assertEqual(result['status'],'incomplete');self.assertEqual(result['stage'],'download')
            self.assertEqual(result['classification'],'interrupted_or_unfinished')

    def test_event_input_bounded_and_never_echoed(self):
        with tempfile.TemporaryDirectory() as directory:
            event=Path(directory)/'event.json'
            event.write_text(json.dumps({'inputs':{'asset_url':URL}}))
            self.assertEqual(transport.event_url(event),URL)
            for content in (b'x'*65537,b'not json',b'{}',b'{"inputs":{"asset_url":123}}'):
                event.write_bytes(content)
                with self.assertRaisesRegex(ValueError,'event_input'):
                    transport.event_url(event)
        workflow=Path(__file__).with_name('install-workflow.yml').read_text()
        self.assertNotIn('ASSET_URL:',workflow)
        self.assertNotIn('${{ inputs.asset_url }}',workflow)
        self.assertIn('transfer-event "$GITHUB_EVENT_PATH"',workflow)

    def test_read_timeout_removes_owned_partial(self):
        class PartialResponse(Response):
            def read(self, limit):
                if self.tell():raise TimeoutError(SECRETS[0])
                return super().read(1)
        class PartialOpener(Opener):
            def open(self, request, timeout):
                self.calls+=1
                return PartialResponse(b'abc')
        rc,result,exists,calls=self.exercise(PartialOpener(),size=3,digest=hashlib.sha256(b'abc').hexdigest())
        self.assertEqual(result['classification'],'network_timeout')
        self.assertEqual(result['bytes_received'],1);self.assertFalse(exists);self.assertEqual(calls,1)

    def test_redirect_allowlist_not_broadened(self):
        self.assertEqual(transport.HOSTS,{'github.com','release-assets.githubusercontent.com'})
        for secret in SECRETS:
            with self.assertRaises(ValueError):
                transport.Redirects().redirect_request(None,None,302,secret,{'Location':secret},'https://evil.test/'+secret)

    def test_workflow_initializes_outside_checkout_before_any_failure(self):
        workflow=Path(__file__).with_name('install-workflow.yml').read_text()
        self.assertLess(workflow.index('Initialize fixed-schema transport evidence'),workflow.index('actions/checkout@'))
        self.assertIn('${{ runner.temp }}/offline-transport-export/result.json',workflow)
        self.assertIn('transport.py transfer',workflow)
        self.assertIn('timeout 120 env -i',workflow)
        self.assertIn('          path: ${{ runner.temp }}/offline-transport-export/result.json',workflow)
        self.assertNotIn('inputs/harness.py',workflow)
        self.assertNotIn('One isolated offline installation',workflow)
        init=workflow.split('      - name: Initialize fixed-schema transport evidence\n        run: |\n')[1].split('      - uses:')[0]
        shell='\n'.join(line[10:] for line in init.splitlines())
        with tempfile.TemporaryDirectory() as directory:
            subprocess.run(['sh','-c',shell],env={'PATH':'/usr/bin:/bin','RUNNER_TEMP':directory},check=True,capture_output=True)
            result=json.loads((Path(directory)/'offline-transport-export/result.json').read_text())
            self.assertEqual(result['stage'],'initialization');self.assertEqual(result['status'],'incomplete')

if __name__=='__main__':unittest.main()
