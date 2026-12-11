"""Anonymous, bounded public-asset transport and exact flat-file unpacking."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import tarfile
import urllib.error
import urllib.parse
import urllib.request

MAX_ASSET = 81 * 1024 * 1024
HOSTS = {'github.com', 'release-assets.githubusercontent.com'}


def validate_url(url, initial=False):
    parsed = urllib.parse.urlsplit(url)
    if (parsed.scheme != 'https' or parsed.hostname not in HOSTS or parsed.username or parsed.password
            or parsed.port not in (None, 443) or parsed.fragment):
        raise ValueError('asset_origin')
    if initial and (parsed.hostname != 'github.com' or parsed.query
                    or not parsed.path.startswith('/sitesoftllcopensource/herdrctl/releases/download/')):
        raise ValueError('asset_path')
    return url


class Redirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        validate_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download(url, target, expected_size, expected_digest, opener=None, observation=None, checkpoint=None):
    observation = observation if observation is not None else {}
    def stage(name):
        observation['stage'] = name
        if checkpoint:
            checkpoint()
    stage('url_validation')
    validate_url(url, initial=True)
    if type(expected_size) is not int or not 0 < expected_size <= MAX_ASSET or not re.fullmatch('[0-9a-f]{64}',expected_digest):
        raise ValueError('asset_identity')
    stage('download')
    if opener is None:
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cafile='/etc/ssl/certs/ca-certificates.crt')
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),Redirects(),urllib.request.HTTPSHandler(context=context))
    request=urllib.request.Request(url,headers={'User-Agent':'offline-install-diagnostic'})
    owned = False
    verified = False
    try:
        with opener.open(request,timeout=15) as response:
            if type(response.status) is int and 100 <= response.status <= 599:
                observation['http_status'] = response.status
            if response.status != 200:
                raise ValueError('asset_http')
            with Path(target).open('xb') as output:
                owned = True
                count=0;digest=hashlib.sha256()
                while chunk:=response.read(min(65536,expected_size-count+1)):
                    count+=len(chunk)
                    observation['bytes_received'] = count
                    if count>expected_size:
                        stage('size_verification')
                        raise ValueError('asset_size')
                    output.write(chunk);digest.update(chunk)
            stage('size_verification')
            if count!=expected_size:
                raise ValueError('asset_size')
            stage('hash_verification')
            if digest.hexdigest()!=expected_digest:
                raise ValueError('asset_hash')
            verified = True
    finally:
        # Remove only the partial file created by this invocation, never an
        # existing caller file. No failed response bodies are retained.
        if owned and not verified:
            Path(target).unlink(missing_ok=True)


def unpack(source, destination, manifest):
    destination=Path(destination);destination.mkdir(mode=0o700,exist_ok=False)
    seen=set();total=0
    with tarfile.open(source,'r:') as archive:
        for member in archive:
            if (member.name not in manifest or member.name in seen or not member.isfile()
                    or member.pax_headers or member.size!=manifest[member.name]['size']):
                raise ValueError('transport_member')
            if not re.fullmatch(r'(?:debs/)?[A-Za-z0-9_.-]+',member.name):raise ValueError('transport_path')
            total+=member.size
            if total>MAX_ASSET:raise ValueError('transport_limit')
            path=destination/member.name;path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            sha=hashlib.sha256()
            with archive.extractfile(member) as stream,os.fdopen(fd,'wb') as output:
                while chunk:=stream.read(65536):output.write(chunk);sha.update(chunk)
            if sha.hexdigest()!=manifest[member.name]['sha256']:raise ValueError('transport_digest')
            seen.add(member.name)
    if seen!=manifest.keys():raise ValueError('transport_incomplete')


STAGES = frozenset({'initialization', 'url_validation', 'download', 'size_verification', 'hash_verification', 'unpack'})
VALUE_FAILURES = {
    'event_input': 'invalid_event_input',
    'asset_origin': 'url_validation_failed', 'asset_path': 'url_validation_failed',
    'asset_identity': 'invalid_expected_identity', 'asset_http': 'http_failure',
    'asset_size': 'size_mismatch', 'asset_hash': 'hash_mismatch',
    'transport_member': 'unpack_validation_failed', 'transport_path': 'unpack_validation_failed',
    'transport_limit': 'unpack_validation_failed', 'transport_digest': 'unpack_validation_failed',
    'transport_incomplete': 'unpack_validation_failed',
}


def classify(error, observation):
    if isinstance(error, urllib.error.HTTPError):
        if type(error.code) is int and 100 <= error.code <= 599:
            observation['http_status'] = error.code
        error.close()
        return 'http_failure'
    cause = error.reason if isinstance(error, urllib.error.URLError) else error
    if isinstance(cause, TimeoutError):
        return 'network_timeout'
    if isinstance(cause, ssl.SSLError):
        return 'tls_failure'
    if isinstance(error, urllib.error.URLError):
        return 'network_failure'
    if isinstance(error, ValueError) and len(error.args)==1 and isinstance(error.args[0],str):
        if error.args[0] in VALUE_FAILURES:
            return VALUE_FAILURES[error.args[0]]
    if observation['stage']=='url_validation' and isinstance(error, ValueError):
        return 'url_validation_failed'
    if observation['stage']=='unpack' and isinstance(error, (ValueError, KeyError, TypeError, tarfile.TarError)):
        return 'unpack_validation_failed'
    if isinstance(error, OSError):
        return 'local_io_failure'
    return 'internal_failure'


def transfer(url, target, expected_size, expected_digest, destination, manifest_path, report_path, opener=None):
    """Publish only fixed fields, even on failure; raw exceptions never escape."""
    report_path = Path(report_path)
    observation = {'stage':'initialization', 'http_status':None, 'bytes_received':0}
    result = {'schema_version':1, 'status':'incomplete', 'classification':'interrupted_or_unfinished'}
    def checkpoint():
        safe = dict(result)
        safe['stage'] = observation['stage'] if observation['stage'] in STAGES else 'initialization'
        status = observation.get('http_status')
        safe['http_status'] = status if type(status) is int and 100 <= status <= 599 else None
        count = observation.get('bytes_received')
        safe['bytes_received'] = count if type(count) is int and 0 <= count <= MAX_ASSET+1 else 0
        encoded = json.dumps(safe,sort_keys=True)+'\n'
        assert len(encoded)<512
        temporary=report_path.with_suffix('.tmp')
        temporary.write_text(encoded)
        temporary.replace(report_path)
    checkpoint()
    with open(os.devnull,'w') as sink, contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
        try:
            observation['stage']='url_validation';checkpoint()
            if callable(url):
                url=url()
            download(url,target,expected_size,expected_digest,opener,observation,checkpoint)
            observation['stage']='unpack';checkpoint()
            manifest=json.loads(Path(manifest_path).read_text())
            unpack(target,destination,manifest)
            result.update(status='pass',classification='verified')
        except Exception as error:
            result.update(status='fail',classification=classify(error,observation))
        checkpoint()
    return 0 if result['status']=='pass' else 1


def event_url(path):
    # Read the runner-provided event file instead of echoing user input through
    # GitHub's automatic shell/env transcript. Never log the event or URL.
    try:
        with Path(path).open('rb') as stream:
            raw=stream.read(65537)
        if len(raw)>65536:
            raise ValueError('event_input')
        value=json.loads(raw)['inputs']['asset_url']
        if not isinstance(value,str):
            raise ValueError('event_input')
        return value
    except (ValueError, KeyError, TypeError):
        raise ValueError('event_input') from None


if __name__=='__main__':
    import sys
    try:
        if sys.argv[1]=='transfer-event':
            code=transfer(lambda:event_url(sys.argv[2]),sys.argv[3],int(sys.argv[4]),sys.argv[5],sys.argv[6],sys.argv[7],sys.argv[8])
        elif sys.argv[1]=='transfer':
            code=transfer(sys.argv[2],sys.argv[3],int(sys.argv[4]),sys.argv[5],sys.argv[6],sys.argv[7],sys.argv[8])
        elif sys.argv[1]=='download':
            download(sys.argv[2],sys.argv[3],int(sys.argv[4]),sys.argv[5]);code=0
        elif sys.argv[1]=='unpack':
            unpack(sys.argv[2],sys.argv[3],json.loads(Path(sys.argv[4]).read_text()));code=0
        else:raise ValueError('unsupported_operation')
    except Exception:
        # Includes report-write failure; retain workflow's initialized artifact.
        raise SystemExit('asset_transport_failed') from None
    raise SystemExit(code)
