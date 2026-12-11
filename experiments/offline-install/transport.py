"""Anonymous, bounded public-asset transport and exact flat-file unpacking."""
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


def download(url, target, expected_size, expected_digest, opener=None):
    validate_url(url, initial=True)
    if not 0 < expected_size <= MAX_ASSET or not re.fullmatch('[0-9a-f]{64}',expected_digest):
        raise ValueError('asset_identity')
    if opener is None:
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cafile='/etc/ssl/certs/ca-certificates.crt')
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),Redirects(),urllib.request.HTTPSHandler(context=context))
    request=urllib.request.Request(url,headers={'User-Agent':'offline-install-diagnostic'})
    # Whole operation additionally runs under external timeout 120 in the workflow.
    with opener.open(request,timeout=15) as response,Path(target).open('xb') as output:
        if response.status != 200:raise ValueError('asset_http')
        count=0;digest=hashlib.sha256()
        while chunk:=response.read(min(65536,expected_size-count+1)):
            count+=len(chunk)
            if count>expected_size:raise ValueError('asset_size')
            output.write(chunk);digest.update(chunk)
    if count!=expected_size or digest.hexdigest()!=expected_digest:raise ValueError('asset_identity')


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


if __name__=='__main__':
    import sys
    try:
        if sys.argv[1]=='download':
            download(sys.argv[2],sys.argv[3],int(sys.argv[4]),sys.argv[5])
        elif sys.argv[1]=='unpack':
            unpack(sys.argv[2],sys.argv[3],json.loads(Path(sys.argv[4]).read_text()))
        else:raise ValueError('unsupported_operation')
    except Exception:
        # Never print signed redirect URLs, server error strings or raw headers.
        raise SystemExit('asset_transport_failed') from None
