#!/usr/bin/env python3
"""Build-time verified release installation; never executes downloaded tools."""
import hashlib
import io
import json
import pathlib
import sys
import tarfile
import urllib.request


def verified_bytes(data, expected):
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("release checksum mismatch")
    return data


def payload(data, member=None):
    if member is None:
        return data
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        item = archive.getmember(member)
        if not item.isfile():
            raise ValueError("release binary must be a regular file")
        return archive.extractfile(item).read()


def main():
    arch = sys.argv[1]
    if arch not in ("amd64", "arm64"):
        raise SystemExit("unsupported target architecture")
    versions = json.loads(pathlib.Path('/opt/herdr/versions.json').read_text())
    for name, release in versions.items():
        asset = release[arch]
        with urllib.request.urlopen(asset['url'], timeout=120) as response:
            data = verified_bytes(response.read(), asset['sha256'])
        target = pathlib.Path('/usr/local/bin' if name == 'herdr' else '/usr/local/libexec') / name
        target.write_bytes(payload(data, asset.get('member')))
        target.chmod(0o755)


if __name__ == '__main__':
    main()
