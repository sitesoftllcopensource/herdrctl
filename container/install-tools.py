#!/usr/bin/env python3
"""Build-time verified release installation; never executes downloaded tools."""
import hashlib
import io
import json
import pathlib
import shutil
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


REQUIRED_EXECUTABLES = ('bin/codex', 'bin/codex-code-mode-host',
                        'bin/codex-exec-server', 'codex-path/rg', 'codex-resources/bwrap',
                        'codex-resources/voice/bin/codex-voice-host')


def safe_name(name):
    path = pathlib.PurePosixPath(name)
    if not name or name == '.' or '\x00' in name or path.is_absolute() or '..' in path.parts or str(path) != name:
        raise ValueError('unsafe package path')
    return path


def install_package(data, destination, release, asset):
    """Validate entire pinned archive before writing; never trust tar extraction.

    Links are denied unless individually reviewed in the architecture lock. The
    current locks allow none. Reviewed links may only target regular files
    within this same archive; no link chains or traversal through links.
    """
    verified_bytes(data, asset['sha256'])
    destination = pathlib.Path(destination)
    if destination.exists() or destination.is_symlink():
        raise ValueError('package destination must be fresh')
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as archive:
        members = {}
        links = asset.get('reviewed_links', {})
        for item in archive.getmembers():
            safe_name(item.name)
            if item.name in members:
                raise ValueError('duplicate package path')
            if not (item.isfile() or item.isdir() or item.issym() or item.islnk()):
                raise ValueError('special package file')
            if item.mode & 0o7000:
                raise ValueError('privileged package mode')
            members[item.name] = item
        for name, item in members.items():
            for parent in pathlib.PurePosixPath(name).parents:
                if str(parent) in members and not members[str(parent)].isdir():
                    raise ValueError('package parent must be directory')
            if item.issym() or item.islnk():
                if links.get(name) != item.linkname:
                    raise ValueError('unreviewed package link')
                target = safe_name(item.linkname)
                if item.issym():
                    target = pathlib.PurePosixPath(name).parent / target
                if str(target) not in members or not members[str(target)].isfile():
                    raise ValueError('link must target an internal regular file')
        metadata_item = members.get('codex-package.json')
        if metadata_item is None or not metadata_item.isfile():
            raise ValueError('missing package manifest')
        metadata = json.load(archive.extractfile(metadata_item))
        expected = {'layoutVersion': 1, 'version': release['version'],
                    'target': asset['target'], 'variant': 'codex',
                    'entrypoint': 'bin/codex', 'execServer': 'bin/codex-exec-server',
                    'resourcesDir': 'codex-resources', 'pathDir': 'codex-path'}
        if metadata != expected:
            raise ValueError('unexpected package manifest')
        for name in REQUIRED_EXECUTABLES:
            item = members.get(name)
            if item is None or not item.isfile() or not item.mode & 0o111:
                raise ValueError('missing executable: ' + name)
        for name in ('NOTICE.md', 'sources.json', 'manifest.json', 'runtime.json'):
            item = members.get('codex-resources/voice/' + name)
            if item is None or not item.isfile():
                raise ValueError('missing voice metadata')
        if not any(n.startswith('codex-resources/voice/licenses/') and m.isfile()
                   for n, m in members.items()):
            raise ValueError('missing bundled licenses')
        destination.mkdir(mode=0o755, parents=True)
        for name, item in members.items():
            target = destination / name
            target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            if item.isdir():
                target.mkdir(mode=0o755, exist_ok=True)
            elif item.isfile():
                with target.open('xb') as output, archive.extractfile(item) as source:
                    shutil.copyfileobj(source, output)
                target.chmod(0o755 if item.mode & 0o111 else 0o644)
        for name, item in members.items():
            if item.issym():
                (destination / name).symlink_to(item.linkname)
            elif item.islnk():
                (destination / name).hardlink_to(destination / item.linkname)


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
        if name == 'codex':
            root = target.parent / 'codex-package'
            install_package(data, root, release, asset)
            target.symlink_to('codex-package/bin/codex')
        else:
            target.write_bytes(payload(data, asset.get('member')))
            target.chmod(0o755)


if __name__ == '__main__':
    main()
