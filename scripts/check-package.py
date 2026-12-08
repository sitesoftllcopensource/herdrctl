#!/usr/bin/env python3
"""Offline installed-package discovery/startup; no auth, sessions or model calls.

Default paths are the actual container install root. Optional arguments permit
checking a staged install without claiming container/runtime acceptance.
"""
import argparse
import hashlib
import json
import os
import resource
from pathlib import Path
import subprocess
import tempfile


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', default='/usr/local/libexec/codex')
    parser.add_argument('--versions', default='/opt/herdr/versions.json')
    args = parser.parse_args()
    binary = Path(args.binary)
    resolved = binary.resolve(strict=True)
    root = resolved.parent.parent
    assert binary.is_symlink() and os.readlink(binary) == 'codex-package/bin/codex'
    assert resolved == binary.parent / 'codex-package/bin/codex'
    metadata = json.loads((root / 'codex-package.json').read_text())
    release = json.loads(Path(args.versions).read_text())['codex']
    assert metadata['version'] == release['version']
    assert metadata['target'] in (release['amd64']['target'], release['arm64']['target'])
    assert metadata['entrypoint'] == 'bin/codex'
    assert metadata['execServer'] == 'bin/codex-exec-server'
    assert metadata['resourcesDir'] == 'codex-resources' and metadata['pathDir'] == 'codex-path'
    print('entrypoint=' + str(resolved), flush=True)
    helpers = ('bin/codex', 'bin/codex-code-mode-host', metadata['execServer'],
               metadata['pathDir'] + '/rg', metadata['resourcesDir'] + '/bwrap',
               metadata['resourcesDir'] + '/voice/bin/codex-voice-host')
    for relative in helpers:
        path = root / relative
        assert path.is_file() and os.access(path, os.X_OK), relative
        print(relative + ' sha256=' + sha256_file(path), flush=True)
    # Voice is retained intact, not enabled or exercised. Verify its bundled
    # dependency metadata instead of implying audio/device acceptance.
    voice = root / 'codex-resources/voice'
    runtime = json.loads((voice / 'runtime.json').read_text())
    assert runtime['sourceCommit'] == release['source_commit']
    assert sha256_file(voice / 'sources.json') == runtime['sourceManifestSha256']
    manifest = json.loads((voice / 'manifest.json').read_text())
    assert manifest['buildCommit'] == release['source_commit']
    assert manifest['appTarget'] == metadata['target']
    assert manifest['appVersion'] == release['version']
    for relative, expected in manifest['sha256'].items():
        path = root / relative
        assert path.resolve().is_relative_to(root)
        assert sha256_file(path) == expected, relative
    for library in runtime['libraries']:
        path = voice / library['path']
        assert path.resolve().is_relative_to(voice.resolve())
        assert sha256_file(path) == library['sha256']
    assert (voice / 'NOTICE.md').is_file() and any((voice / 'licenses').iterdir())
    with tempfile.TemporaryDirectory(prefix='package-check-', dir=Path.home()) as home:
        codex_home = Path(home) / 'codex'
        codex_home.mkdir()
        env = {'PATH': '/usr/bin:/bin', 'HOME': home, 'CODEX_HOME': str(codex_home), 'LANG': 'C.UTF-8'}

        def run(relative, arguments, expected=None):
            command = [str(binary if relative == 'bin/codex' else root / relative), *arguments]
            result = subprocess.run(command, input=b'', stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, timeout=20, env=env, check=True)
            if expected is not None:
                assert expected in result.stdout, relative
            assert not result.stderr, (relative, result.stderr.decode(errors='replace'))
            print('PASS startup: ' + relative + ' ' + ' '.join(arguments), flush=True)
            return result.stdout

        run('bin/codex', ['--version'], ('codex-cli ' + release['version']).encode())
        run('codex-path/rg', ['--version'], b'ripgrep 16.0.0')
        version = run('codex-resources/bwrap', ['--version'])
        print('bundled-bwrap-version=' + version.decode().strip(), flush=True)
        run('bin/codex-code-mode-host', ['--help'], b'--listen')
        # A real stdio host startup sends an HTTP/2 SETTINGS frame then cleanly
        # exits at EOF. This checks loading/runtime, not agent integration.
        settings = run('bin/codex-code-mode-host', ['--listen', 'grpc+stdio://'])
        assert len(settings) >= 9 and settings[3:5] == b'\x04\x00'
        run('bin/codex-exec-server', ['--listen', 'stdio://'])
    print('checker-max-rss-kib=' + str(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss), flush=True)
    print('helper-max-rss-kib=' + str(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss), flush=True)
    print('PASS: package layout and standalone offline helper startup; voice execution untested', flush=True)


if __name__ == '__main__':
    main()
