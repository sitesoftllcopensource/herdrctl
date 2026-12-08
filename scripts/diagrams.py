#!/usr/bin/env python3
"""Explicit pinned installation; offline deterministic D2 render/check afterwards."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import platform
import subprocess
import tarfile
import tempfile
import urllib.request
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'docs/diagrams'
CACHE = ROOT / '.cache/d2'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def install(lock):
    if platform.system() != 'Linux' or platform.machine() not in ('x86_64', 'amd64'):
        raise SystemExit('Pinned renderer supports Linux AMD64; use the documented CI runner.')
    with urllib.request.urlopen(lock['url'], timeout=90) as response:
        archive_data = response.read(64 * 1024 * 1024 + 1)
    if digest(archive_data) != lock['archive_sha256']:
        raise ValueError('D2 archive digest mismatch')
    # Extract exact regular members only; do not run upstream installation scripts.
    with tarfile.open(fileobj=io.BytesIO(archive_data), mode='r:gz') as archive:
        names = [lock['binary_member'], 'd2-v' + lock['version'] + '/LICENSE.txt',
                 'd2-v' + lock['version'] + '/THIRD_PARTY_NOTICES.txt']
        payloads = {}
        for name in names:
            matches = [m for m in archive.getmembers() if m.name == name]
            if len(matches) != 1 or not matches[0].isfile():
                raise ValueError('Expected one regular D2 package member: ' + name)
            payloads[Path(name).name] = archive.extractfile(matches[0]).read()
    if digest(payloads['d2']) != lock['binary_sha256']:
        raise ValueError('D2 executable digest mismatch')
    CACHE.mkdir(parents=True, exist_ok=True)
    for name, data in payloads.items():
        with tempfile.NamedTemporaryFile(dir=CACHE, delete=False) as output:
            output.write(data)
            temporary = Path(output.name)
        temporary.chmod(0o755 if name == 'd2' else 0o644)
        temporary.replace(CACHE / name)
    for font in lock['fonts']:
        with urllib.request.urlopen(font['url'], timeout=30) as response:
            data = response.read(4 * 1024 * 1024)
        if digest(data) != font['sha256']:
            raise ValueError('Font digest mismatch: ' + font['name'])
        (CACHE / font['name']).write_bytes(data)
    subprocess.run(['npm', 'ci', '--prefix', str(ROOT / 'scripts/diagram-tools'),
                    '--ignore-scripts', '--no-audit', '--no-fund'], check=True, timeout=120)
    print('Installed verified D2 ' + lock['version'] + ' in ' + str(CACHE))


def validate_svg(path, required_text=()):
    root = ET.parse(path).getroot()
    if root.tag != '{http://www.w3.org/2000/svg}svg':
        raise ValueError('Expected SVG document')
    visible = " ".join(" ".join(root.itertext()).split())
    for text in required_text:
        if " ".join(text.split()) not in visible:
            raise ValueError("Missing rendered title/status: " + text)
    for element in root.iter():
        if element.tag.rsplit('}', 1)[-1] in ('script', 'image', 'foreignObject'):
            raise ValueError('Unsupported active or external SVG content')
        for key, value in element.attrib.items():
            if key.rsplit('}', 1)[-1] in ('href', 'src') and not value.startswith(('#', 'data:')):
                raise ValueError('External SVG reference')


def render(lock, check):
    binary = CACHE / 'd2'
    if not binary.is_file() or digest(binary.read_bytes()) != lock['binary_sha256']:
        raise SystemExit('Verified D2 missing; run make diagrams-install first.')
    for font in lock['fonts']:
        path = CACHE / font['name']
        if not path.is_file() or digest(path.read_bytes()) != font['sha256']:
            raise ValueError('Missing or modified pinned font: ' + font['name'])
    inventory = json.loads((SOURCE / 'inventory.json').read_text())
    names = [item['id'] for item in inventory]
    if len(set(names)) != len(names) or set(names) != {p.stem for p in SOURCE.glob('*.d2')}:
        raise ValueError('Inventory/source mismatch')
    expected_svg = {name + '.svg' for name in names}
    if check and expected_svg != {p.name for p in (SOURCE / 'svg').glob('*.svg')}:
        raise ValueError('Inventory/rendered SVG mismatch')
    if check and {name + '.png' for name in names} != {p.name for p in (SOURCE / 'png').glob('*.png')}:
        raise ValueError('Inventory/rendered PNG mismatch')
    # Ignore ambient D2_* configuration. Built-in font/layout keep rendering local.
    env = {'PATH': '/usr/bin:/bin', 'HOME': str(CACHE), 'LANG': 'C.UTF-8'}
    with tempfile.TemporaryDirectory(prefix='d2-render-') as tmp:
        for item in inventory:
            name = item['id']
            source = SOURCE / (name + '.d2')
            subprocess.run([str(binary), 'fmt', '--check', str(source)], env=env, check=True, timeout=30)
            target = Path(tmp) / (name + '.svg')
            subprocess.run([str(binary), '--allow-local-files=false', '--bundle=true',
                            '--layout=' + lock['layout'], '--theme=' + lock['theme'],
                            '--pad=' + lock['pad'], '--salt=' + name, str(source), str(target)],
                           env=env, check=True, timeout=60)
            validate_svg(target, (item['title'], item['status']))
            committed = SOURCE / 'svg' / target.name
            if check:
                if not committed.is_file() or committed.read_bytes() != target.read_bytes():
                    raise ValueError('Stale SVG: ' + name + '; run make diagrams')
            else:
                committed.parent.mkdir(exist_ok=True)
                committed.write_bytes(target.read_bytes())
            png = Path(tmp) / (name + '.png')
            subprocess.run(['node', str(ROOT / 'scripts/diagram-tools/png.cjs'), str(target),
                            str(png), str(CACHE)], check=True, timeout=60)
            committed_png = SOURCE / 'png' / png.name
            if check:
                if not committed_png.is_file() or committed_png.read_bytes() != png.read_bytes():
                    raise ValueError('Stale PNG: ' + name + '; run make diagrams')
            else:
                committed_png.parent.mkdir(exist_ok=True)
                committed_png.write_bytes(png.read_bytes())
            print('PASS SVG+PNG ' + name)
    print(f'{len(names)} diagrams {"verified" if check else "rendered"}; D2 {lock["version"]}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('install', 'render', 'check'))
    args = parser.parse_args()
    lock = json.loads((SOURCE / 'd2.lock.json').read_text())
    if args.action == 'install':
        install(lock)
    else:
        render(lock, args.action == 'check')


if __name__ == '__main__':
    main()
