"""Stream verified OCI layer to a Docker archive; never extract rootfs."""
import gzip
import hashlib
import io
import json
from pathlib import Path
import tarfile

CONFIG = 'c847a562cd51fccc7a4a756c7afe6fba01e5249a7c8d611e7501137f4bcbb7bd'
CHILD = 'b7521181b30c566b297c6b60a0a59124213353c05552c67c76285ffef2866486'
INDEX = '168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391'
LAYER = '245c91b0e5fdf53496508e0512203aedfb2d8e88a84e17c78745832cfec9fa71'
LIMIT = 128 * 1024 * 1024


def digest(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def expand_layer(source, destination, expected_diff, limit=LIMIT):
    total = 0
    sha = hashlib.sha256()
    with gzip.open(source, 'rb') as stream, Path(destination).open('xb') as output:
        while data := stream.read(min(65536, limit - total + 1)):
            total += len(data)
            if total > limit:
                raise ValueError('layer_expansion_limit')
            output.write(data)
            sha.update(data)
    if sha.hexdigest() != expected_diff:
        raise ValueError('diff_id_mismatch')
    return total


def convert(root, output):
    root = Path(root)
    for name, expected in [('base-config.json', CONFIG), ('base-child.json', CHILD),
                           ('base-index.json', INDEX), ('base-layer.tar.gz', LAYER)]:
        if digest(root / name) != expected:
            raise ValueError('base_digest')
    index = json.loads((root / 'base-index.json').read_text())
    assert any(m['digest'] == 'sha256:' + CHILD and m['platform']['architecture'] == 'amd64'
               and m['platform']['os'] == 'linux' for m in index['manifests'])
    child = json.loads((root / 'base-child.json').read_text())
    config = json.loads((root / 'base-config.json').read_text())
    if (child['config']['digest'] != 'sha256:' + CONFIG or len(child['layers']) != 1
            or child['layers'][0]['digest'] != 'sha256:' + LAYER
            or config['architecture'] != 'amd64' or config['os'] != 'linux'
            or len(config['rootfs']['diff_ids']) != 1):
        raise ValueError('base_identity')
    layer = root / 'expanded-layer.tar'
    expand_layer(root / 'base-layer.tar.gz', layer, config['rootfs']['diff_ids'][0].removeprefix('sha256:'))
    manifest = json.dumps([{'Config': CONFIG + '.json', 'RepoTags': [], 'Layers': ['layer.tar']}]).encode()
    with tarfile.open(output, 'w:', format=tarfile.USTAR_FORMAT) as archive:
        for name, data in [('manifest.json', manifest), (CONFIG + '.json', (root / 'base-config.json').read_bytes())]:
            member = tarfile.TarInfo(name); member.size = len(data); member.mode = 0o444
            archive.addfile(member, io.BytesIO(data))
        member = tarfile.TarInfo('layer.tar'); member.size = layer.stat().st_size; member.mode = 0o444
        with layer.open('rb') as stream:
            archive.addfile(member, stream)
    return digest(output)
