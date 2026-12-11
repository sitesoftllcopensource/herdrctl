import argparse
import hashlib
import io
from pathlib import Path
import tarfile

from prepare import expected_names


def bundle(checkpoint, output):
    paths = {}
    for name in expected_names():
        if name == "ubuntu-archive-keyring.gpg":
            path = checkpoint / "oci/extracted/usr/share/keyrings" / name
        elif name.endswith(".Packages.xz"):
            path = checkpoint / "indexes" / name
        else:
            path = checkpoint / name
        if not path.is_file() or path.is_symlink():
            raise ValueError("Missing regular input: " + name)
        paths[name] = path
    if sum(path.stat().st_size for path in paths.values()) > 31 * 1024 * 1024:
        raise ValueError("Bundle budget")
    with output.open("xb") as stream:
        with tarfile.open(fileobj=stream, mode="w:") as archive:
            for name, path in sorted(paths.items()):
                data = path.read_bytes()
                member = tarfile.TarInfo(name)
                member.size = len(data)
                member.mode = 0o444
                archive.addfile(member, io.BytesIO(data))
    with output.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("checkpoint", type=Path)
    parser.add_argument("output", type=Path)
    arguments = parser.parse_args()
    print(bundle(arguments.checkpoint, arguments.output))
