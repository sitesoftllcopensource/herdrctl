import argparse
import hashlib
import io
import json
import lzma
from pathlib import Path
import resource
import subprocess
import tarfile


KEYRING_SHA256 = "80a36b0a6de2f69f49d2df75ef473ccde121e9e190b9ea01d20a4f63778d5c31"
RELEASES = {
    "noble": "cdb2f31d809f589719a53c6ad15f255b27569c4059542ada282aaa21b8e164b0",
    "noble-updates": "6b83c4a08008cd593d4c4694127e72a8662c70cc117dd9f71597ca68468da8d7",
    "noble-security": "33d6e167bdd5af7f951599484f2c843d098f2f6191db9b4187d86212061a3f59",
}
PREFIX = "snapshot.ubuntu.com_ubuntu_20261206T000000Z_dists_"
LIMIT = 512 * 1024 * 1024


def expected_names():
    return {"ubuntu-archive-keyring.gpg"} | {
        suite + ".InRelease" for suite in RELEASES
    } | {
        suite + "-" + component + ".Packages.xz"
        for suite in RELEASES for component in ("main", "universe")
    }


def read_bundle(path, expected_digest):
    if len(expected_digest) != 64 or any(char not in "0123456789abcdef" for char in expected_digest):
        raise ValueError("Review-pinned bundle SHA256 required")
    if path.stat().st_size > 32 * 1024 * 1024:
        raise ValueError("Bundle size limit")
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != expected_digest:
            raise ValueError("Bundle digest mismatch")
    contents = {}
    total = 0
    with tarfile.open(path, "r:") as archive:
        for member in archive:
            if not member.isfile() or member.name not in expected_names() or member.name in contents:
                raise ValueError("Unexpected, duplicate or nonregular bundle member")
            total += member.size
            if total > 32 * 1024 * 1024:
                raise ValueError("Bundle content limit")
            contents[member.name] = archive.extractfile(member).read()
    if contents.keys() != expected_names():
        raise ValueError("Incomplete six-index bundle")
    return contents


def parse_indexes(release):
    active = False
    entries = {}
    for line in release.splitlines():
        if line == "SHA256:":
            active = True
            continue
        if active and not line.startswith(" "):
            active = False
        if active:
            digest, size, name = line.split()
            if name in entries:
                raise ValueError("Duplicate SHA256 entry")
            entries[name] = (int(size), digest)
    return entries


def decompress_verified(compressed, descriptor, remaining):
    return b"".join(decompressed_chunks(compressed, descriptor, remaining))


def decompressed_chunks(compressed, descriptor, remaining):
    size, digest = descriptor
    if len(compressed) != size or hashlib.sha256(compressed).hexdigest() != digest:
        raise ValueError("Index size/hash mismatch")
    pending = compressed
    total = 0
    streams = 0
    while pending:
        if streams:
            padding = len(pending) - len(pending.lstrip(b"\0"))
            if padding % 4:
                raise ValueError("Invalid XZ stream padding")
            pending = pending[padding:]
            if not pending:
                break
        streams += 1
        if streams > 1024:
            raise ValueError("XZ stream count limit")
        decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=128 * 1024 * 1024)
        while True:
            chunk = decoder.decompress(pending, max_length=65536)
            pending = b""
            total += len(chunk)
            if total > remaining:
                raise ValueError("Decompression limit")
            yield chunk
            if decoder.eof:
                pending = decoder.unused_data
                break
            if decoder.needs_input:
                raise ValueError("Truncated compressed data")
    if not streams:
        raise ValueError("Missing XZ stream")


def metadata_records(text):
    return metadata_stream(io.StringIO(text))


def metadata_stream(stream):
    stanza = []
    size = 0
    for line in stream:
        size += len(line)
        if size > 2 * 1024 * 1024:
            raise ValueError("Metadata stanza limit")
        if line.strip():
            stanza.append(line)
            continue
        if not stanza:
            size = 0
            continue
        yield parse_stanza(stanza)
        stanza = []
        size = 0
    if stanza:
        yield parse_stanza(stanza)


def parse_stanza(lines):
    fields = {}
    previous = None
    for line in lines:
        line = line.rstrip("\n")
        if line.startswith((" ", "\t")):
            if previous is None:
                raise ValueError("Invalid continuation")
            fields[previous] += "\n" + line
        else:
            previous, separator, value = line.partition(":")
            if not separator or previous in fields:
                raise ValueError("Invalid metadata")
            fields[previous] = value.lstrip()
    return fields


def decompress_to_file(compressed, descriptor, remaining, destination):
    total = 0
    with destination.open("xb") as output:
        for chunk in decompressed_chunks(compressed, descriptor, remaining):
            total += len(chunk)
            output.write(chunk)
    return total


def build_input(contents, directory):
    keyring = contents["ubuntu-archive-keyring.gpg"]
    if hashlib.sha256(keyring).hexdigest() != KEYRING_SHA256:
        raise ValueError("Keyring differs from verified base")
    keyring_path = directory / "keyring.gpg"
    keyring_path.write_bytes(keyring)
    home = directory / "gpgv"
    home.mkdir(mode=0o700)
    payload = {}
    expanded_total = 0
    inventory_bytes = 0

    def add_bytes(name, data):
        path = directory / "payload" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        payload[name] = path

    with (directory / "metadata.jsonl").open("w") as inventory:
        for suite, digest in RELEASES.items():
            signed = contents[suite + ".InRelease"]
            if hashlib.sha256(signed).hexdigest() != digest:
                raise ValueError("InRelease differs from reviewed metadata")
            signed_path = directory / (suite + ".InRelease")
            signed_path.write_bytes(signed)
            release_path = directory / (suite + ".Release")
            subprocess.run([
                "gpgv", "--homedir", str(home), "--keyring", str(keyring_path),
                "--output", str(release_path), str(signed_path),
            ], check=True, timeout=15, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            entries = parse_indexes(release_path.read_text())
            add_bytes("lists/" + PREFIX + suite + "_InRelease", signed)
            for component in ("main", "universe"):
                name = suite + "-" + component + ".Packages.xz"
                descriptor = entries[component + "/binary-amd64/Packages.xz"]
                payload_name = "lists/" + PREFIX + suite + "_" + component + "_binary-amd64_Packages"
                expanded_path = directory / "payload" / payload_name
                expanded_total += decompress_to_file(contents[name], descriptor, LIMIT - expanded_total, expanded_path)
                payload[payload_name] = expanded_path
                with expanded_path.open() as stream:
                    for fields in metadata_stream(stream):
                        line = json.dumps({"suite": suite, "component": component,
                                           "index_sha256": descriptor[1], "fields": fields}) + "\n"
                        inventory_bytes += len(line.encode())
                        if inventory_bytes > 256 * 1024 * 1024:
                            raise ValueError("Inventory output limit")
                        inventory.write(line)
    add_bytes("keyring.gpg", keyring)
    add_bytes("sources.list", "".join(
        "deb [check-valid-until=no signed-by=/tmp/solver/keyring.gpg] "
        "https://snapshot.ubuntu.com/ubuntu/20261206T000000Z " + suite + " main universe\n"
        for suite in RELEASES
    ).encode())
    add_bytes("apt.conf", (Path(__file__).parent / "apt.conf").read_bytes())
    checksums = []
    for name, path in payload.items():
        with path.open("rb") as stream:
            checksums.append(hashlib.file_digest(stream, "sha256").hexdigest() + "  " + name + "\n")
    add_bytes("SHA256SUMS", "".join(checksums).encode())
    with tarfile.open(directory / "input.tar", "w:") as archive:
        for name, path in payload.items():
            member = tarfile.TarInfo(name)
            member.size = path.stat().st_size
            member.mode = 0o444
            with path.open("rb") as stream:
                archive.addfile(member, stream)


def main():
    resource.setrlimit(resource.RLIMIT_AS, (768 * 1024 * 1024,) * 2)
    resource.setrlimit(resource.RLIMIT_FSIZE, (544 * 1024 * 1024,) * 2)
    parser = argparse.ArgumentParser()
    parser.add_argument("bundle", type=Path)
    parser.add_argument("sha256")
    parser.add_argument("output", type=Path)
    arguments = parser.parse_args()
    arguments.output.mkdir(exist_ok=False)
    contents = read_bundle(arguments.bundle, arguments.sha256)
    build_input(contents, arguments.output.resolve())


if __name__ == "__main__":
    main()
