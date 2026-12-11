import hashlib
import importlib.util
import io
import json
import lzma
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "experiments/apt-resolution"
sys.path.insert(0, str(SCRIPTS))
spec = importlib.util.spec_from_file_location("apt_prepare", SCRIPTS / "prepare.py")
prepare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prepare)
from map_transaction import map_transaction
from bundle import bundle


class BundleTests(unittest.TestCase):
    def make_archive(self, directory, names, link=False):
        path = directory / "bundle.tar"
        with tarfile.open(path, "w:") as archive:
            for name in names:
                member = tarfile.TarInfo(name)
                if link:
                    member.type = tarfile.SYMTYPE
                    member.linkname = "/etc/passwd"
                    archive.addfile(member)
                else:
                    member.size = 1
                    archive.addfile(member, io.BytesIO(b"x"))
        return path, hashlib.sha256(path.read_bytes()).hexdigest()

    def test_complete_allowlist_and_digest(self):
        with tempfile.TemporaryDirectory() as temporary:
            path, digest = self.make_archive(Path(temporary), prepare.expected_names())
            self.assertEqual(prepare.read_bundle(path, digest).keys(), prepare.expected_names())
            with self.assertRaises(ValueError):
                prepare.read_bundle(path, "0" * 64)

    def test_reject_missing_traversal_duplicates_and_links(self):
        for names, link in [([], False), (["../escape"], False),
                            (["ubuntu-archive-keyring.gpg"] * 2, False),
                            (["ubuntu-archive-keyring.gpg"], True)]:
            with self.subTest(names=names, link=link), tempfile.TemporaryDirectory() as temporary:
                path, digest = self.make_archive(Path(temporary), names, link)
                with self.assertRaises(ValueError):
                    prepare.read_bundle(path, digest)

    def test_size_hash_before_decompression_and_expansion_cap(self):
        compressed = lzma.compress(b"package metadata" * 100)
        descriptor = len(compressed), hashlib.sha256(compressed).hexdigest()
        self.assertEqual(prepare.decompress_verified(compressed, descriptor, 2000), b"package metadata" * 100)
        for bad, limit in [((len(compressed), "0" * 64), 2000), (descriptor, 10)]:
            with self.assertRaises(ValueError):
                prepare.decompress_verified(compressed, bad, limit)

    def test_missing_cache_cannot_produce_bundle(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            output = directory / "bundle.tar"
            with self.assertRaises(ValueError):
                bundle(directory, output)
            self.assertFalse(output.exists())

    def test_streamed_expansion_and_stanza_limits(self):
        compressed = lzma.compress(b"Package: example\nVersion: 1\n\n" * 1000)
        descriptor = len(compressed), hashlib.sha256(compressed).hexdigest()
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / "expanded"
            with self.assertRaises(ValueError):
                prepare.decompress_to_file(compressed, descriptor, 10, target)
            complete = Path(temporary) / "complete"
            size = prepare.decompress_to_file(compressed, descriptor, 100000, complete)
            self.assertEqual(size, complete.stat().st_size)
            with complete.open() as stream:
                self.assertEqual(len(list(prepare.metadata_stream(stream))), 1000)
        with self.assertRaises(ValueError):
            list(prepare.metadata_stream(io.StringIO("Package: " + "x" * (2 * 1024 * 1024))))

    def test_concatenated_xz_streams_padding_and_total_bound(self):
        compressed = lzma.compress(b"first") + b"\0" * 4 + lzma.compress(b"second") + lzma.compress(b"")
        descriptor = len(compressed), hashlib.sha256(compressed).hexdigest()
        self.assertEqual(prepare.decompress_verified(compressed, descriptor, 11), b"firstsecond")
        with self.assertRaises(ValueError):
            prepare.decompress_verified(compressed, descriptor, 10)
        for suffix in (b"junk", b"\0", lzma.compress(b"truncated")[:-5]):
            invalid = lzma.compress(b"first") + suffix
            with self.assertRaises((ValueError, lzma.LZMAError)):
                prepare.decompress_verified(invalid, (len(invalid), hashlib.sha256(invalid).hexdigest()), 100)


class MappingTests(unittest.TestCase):
    def sample(self):
        output = "BASE_STATUS_BEGIN\nPackage: base\nVersion: 1\nStatus: install ok installed\n\nBASE_STATUS_END\nAPT_SIMULATION_BEGIN\nInst example (2 Ubuntu:24.04/noble [amd64])\nConf example (2 Ubuntu:24.04/noble [amd64])\nAPT_SIMULATION_END\n"
        records = [{"suite": "noble", "index_sha256": "a" * 64, "fields": {
            "Package": "example", "Version": "2", "Architecture": "amd64",
            "Filename": "pool/example.deb", "Size": "12", "SHA256": "b" * 64,
            "Depends": "base (>= 1)",
        }}]
        return output, records

    def test_transaction_maps_to_authenticated_fields(self):
        output, records = self.sample()
        result = map_transaction(output, records)
        self.assertEqual(result["transactions"][0]["metadata"], records)
        self.assertEqual(set(result["resulting_installed_state"]), {"base", "example"})

    def test_reject_missing_ambiguous_and_incomplete(self):
        output, records = self.sample()
        conflicting = json.loads(json.dumps(records[0]))
        conflicting["fields"]["SHA256"] = "c" * 64
        for text, metadata in [(output, []), (output, records + [conflicting]),
                               (output.replace("APT_SIMULATION_END", ""), records)]:
            with self.assertRaises(ValueError):
                map_transaction(text, metadata)

    def test_removal_unknown_transaction_and_bad_summary_fail_review(self):
        output, records = self.sample()
        for line in ("Remv base [1]", "Purg base [1]", "Mystery example (2)",
                     "Conf example", "0 upgraded, 1 newly installed, 1 to remove and 0 not upgraded."):
            with self.subTest(line=line), self.assertRaises(ValueError):
                map_transaction(output.replace("APT_SIMULATION_END", line + "\nAPT_SIMULATION_END"), iter(records))

    def test_metadata_stream_keeps_only_selected_packages(self):
        output, records = self.sample()
        def stream():
            for number in range(10000):
                yield {"fields": {"Package": "unselected-" + str(number), "Version": "1"}}
            yield from records
        result = map_transaction(output, stream())
        self.assertEqual(len(result["transactions"][0]["metadata"]), 1)

    def test_solver_output_limit(self):
        with self.assertRaises(ValueError):
            map_transaction("x" * (8 * 1024 * 1024 + 1), iter(()))

    def test_selected_metadata_memory_limit(self):
        output, records = self.sample()
        records[0]["fields"]["Description"] = "x" * (1024 * 1024)
        with self.assertRaises(ValueError):
            map_transaction(output, (records[0] for number in range(17)))


class InvocationTests(unittest.TestCase):
    def test_mocked_docker_keeps_controls_and_preparse_isolation(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            binaries = directory / "bin"
            binaries.mkdir()
            calls = directory / "calls"
            docker = binaries / "docker"
            docker.write_text("#!/usr/bin/env python3\nimport json,os,sys\nwith open(os.environ['CALLS'],'a') as output: output.write(json.dumps(sys.argv[1:])+'\\n')\n")
            docker.chmod(0o755)
            input_path = directory / "input.tar"
            input_path.write_bytes(b"")
            subprocess.run(["bash", str(SCRIPTS / "run.sh"), str(input_path), str(directory / "evidence")],
                           env=dict(os.environ, PATH=str(binaries) + ":" + os.environ["PATH"], CALLS=str(calls)),
                           check=True, timeout=10)
            commands = [json.loads(line) for line in calls.read_text().splitlines()]
            run = next(command for command in commands if command[0] == "run")
            for option in ("--read-only", "--cap-drop", "no-new-privileges:true", "apparmor=docker-default", "APT_CONFIG=/tmp/solver/apt.conf"):
                self.assertIn(option, run)
            self.assertEqual(run[run.index("--network") + 1], "none")
            self.assertNotIn("--privileged", run)
            shell = run[-1]
            subprocess.run(["sh", "-n", "-c", shell], check=True)
            self.assertIn('\\${Version}', shell)
            self.assertIn("apt-get --simulate --no-install-recommends install", shell)
            config = (SCRIPTS / "apt.conf").read_text()
            self.assertIn('Dir::Etc::parts "/tmp/solver/empty";', config)
            self.assertIn('Dir::Etc::main "/dev/null";', config)
            self.assertIn("#clear DPkg::Pre-Install-Pkgs;", config)


if __name__ == "__main__":
    unittest.main()
