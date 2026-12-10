"""Exercise diagnostic exit handling without Docker or security-policy changes."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class DiagnosticExitTests(unittest.TestCase):
    def test_every_policy_failure_fails_and_all_policies_are_attempted(self):
        cases = [
            ("0 0 0", 0),
            ("1 0 0", 1),
            ("0 1 0", 1),
            ("0 0 1", 1),
            ("124 0 0", 1),
            ("1 1 1", 1),
        ]
        for codes, expected in cases:
            with self.subTest(codes=codes), tempfile.TemporaryDirectory() as tmp:
                directory = Path(tmp)
                binaries = directory / "bin"
                binaries.mkdir()
                evidence = directory / "evidence"
                evidence.mkdir()
                # Never invoke Docker, sysctl, timeout, sudo, or dmesg on the host.
                stubs = {
                    "docker": '#!/bin/sh\n[ "$1" = version ] || exit 99\n',
                    "sysctl": '#!/bin/sh\nexit 0\n',
                    "sudo": '#!/bin/sh\nexit 99\n',
                    "dmesg": '#!/bin/sh\nexit 99\n',
                    "timeout": '''#!/bin/sh
policy=engine-default
for arg do
  case "$arg" in
    seccomp=*/default.json) policy=pinned-default ;;
    seccomp=*/userns-only.json) policy=userns-only ;;
  esac
done
printf '%s\\n' "$policy" >> "$PROBE_CALLS"
set -- $PROBE_CODES
case "$policy" in
  engine-default) exit "$1" ;;
  pinned-default) exit "$2" ;;
  userns-only) exit "$3" ;;
esac
''',
                }
                for name, body in stubs.items():
                    path = binaries / name
                    path.write_text(body)
                    path.chmod(0o755)
                calls = directory / "calls"
                env = dict(os.environ, PATH=f"{binaries}:{os.environ['PATH']}",
                           PROBE_CALLS=str(calls), PROBE_CODES=codes)
                result = subprocess.run(
                    ["bash", "experiments/userns/run.sh", "mock-image", str(evidence)],
                    cwd=ROOT, env=env, capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(result.returncode, expected, result.stderr)
                policies = ["engine-default", "pinned-default", "userns-only"]
                self.assertEqual(calls.read_text().splitlines(), policies)
                self.assertEqual(
                    (evidence / "results.txt").read_text().splitlines(),
                    [f"{policy} exit={code}" for policy, code in zip(policies, codes.split())],
                )
