#!/usr/bin/env bash
# Disposable hosted-runner diagnostic only; no production launch changes.
set -euo pipefail
image=${1:?image required}
evidence=$(realpath "${2:?existing evidence directory required}")
root=$(cd "$(dirname "$0")" && pwd)
python3 - "$root" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
base = json.loads((p / 'default.json').read_text())
candidate = json.loads((p / 'userns-only.json').read_text())
rule = candidate['syscalls'].pop()
assert candidate == base
assert rule['names'] == ['unshare']
assert rule['action'] == 'SCMP_ACT_ALLOW'
assert rule['args'] == [{'index': 0, 'value': 268435456, 'op': 'SCMP_CMP_EQ'}]
PY
uname -a > "$evidence/host.txt"
docker version >> "$evidence/host.txt"
sysctl kernel.apparmor_restrict_unprivileged_userns kernel.unprivileged_userns_clone user.max_user_namespaces >> "$evidence/host.txt" 2>&1 || true
sha256sum "$root/"*.json > "$evidence/profiles.sha256"
cp "$root/"*.json "$evidence/"
overall=0
for policy in engine-default pinned-default userns-only; do
  options=()
  case "$policy" in
    pinned-default) options+=(--security-opt "seccomp=$root/default.json");;
    userns-only) options+=(--security-opt "seccomp=$root/userns-only.json");;
  esac
  rc=0
  # No bind mounts, credentials, Docker socket, network, added capabilities,
  # host sysctl changes, AppArmor changes, or privileged execution.
  timeout 90 docker run --rm -i --user 10001:10001 --read-only --cap-drop ALL \
    --security-opt no-new-privileges:true --security-opt apparmor=docker-default \
    --network none --pids-limit 256 --memory 1g --cpus 2 \
    --tmpfs /tmp:rw,nosuid,nodev,size=268435456,mode=1777 \
    --tmpfs /workspace:rw,nosuid,nodev,size=16777216,uid=10001,gid=10001 \
    --tmpfs /private:rw,nosuid,nodev,size=16777216,uid=10001,gid=10001 \
    "${options[@]}" --entrypoint /bin/sh "$image" -ec \
    'mkdir -p /private/home /private/codex; exec python3 -' \
    < scripts/check-native-sandbox.py > "$evidence/$policy.txt" 2>&1 || rc=$?
  printf '%s exit=%s\n' "$policy" "$rc" | tee -a "$evidence/results.txt"
  cat "$evidence/$policy.txt"
  if [[ "$policy" == userns-only && "$rc" != 0 ]]; then overall=1; fi
done
# Only kernel security denials; never collect environment or home contents.
sudo dmesg --color=never | grep -E 'apparmor="DENIED"|SECCOMP' > "$evidence/kernel-denials.txt" || true
exit "$overall"
