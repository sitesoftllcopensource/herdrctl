set -eu
umask 077
# Bound individual generated logs/status files (shell limit units <= 1024 bytes).
ulimit -f 8192
# Overlay-backed evidence survives stop; it is removed with the named container.
# Inputs and raw install logs remain on /tmp tmpfs. No host mounts are added.
evidence=/var/lib/offline-install-evidence
mkdir -m 700 "$evidence"
phase=preflight
code=-
audit_code=-
write_status() {
    printf '%s\t%s\t%s\t%s\n' "$phase" "$1" "$code" "$audit_code" > "$evidence/status.tsv"
}
trap 'script_code=$?; trap - 0; write_status "$script_code"; exit "$script_code"' 0
write_status -
mkdir -p /tmp/input
cd /tmp/input
tar --no-same-owner --no-same-permissions -xf -
sha256sum -c SHA256SUMS > /dev/null
mkdir -p empty lists/partial cache/archives/partial log
export APT_CONFIG=/tmp/input/apt.conf LC_ALL=C DEBIAN_FRONTEND=noninteractive
[ "$(dpkg-query -W -f='${Version}' apt)" = 2.8.4ubuntu0.1 ]
dpkg-query -W -f='${Package}\t${Version}\t${Architecture}\t${Status}\n' | sort > before.tsv
cmp before.tsv base.tsv
apt-config dump > effective.conf
if grep -E '(Pre-Invoke|Post-Invoke|Pre-Install-Pkgs)' effective.conf; then exit 31; fi
# Local archive arguments select the exact reviewed payloads; no acquisition.
set -- /tmp/input/debs/*.deb
[ "$#" -eq 51 ]
: > archive-fields.tsv
for archive do
    printf '%s\t%s\t%s\n' "$(dpkg-deb -f "$archive" Package)" "$(dpkg-deb -f "$archive" Version)" "$(dpkg-deb -f "$archive" Architecture)" >> archive-fields.tsv
done
sort archive-fields.tsv > archive-fields-sorted.tsv
cmp archive-fields-sorted.tsv archive-fields-expected.tsv
apt-get --simulate --no-download --no-remove --no-install-recommends install "$@" > simulation.txt
if grep -E '^(Remv|Purg) ' simulation.txt; then exit 32; fi
sed -n '/^Inst /p' simulation.txt | sed -E 's/^Inst ([^ ]+)( \[[^]]+\])? \(([^ ]+) .*\[([^]]+)\]\)$/\1\t\3/' | sed 's/:amd64\t/\t/' | sort > selected.tsv
cmp selected.tsv selected-expected.tsv
grep -Fx '1 upgraded, 50 newly installed, 0 to remove and 7 not upgraded.' simulation.txt > /dev/null
[ ! -e /usr/sbin/policy-rc.d ] && [ ! -L /usr/sbin/policy-rc.d ]
printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d
chmod 755 /usr/sbin/policy-rc.d
phase=install
write_status -
set +e
apt-get -y --no-download --no-remove --no-install-recommends install "$@" > install.log 2>&1
code=$?
set -e
write_status -
rm /usr/sbin/policy-rc.d
# Data-only status capture; no runtime/service/agent test.
phase=state_capture
write_status -
dpkg-query -W -f='${Package}\t${Version}\t${Architecture}\t${Status}\n' > "$evidence/after.tsv"
phase=audit
write_status -
set +e
dpkg --audit > "$evidence/audit.txt" 2>&1
audit_code=$?
set -e
phase=complete
write_status -
[ "$code" -eq 0 ] && [ "$audit_code" -eq 0 ]
