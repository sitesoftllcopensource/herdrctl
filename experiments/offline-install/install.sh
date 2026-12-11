set -eu
umask 077
# Docker enforces a byte-exact hard RLIMIT_FSIZE of 208369664.
# Pinned Ubuntu /bin/sh is dash: -f uses 512-byte blocks (synthetically tested).
# Keep ordinary diagnostics <=4 MiB. Raise SOFT limits only in scoped children.
# Staging: ceil(73379142 / 512). Install: ceil((78202872 + 130166784) / 512).
ulimit -S -f 8192
# Overlay-backed evidence survives stop; it is removed with the named container.
# Inputs remain on /tmp tmpfs; raw output is bounded supervisor memory only.
evidence=/var/lib/offline-install-evidence
mkdir -m 700 "$evidence"
phase=preflight
code=-
audit_code=-
simulation_code=-
write_status() (
    ulimit -S -f 1
    printf '%s\t%s\t%s\t%s\t%s\n' "$phase" "$1" "$code" "$audit_code" "$simulation_code" > "$evidence/status.tsv"
)
trap 'script_code=$?; trap - 0; write_status "$script_code"; exit "$script_code"' 0
write_status -
mkdir -p /tmp/input
cd /tmp/input
phase=extraction
write_status -
(ulimit -S -f 143319; exec tar --no-same-owner --no-same-permissions -xf -)
phase=checksum
write_status -
sha256sum -c SHA256SUMS > /dev/null
phase=base_check
write_status -
mkdir -p empty lists/partial cache/archives/partial log
export APT_CONFIG=/tmp/input/apt.conf LC_ALL=C DEBIAN_FRONTEND=noninteractive
[ "$(dpkg-query -W -f='${Version}' apt)" = 2.8.4ubuntu0.1 ]
dpkg-query -W -f='${Package}\t${Version}\t${Architecture}\t${Status}\n' | sort > before.tsv
cmp before.tsv base.tsv
apt-config dump > effective.conf
if grep -E '(Pre-Invoke|Post-Invoke|Pre-Install-Pkgs)' effective.conf; then exit 31; fi
[ "$(apt-config shell value Dir::Cache::archives/d)" = "value='/tmp/input/cache/archives/'" ]
# Local archive arguments select the exact reviewed payloads; no acquisition.
set -- /tmp/input/debs/*.deb
[ "$#" -eq 51 ]
: > archive-fields.tsv
for archive do
    printf '%s\t%s\t%s\n' "$(dpkg-deb -f "$archive" Package)" "$(dpkg-deb -f "$archive" Version)" "$(dpkg-deb -f "$archive" Architecture)" >> archive-fields.tsv
done
sort archive-fields.tsv > archive-fields-sorted.tsv
cmp archive-fields-sorted.tsv archive-fields-expected.tsv
phase=native_names
write_status -
set --
while IFS="$(printf '\t')" read -r source name size sha selector; do
    set -- "$@" "$selector"
done < cache-map.tsv
[ "$#" -eq 51 ]
apt-get --print-uris -o Acquire::ForceHash=SHA256 download "$@" > native-uris.txt
# Emit only filename/size/SHA256 for comparison, never the URI. Strict four-field
# print-URI grammar, exactly51 records; all other native stdout is rejected.
awk 'NF != 4 || $1 !~ /^\047https:\/\/snapshot\.ubuntu\.com\/ubuntu\/20261206T000000Z\// || $1 !~ /\047$/ || $2 !~ /^[A-Za-z0-9.+%:_-]+\.deb$/ || $3 !~ /^[0-9]+$/ || $4 !~ /^SHA256:[0-9a-f]+$/ || length($4) != 71 { bad=1; next } { print $2 "\t" $3 "\t" substr($4,8); count++ } END { if (bad || count != 51) exit 42 }' native-uris.txt > native-map-unsorted.tsv
sort native-map-unsorted.tsv > native-map.tsv
cut -f2-4 cache-map.tsv | sort > expected-map.tsv
cmp native-map.tsv expected-map.tsv
# Populate only the verified native cache names with these same archive bytes.
phase=cache_setup
write_status -
[ -z "$(find cache/archives -type f -o -type l)" ]
while IFS="$(printf '\t')" read -r source name size sha selector; do
    ln "$source" "cache/archives/$name"
    printf '%s  %s\n' "$sha" "cache/archives/$name"
done < cache-map.tsv > cache-checksums.txt
sha256sum -c cache-checksums.txt > /dev/null
set -- /tmp/input/debs/*.deb
[ "$#" -eq 51 ]
phase=simulation
write_status -
set +e
apt-get --simulate --no-download --no-remove --no-install-recommends install "$@" > simulation.txt
simulation_code=$?
set -e
write_status -
[ "$simulation_code" -eq 0 ] || exit "$simulation_code"
phase=comparison
write_status -
if grep -E '^(Remv|Purg) ' simulation.txt; then exit 32; fi
sed -n '/^Inst /p' simulation.txt | sed -E 's/^Inst ([^ ]+)( \[[^]]+\])? \(([^ ]+) .*\[([^]]+)\]\)$/\1\t\3/' | sed 's/:amd64\t/\t/' | sort > selected.tsv
cmp selected.tsv selected-expected.tsv
grep -Fx '1 upgraded, 50 newly installed, 0 to remove and 7 not upgraded.' simulation.txt > /dev/null
phase=policy
write_status -
[ ! -e /usr/sbin/policy-rc.d ] && [ ! -L /usr/sbin/policy-rc.d ]
printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d
chmod 755 /usr/sbin/policy-rc.d
phase=install
write_status -
set +e
# Raw output stays in the existing bounded supervisor pipe, never exported.
# Disable APT/dpkg own raw log files; package-created files retain the hard cap.
(ulimit -S -f 406972 || exit 33
 exec apt-get -y -o Dir::Log::Terminal=/dev/null -o Dir::Log::History=/dev/null \
   -o Dpkg::Options::=--log=/dev/null \
   --no-download --no-remove --no-install-recommends install "$@")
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
