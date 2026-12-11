set -eu
umask 077
ulimit -S -f 8192
# Host inserts one fixed enum, never user text, before this script.
case "$variant" in empty|populated) ;; *) exit 40 ;; esac
evidence=/var/lib/offline-cache-evidence
mkdir -m 700 "$evidence"
phase=preflight
apt_match=0
archive_count=0
hash_match=0
native_match=0
simulation_code=-
selection_match=-
write_status() (
    ulimit -S -f 1
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$variant" "$phase" "$1" "$apt_match" "$archive_count" "$hash_match" "$native_match" "$simulation_code" "$selection_match" > "$evidence/status.tsv"
)
trap 'script_code=$?; trap - 0; write_status "$script_code"; exit "$script_code"' 0
write_status -
mkdir -p /tmp/input
cd /tmp/input
phase=extraction
write_status -
(ulimit -S -f 143319; exec tar --no-same-owner --no-same-permissions -xf -)
phase=validation
write_status -
sha256sum -c SHA256SUMS > /dev/null
hash_match=1
mkdir -p empty lists/partial cache/archives/partial log
export APT_CONFIG=/tmp/input/apt.conf LC_ALL=C DEBIAN_FRONTEND=noninteractive
[ "$(dpkg-query -W -f='${Version}' apt)" = 2.8.4ubuntu0.1 ]
apt_match=1
dpkg-query -W -f='${Package}\t${Version}\t${Architecture}\t${Status}\n' | sort > before.tsv
cmp before.tsv base.tsv
apt-config dump > effective.conf
if grep -E '(Pre-Invoke|Post-Invoke|Pre-Install-Pkgs)' effective.conf; then exit 41; fi
[ "$(apt-config shell value Dir::Cache::archives/d)" = "value='/tmp/input/cache/archives/'" ]
set -- /tmp/input/debs/*.deb
[ "$#" -eq 51 ]
archive_count=51
: > archive-fields.tsv
for archive do
    printf '%s\t%s\t%s\n' "$(dpkg-deb -f "$archive" Package)" "$(dpkg-deb -f "$archive" Version)" "$(dpkg-deb -f "$archive" Architecture)" >> archive-fields.tsv
done
sort archive-fields.tsv > archive-fields-sorted.tsv
cmp archive-fields-sorted.tsv archive-fields-expected.tsv
# Same native print-only name derivation in BOTH clean variants. No fetching,
# installation, maintainer scripts, or raw output export. Unknown format fails.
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
native_match=1
# Both variants start with the same empty cache. Only B creates hard links to
# the already SHA256-verified bytes, under names confirmed by native APT above.
phase=cache_setup
write_status -
[ -z "$(find cache/archives -type f -o -type l)" ]
if [ "$variant" = populated ]; then
    while IFS="$(printf '\t')" read -r source name size sha selector; do
        ln "$source" "cache/archives/$name"
        printf '%s  %s\n' "$sha" "cache/archives/$name"
    done < cache-map.tsv > cache-checksums.txt
    sha256sum -c cache-checksums.txt > /dev/null
fi
# Identical literal51 local arguments and flags in both A/B variants.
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
phase=selection
selection_match=0
write_status -
if grep -E '^(Remv|Purg) ' simulation.txt; then exit 43; fi
sed -n '/^Inst /p' simulation.txt | sed -E 's/^Inst ([^ ]+)( \[[^]]+\])? \(([^ ]+) .*\[([^]]+)\]\)$/\1\t\3/' | sed 's/:amd64\t/\t/' | sort > selected.tsv
cmp selected.tsv selected-expected.tsv
grep -Fx '1 upgraded, 50 newly installed, 0 to remove and 7 not upgraded.' simulation.txt > /dev/null
selection_match=1
phase=complete
write_status 0
# END: deliberately no installation/policy/service/package-script/audit path.
