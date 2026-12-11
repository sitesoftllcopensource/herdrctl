#!/usr/bin/env bash
set -euo pipefail
input=${1:?verified input tar required}
evidence=${2:?evidence directory required}
image=ubuntu@sha256:b7521181b30c566b297c6b60a0a59124213353c05552c67c76285ffef2866486
mkdir -p "$evidence"
timeout 120 docker pull --platform linux/amd64 "$image"
docker image inspect "$image" > "$evidence/image.json"
(
ulimit -f 8192
timeout 120 docker run --rm -i --platform linux/amd64 --user 10001:10001 \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --security-opt apparmor=docker-default --network none --pids-limit 128 \
  --memory 1g --cpus 2 --tmpfs /tmp:rw,nosuid,nodev,noexec,size=805306368,mode=1777 \
  --env APT_CONFIG=/tmp/solver/apt.conf --env LC_ALL=C \
  --entrypoint /bin/sh "$image" -ec '
    mkdir -p /tmp/solver/empty /tmp/solver/lists/partial /tmp/solver/cache /tmp/solver/log
    cd /tmp/solver
    tar --no-same-owner --no-same-permissions -xf -
    sha256sum -c SHA256SUMS
    test "$(dpkg-query -W -f="\${Version}" apt)" = 2.8.4ubuntu0.1
    apt-config dump > /tmp/solver/effective.conf
    if grep -E "(Pre-Invoke|Post-Invoke|Pre-Install-Pkgs)" /tmp/solver/effective.conf; then exit 1; fi
    cat /tmp/solver/effective.conf
    test ! -s /etc/machine-id
    printf "2fb19da651e94d6eec27fa30770b54e5bfec77b68446945fd4c14545cad93a6e  /var/lib/apt/extended_states\n" | sha256sum -c -
    printf "PHASING_CONFIG_BEGIN\n"
    apt-config dump | grep -Ei "(Phased|Machine-ID|Default-Release)" || true
    printf "PHASING_CONFIG_END\n"
    printf "\nBASE_STATUS_BEGIN\n"
    cat /var/lib/dpkg/status
    printf "BASE_STATUS_END\n"
    printf "\nAPT_SIMULATION_BEGIN\n"
    apt-get --simulate --no-install-recommends install ca-certificates openssh-server openssh-client python3 git bash ncurses-term tini
    printf "APT_SIMULATION_END\n"
  ' < "$input" > "$evidence/solver.txt" 2>&1
)
