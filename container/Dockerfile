# Multiarch index verified 2026-12-07. Native ARM acceptance is deferred.
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
ARG TARGETARCH
# Snapshot freezes package resolution; updates require a reviewed lock refresh.
RUN rm -f /etc/apt/sources.list.d/ubuntu.sources && \
    printf '%s\n' 'deb [check-valid-until=no] http://snapshot.ubuntu.com/ubuntu/20261206T000000Z noble main universe' 'deb [check-valid-until=no] http://snapshot.ubuntu.com/ubuntu/20261206T000000Z noble-updates main universe' 'deb [check-valid-until=no] http://snapshot.ubuntu.com/ubuntu/20261206T000000Z noble-security main universe' > /etc/apt/sources.list && \
    apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates openssh-server openssh-client python3 git bash ncurses-term tini && \
    rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_* && \
    useradd --uid 10001 --home-dir /private/home --no-create-home --shell /bin/bash --password '*' herdr && \
    mkdir -p /run/sshd /usr/local/libexec /opt/herdr /workspace /private && \
    chown 10001:10001 /workspace /private
COPY container/versions.json container/install-tools.py /opt/herdr/
RUN python3 /opt/herdr/install-tools.py "${TARGETARCH}"
COPY container/ /opt/herdr/
RUN install -m 755 /opt/herdr/codex /usr/local/bin/codex && \
    chmod 755 /opt/herdr/entrypoint.py /opt/herdr/readiness.py && \
    printf '%s\n' 'export HOME=/private/home CODEX_HOME=/private/codex XDG_CONFIG_HOME=/private/config XDG_STATE_HOME=/private/state HERDR_SOCKET_PATH=/tmp/herdr.sock' > /etc/profile.d/herdr.sh
ENV HOME=/private/home CODEX_HOME=/private/codex XDG_CONFIG_HOME=/private/config XDG_STATE_HOME=/private/state HERDR_SOCKET_PATH=/tmp/herdr.sock TERM=xterm-256color
USER 10001:10001
WORKDIR /workspace
EXPOSE 2222
ENTRYPOINT ["/usr/bin/tini", "--", "python3", "/opt/herdr/entrypoint.py"]
