# Compatibility, provenance and evidence

## Pinned components and validation limits

| Component | Pin/evidence | Status |
| --- | --- | --- |
| Herdr original TUI | [v0.9.5](https://github.com/herdrdev/herdr/releases/tag/v0.9.5), commit `2ecf19a92fc3a7fff75b6ce3655ef04f4625ec01` | source and AMD64/ARM64 release digests pinned |
| Codex CLI | [rust-v0.174.0](https://github.com/openai/codex/releases/tag/rust-v0.174.0), commit `2d42293d1d32079068f1e4ed8aa70fdbf146ec01` | source and both release digests pinned |
| Ubuntu | 24.04 index `sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391` | registry index contains AMD64 and ARM64 |
| OS packages | Ubuntu snapshot `20261206T000000Z`, noble/update/security main+universe | build definition; resolution/build not executed |
| Longhorn | explicit existing `longhorn`, V1, supplied inventory 1.12.1 | runtime compatibility not certified; no storage changes provided |
| Kubernetes | supplied k3s 1.36.x inventory | standard apps/v1 Deployment + core/v1 resources; no live schema validation |

Exact binary download checksums and source commits live in
[`container/versions.json`](../container/versions.json). The installer verifies
SHA256 before writing executables. The complete official Codex package is installed
under `/usr/local/libexec/codex-package`; `/usr/local/libexec/codex` is a relative
symlink to its `bin/codex`. The existing auth wrapper stays unchanged. The installer
validates the exact package manifest, expected executables and notice metadata,
rejects duplicate/traversal/special/privileged files, and permits only individually
reviewed internal links to regular archive files (both locks currently allow none;
the validated AMD64 archive requires none).
No generic tar extraction is used. Hashes are provenance checks, not signature
verification or vulnerability certification. See [license scope](../container/licenses/README.md).
The repository's existing license remains unchanged.

The Ubuntu index and snapshot freeze build inputs, not a claim of byte-identical
OCI image output. HTTP bootstrap package transport relies on Ubuntu's signed
APT metadata/package hashes; no signature bypass is enabled. Verify snapshot
availability and package resolution during the first approved build. Final
runtime images must be referenced by digest, not mutable tags.

Build design uses BuildKit TARGETARCH and separate AMD64/ARM64 assets; unknown
architectures fail closed. PoC manifests intentionally accept AMD64 Ryzen only.
Cross-building ARM is not native acceptance. Native ARM requires commissioned
SSD workers; SD Pis and all three management nodes remain excluded. Rebuild
native dependencies/caches on architecture changes.

## Source contracts inspected

Herdr tag source: `src/main.rs` foreground `herdr server`;
`src/cli/server.rs` graceful `herdr server stop`;
`src/cli/status.rs` `herdr status server --json` fields `running`, `compatible`,
`endpoint_compatible`, `capabilities.surface_interest` and `health_check`;
`src/config/io.rs` XDG paths; `src/integration/env.rs` CODEX_HOME support.
Startup installs the pinned binary's bundled Codex integration locally; it does
not run remote machine setup or an installer downloaded at runtime.

Official [Codex authentication documentation](https://developers.openai.com/codex/auth)
describes ephemeral credential storage, provider `env_key`, refreshable file auth
and separate API billing, supporting the credential boundary. Moving documentation
is not exact-version runtime evidence. Pinned Codex source `codex-rs/login/src/auth/storage.rs` and
`codex-rs/model-provider-info/src/lib.rs` independently confirm ephemeral storage
and `env_key` support. Verify configuration behavior with the binary before live use.

## Offline validation and runtime limits

`make test` executes Python standard-library tests, compilation, shell syntax and
whitespace validation. Tests cover required rendering inputs, node/image
rejection, retained independent claims, least privilege, credential mounts,
protocol/banner readiness, hash mismatch, safe archive extraction and supervised
shutdown, disconnected defaults and persistent-session/ephemeral-auth separation.
Subprocess tests exercise the production adapter main/exec boundary with a local
Python stub executable and synthetic non-secret inputs: disconnected/missing/
malformed credentials and ephemeral execution requests never launch the stub;
explicit opt-in passes only the selected fixture into the process environment,
retains the durable session path and emits no credential contents. They do **not** start Herdr/Codex/sshd or contact a model/cluster.

Container build/runtime acceptance is **unverified**. The build procedure
requires a reachable Docker daemon and BuildKit/buildx. Do not interpret offline
tests as proof that rootless sshd, PTYs, sandbox syscalls, hooks, provider authentication,
shutdown persistence or multiarch binaries work together. These are explicit
gates in the runbook. Offline tests do not execute downloaded release binaries.

Requirements and decision history belong in
[SS-24](https://sitesoftllc.atlassian.net/browse/SS-24) and the
[architecture documentation](https://sitesoftllc.atlassian.net/wiki/spaces/SiteSoft/pages/180453397).
Repository scope does not confer design acceptance. Historical approval, review
and build evidence is recorded in the Confluence
[test plan](https://sitesoftllc.atlassian.net/wiki/spaces/SiteSoft/pages/180420619).

## Subscription adapter: pinned source contracts

Pinned Codex commit `2d42293d1d32079068f1e4ed8aa70fdbf146ec01` defines
these contracts independently of moving documentation:

- `codex-rs/core/config.schema.json`: `ForcedLoginMethod` enum is exactly
  `chatgpt` / `api`; file and ephemeral auth stores are supported.
- `codex-rs/cli/src/main.rs` (`LoginCommand`, dispatch): `login --device-auth`,
  `login status` and `logout` are present. `codex-rs/cli/src/login.rs` checks
  the selected login method before device/key flows.
- `codex-rs/login/src/auth/storage.rs`: auth.json is under CODEX_HOME, includes
  `auth_mode`, `OPENAI_API_KEY`, `tokens`, `last_refresh`; file saves use a private
  0600 temporary file and atomic replacement. No read-only mount/symlink adapter.
- `codex-rs/model-provider-info/src/lib.rs`: built-in OpenAI provider requires
  native OpenAI authentication; custom `env_key` providers are supported.

These are **source-contract checks**, not proof that the containerized binary,
headless device flow, provider refresh or subscription entitlement works. Offline
validation uses synthetic credentials, not real accounts or model requests.

### Offline acceptance mapping

Passing offline regressions does not grant product acceptance. AUTH-5/7 require
an offline two-mode alternating launch fixture, separately from the two-live-instance
gate. That fixture alternates subscription/API/subscription/API with separate
homes, mode files and credentials, checks selected routing and unchanged
history/auth, and verifies missing API credentials do not use the cached alternate
login. After failure and explicit mode switches in one instance, the unaffected
instance must retain its launch arguments, environment, auth and history.

Command-first validation rejects leading-option auth command
forms before exec, and local TOML allowlisting rejects conflicting provider/auth
configuration in both modes. Negative tests cover user, system, current-directory
and ancestor project layers, malformed TOML, profiles, symlinks and managed files.
These checks do not establish a native exploit or successful live auth.

Pinned source inspection at Codex commit
`2d42293d1d32079068f1e4ed8aa70fdbf146ec01`:

- `codex-rs/config/src/loader/mod.rs` documents layered system, cloud, user,
  profile, cwd/project and runtime configuration. Selecting a provider name alone
  is not a general rejection of ambiguous file configuration.
- `codex-rs/model-provider-info/src/lib.rs::merge_configured_model_providers`
  preserves built-in OpenAI inference/auth identity and permits only a validated
  catalog URL override for that entry. Thus a configured OpenAI `base_url` or
  `env_key` is not, by itself, proof of an endpoint/auth bypass in this version.
  The wrapper nevertheless rejects those fields to meet the explicit-config
  contract. Offline tests do not establish a native binary exploit.

See the runbook's supported-configuration restrictions; enterprise cloud policy,
native reload behavior and hostile same-user mutation are not offline-proven.

`tests/test_auth_modes.py` exercises the real `main()` → `launch()` path with
only `execve` mocked and synthetic credentials; existing subprocess tests still
exercise successful/failed execution through a local stub. `make test` covers:

| Product case | Offline evidence | Still requires live/build acceptance |
| --- | --- | --- |
| Subscription without API key | synthetic private token file; one exec; no ambient key/access-token/base-URL variables | device login and account entitlement |
| No paid/cross-mode fallback | wrong-mode cached auth rejected; subscription never receives API key; API uses explicit key and ephemeral store | native expiry/refresh/quota error behavior |
| Instance-local credentials, no clone | different PVC/config names; another auth home is not discovered; symlink rejected; no PVC dataSource | cluster isolation/RBAC and provisioning uniqueness |
| Persistence and re-auth recovery | unchanged session bytes over repeated launches, recovery commands and mode switches | actual pod restart/native session resume |
| Safe deliberate switching | immutable mode-specific ConfigMap, changed pod template, Recreate; no credential mount outside API mode | quiesce, pod termination/fencing, detach and new pod acceptance |
| Disconnected default | no credential Secret; execution refused even with cached/ambient auth | transport readiness under exact pod security |

The expiry test deliberately leaves old `last_refresh` to native Codex: it does
not pretend to validate token expiry offline. CLI/env checks are workflow guards,
not protection from the same trusted user deliberately bypassing the wrapper.

## Ubuntu 26.04 build candidate

The Ubuntu 26.04 candidate multiarch index is
`sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd`
with architecture manifests:

- AMD64: `sha256:59ece4bf6b7ecc5850550e13c2703fd252715fa4b0108bddb402651f68274c4c`
- ARM64: `sha256:342e1ed93443c2aa3cc044a6aea80973526c163f0944115564890a18de7d2ace`

The pinned-date snapshot `https://snapshot.ubuntu.com/ubuntu/20261206T000000Z/`
serves Release metadata for `resolute`, `resolute-updates`, `resolute-security`.
The base `resolute` main+universe package inventory covers all requested Dockerfile
packages on AMD64 and ARM64. Versions below are **base-suite inventory**, not a
simulated APT resolution with updates/security or a signed build inventory. Verify
Packages.xz hashes against Release metadata and validate APT signatures during the
build gate:

| Package | Base-suite version (both architectures) |
| --- | --- |
| bash | 5.3-2ubuntu1 |
| ca-certificates | 20260223 |
| git | 1:2.53.0-1ubuntu1 |
| ncurses-term | 6.6+20251231-1 |
| openssh-client / openssh-server | 1:10.2p1-2ubuntu3 |
| python3 | 3.14.3-0ubuntu2 |
| tini | 0.19.0-6 |

26.04 is a build candidate, but retain the current
24.04 Dockerfile until an actual 26.04 build/runtime gate passes. The candidate
requires both the 26.04 digest and all three APT suites changed to `resolute*`;
changing only FROM would mix releases. The 24.04 pin is not an intrinsic runtime
requirement. Codex assets are musl-targeted; this alone does not validate Herdr,
OpenSSH 10.2 rootless behavior, Python 3.14 compatibility, PTY/SFTP, hooks, or Codex
sandboxing. Offline Python 3.11 test coverage does not establish Python 3.14 compatibility.

Image build, package installation/resolution, signature verification via APT and
runtime acceptance remain unverified. Run section 2 of the runbook on a trusted
no-spend builder for the candidate before accepting migration. Preserve the non-root/security
constraints; report failures rather than weakening controls.

## Native Linux sandbox gate

Codex 0.174.0 ships its own `codex-resources/bwrap` in the complete package.
The image no longer installs a competing system Bubblewrap. The bundled AMD64
helper reports `bubblewrap built for Codex`, not `0.9.0`; its SHA256 is
`512b7d47b27de10e13e86525a03d43c1a85422021b013bb15dc6384ae51f6425`.
Its source is `codex-rs/bwrap` plus `codex-rs/vendor/bubblewrap` at the pinned
Codex commit. Existing system-0.9.0 policy evidence is not a runtime trace of this
helper; policy candidates must be re-derived for the selected package and host.
This is a runtime dependency, not setuid/privileged execution.
Pinned source: [launcher selection](https://github.com/openai/codex/blob/2d42293d1d32079068f1e4ed8aa70fdbf146ec01/codex-rs/linux-sandbox/src/launcher.rs),
[namespace arguments](https://github.com/openai/codex/blob/2d42293d1d32079068f1e4ed8aa70fdbf146ec01/codex-rs/linux-sandbox/src/bwrap.rs).

Installing the helper does **not** establish sandbox compatibility. Codex asks
Bubblewrap for user, PID, IPC and network namespaces and mount operations. Stock
Docker seccomp restricts namespace creation/mount operations without
`CAP_SYS_ADMIN`; the current cap-drop-ALL contract can therefore block native
sandbox startup. AppArmor and host user-namespace policy can independently block
it. An EPERM result alone cannot identify the responsible layer; inspect effective
host policy and audit evidence before attributing it to a specific mechanism.
Do not disable the sandbox, seccomp, AppArmor or no-new-privileges, add capabilities,
or switch to privileged mode to make this gate pass.

`scripts/check-native-sandbox.py` runs inside the disposable least-privilege CI
container with no credentials. It records helper/version, relevant proc policy
facts, a child-only user-namespace probe, native help and this pinned CLI operation:

```sh
/usr/local/libexec/codex sandbox -P :workspace -C /workspace -- \
  /bin/sh -c 'printf NATIVE_SANDBOX_OK > native-sandbox-probe.txt'
```

This uses the built-in workspace-write profile and checks a harmless file write.
It does not run an agent/provider or bypass login. Failure remains a failing CI
gate, not a passing skip. Docker `Seccomp: 2`, successful login and service
readiness are not evidence that native sandbox commands work. A compatible host
policy/runtime design requires separate review; until this gate passes on the
intended host, sandboxed file-task acceptance is blocked. Do not spend model
quota retrying that infrastructure failure.

## Complete-package offline checks

`scripts/check-package.py` runs before the native sandbox gate in standard CI.
It checks the actual `/usr/local/libexec/codex` symlink and package manifest,
reports executable hashes using bounded 1 MiB streaming reads and peak RSS, validates the voice manifest/library hashes, starts
Code Mode host on stdio (HTTP/2 SETTINGS followed by EOF), starts exec-server on
stdio, and checks CLI/ripgrep/Bubblewrap versions. It uses a fresh credential-free
home, no feature toggles, model requests or network transports. Source resolution
uses `InstallContext::current()`/`std::env::current_exe()` and the discovered
package's `bin`, `codex-path` and `codex-resources` directories; see
[install context](https://github.com/openai/codex/blob/2d42293d1d32079068f1e4ed8aa70fdbf146ec01/codex-rs/install-context/src/lib.rs).

A staged check of the actual AMD64 archive can be run with `--binary` pointing
to an equivalent staged symlink and `--versions container/versions.json`. Such
checks do not establish container-root execution, full Code Mode agent integration,
voice/audio operation, or native sandbox acceptance. ARM assets are digest-pinned
but have no native execution acceptance. Complete-package CI still requires a
Docker builder; the native sandbox failure is never converted to a passing skip.
The native gate observes open/read events on the canonical bundled Bubblewrap
inode during the real CLI sandbox command, after standalone checks have finished.
These are helper-file access events, not proof of execution or process
attribution: inotify supplies neither. Interpret them alongside native outcome,
stderr and pinned source resolution. The successful native file-write gate remains
required; access events do not establish full Code Mode integration or namespace
creation. Inotify needs no added
capabilities or policy relaxation; unavailable observation fails the gate.
