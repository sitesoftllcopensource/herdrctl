# Compatibility, provenance and evidence

## Verified read-only on 2026-12-07

| Component | Pin/evidence | Status |
| --- | --- | --- |
| Herdr original TUI | [v0.9.5](https://github.com/herdrdev/herdr/releases/tag/v0.9.5), commit `2ecf19a92fc3a7fff75b6ce3655ef04f4625ec01` | tag/source and AMD64/ARM64 release digests revalidated |
| Codex CLI | [rust-v0.174.0](https://github.com/openai/codex/releases/tag/rust-v0.174.0), commit `2d42293d1d32079068f1e4ed8aa70fdbf146ec01` | tag/commit and both release digests revalidated |
| Ubuntu | 24.04 index `sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391` | registry index contains AMD64 and ARM64 |
| OS packages | Ubuntu snapshot `20261206T000000Z`, noble/update/security main+universe | build definition; resolution/build not executed |
| Longhorn | explicit existing `longhorn`, V1, supplied inventory 1.12.1 | not queried or changed; runtime compatibility not certified |
| Kubernetes | supplied k3s 1.36.x inventory | standard apps/v1 Deployment + core/v1 resources; no live schema validation |

Exact binary download checksums and source commits live in
[`container/versions.json`](../container/versions.json). The installer verifies
SHA256 before writing an executable and extracts only the named regular archive
member (no general archive extraction). Hashes are release provenance checks,
not signature verification or vulnerability certification. Upstream license:
Herdr and Codex Apache-2.0; preserve their license notices for redistribution.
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
was fetched on 2026-12-07 (redirect to ChatGPT Learn): ephemeral credential storage,
provider `env_key`, refreshable file auth and separate API billing support the
proposed credential boundary. Moving documentation is not exact-version runtime
evidence. Pinned Codex source `codex-rs/login/src/auth/storage.rs` and
`codex-rs/model-provider-info/src/lib.rs` independently confirm ephemeral storage
and `env_key` support. Verify configuration behavior with the binary before live use.

## Evidence from this repository change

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

Container build/runtime checks are **not performed**: Docker CLI exists but its
daemon is unreachable; buildx is also absent. Do not interpret offline tests as
proof that rootless sshd, PTYs, sandbox syscalls, hooks, provider authentication,
shutdown persistence or multiarch binaries work together. These are explicit
future gates in the runbook. No downloaded executable was run for this change.

Discovery input: Architect's 2026-12-06 SS-21 report; current
[SS-24](https://sitesoftllc.atlassian.net/browse/SS-24) and
[architecture](https://sitesoftllc.atlassian.net/wiki/spaces/SiteSoft/pages/180453397).
All ADRs remain Proposed; scoped repo approval does not accept them wholesale.

## Subscription adapter: exact-version evidence (2026-12-07)

Pinned Codex commit `2d42293d1d32079068f1e4ed8aa70fdbf146ec01` was read
from upstream source, independently of moving documentation:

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
headless device flow, provider refresh or subscription entitlement works. No real
account, downloaded executable or model was used in this implementation.

### Offline acceptance mapping

Correction to the initial `4120b67` report: AUTH-4 was **FAIL in independent
review**, despite its 37 passing tests, because leading options hid auth commands
from wrapper validation and conflicting local config was not rejected. The
subsequent fixes require independent review; passing regressions do not grant
product acceptance. AUTH-5/7 also require the offline two-mode alternating launch
fixture (now included), separately from the deferred two-live-instance gate.
That fixture alternates subscription/API/subscription/API with separate homes,
mode files and credentials, checks selected routing and unchanged history/auth,
and verifies missing API credentials do not use the cached alternate login.

Review hardening: command-first validation rejects leading-option auth command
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
  contract. No native binary exploit was run.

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

## Ubuntu 26.04 assessment (2026-12-07)

Registry lookup of `library/ubuntu:26.04` returned multiarch index
`sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd`.
The response bytes matched that SHA256. It includes:

- AMD64: `sha256:59ece4bf6b7ecc5850550e13c2703fd252715fa4b0108bddb402651f68274c4c`
- ARM64: `sha256:342e1ed93443c2aa3cc044a6aea80973526c163f0944115564890a18de7d2ace`

The pinned-date snapshot `https://snapshot.ubuntu.com/ubuntu/20261206T000000Z/`
serves Release metadata for `resolute`, `resolute-updates`, `resolute-security`.
Base `resolute` main+universe Packages.xz indexes for AMD64 and ARM64 were fetched
and SHA256-checked against the HTTPS Release metadata. All requested Dockerfile
packages exist on both architectures (versions below are **base-suite inventory**,
not a simulated APT resolution with updates/security or a signed build inventory):

| Package | Base-suite version (both architectures) |
| --- | --- |
| bash | 5.3-2ubuntu1 |
| ca-certificates | 20260223 |
| git | 1:2.53.0-1ubuntu1 |
| ncurses-term | 6.6+20251231-1 |
| openssh-client / openssh-server | 1:10.2p1-2ubuntu3 |
| python3 | 3.14.3-0ubuntu2 |
| tini | 0.19.0-6 |

**Recommendation:** 26.04 is a viable build candidate, but retain the current
24.04 Dockerfile until an actual 26.04 build/runtime gate passes. The candidate
requires both the 26.04 digest and all three APT suites changed to `resolute*`;
changing only FROM would mix releases. No technical requirement for 24.04 was
established. Codex assets are musl-targeted; this alone does not validate Herdr,
OpenSSH 10.2 rootless behavior, Python 3.14 compatibility, PTY/SFTP, hooks, or Codex
sandboxing. The present offline tests run on host Python 3.11, not Python 3.14.

Docker daemon access was attempted and failed at `/var/run/docker.sock`. No image
build, package installation/resolution, signature verification via APT, or runtime
execution was performed. Run section 2 of the runbook on a trusted no-spend builder
for the candidate before accepting migration. Preserve the non-root/security
constraints; report failures rather than weakening controls.
