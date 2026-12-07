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
