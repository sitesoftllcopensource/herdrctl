# Single-instance PoC runbook

## Scope and owners

Developer owns repository implementation and offline evidence. Architect reviews
architecture/PR; PM provides product-scope and credential-mode recommendations.
Product Owner authorizes the live account/credential mode and any spend through Architect
for SS-35. Human approval is also required for SS-34 design and SS-36 live changes.
This PR is not permission to merge, build on paid infrastructure, deploy or test
with a real account. Commands below are **future manual procedures**, except the
explicit offline section. No auto-install or cluster-management CLI is wrapped.

## 1. Offline checks (authorized)

```sh
make test
python3 scripts/render.py --help
```

Render with real *approved* parameters after review; values shown are shell
variables, not defaults or implicit approvals. `IMAGE` must include `@sha256:`.
The default is disconnected auth with no agent credential mount.
For subscription mode select `--auth-mode subscription` with **no** credential
Secret. For deliberate API mode select `--auth-mode api-key
--credential-secret "$INSTANCE_API_SECRET"`. Actual live use requires the account
and spend gates below; rendering only chooses the desired per-instance mode.
Use a fresh output directory; the renderer refuses to overwrite existing files.

```sh
python3 scripts/render.py \
  --namespace "$NAMESPACE" --instance "$INSTANCE" --worker "$APPROVED_WORKER" \
  --image "$IMAGE" --ssh-secret "$SSH_SECRET" \
  --workspace-size "$WORKSPACE_SIZE" --private-size "$PRIVATE_SIZE" \
  --output rendered/poc
```

`storage.json` contains two independent PVCs; `compute.json` contains only the
one-replica Deployment, ClusterIP Service and non-secret immutable mode-specific ConfigMap. Resource defaults (500m/1Gi request,
2 CPU/4Gi limit) are a proposed starting profile, not a capacity finding. Review
resource/PVC sizes and the explicit worker before any apply.

## 2. Container build and CI

The `Container baseline` pull-request workflow runs on the standard public-repo
GitHub-hosted AMD64 runner. It runs offline checks, builds the pinned Ubuntu 24.04
image with Buildx, and tests disconnected non-root startup, SSH, SFTP, PTY,
graceful stop/restart and workspace/private-data persistence. Actions are SHA
pinned, permissions are read-only, and non-secret evidence is retained for seven
days. It does not publish images, deploy, merge or invoke a provider. See the PR's
workflow results for actual build/smoke outcomes; workflow presence is not proof
of success. Ubuntu 26.04 remains a separate candidate, not the baseline.

Docker smoke coverage is not native-client, Kubernetes/Longhorn, Codex sandbox
execution or authenticated resume acceptance. Preserve security controls and
report failures rather than weakening them.

For a local equivalent, use a trusted, no-spend Docker/BuildKit host and review
package resolution first:

```sh
docker buildx build --platform linux/amd64 -f container/Dockerfile \
  -t herdr-poc:ss-24 --load .
```

Capture build log, asset checksum verification, installed package inventory,
`herdr --version`, `codex --version`, image digest and license notices. Do not
execute model requests. Check the pinned release's current Linux security/
sandbox regressions before accepting the stack. ARM64 build design is included,
but no ARM build or native execution success is claimed.

Validate rootless sshd, PTY/SFTP and the Herdr foreground server under the exact
pod security settings on an authorized test host. Preserve RuntimeDefault,
non-root and no-capability settings if Codex sandboxing fails; report the failure
instead of adding privilege or disabling the sandbox.

## 3. Pre-deployment human gates

- Record design/change approval, exact eligible AMD64 worker and capacity.
- Reuse approved private routing and separate management authentication. Verify
  existing isolation before exposing even a ClusterIP. No VPN changes here.
- Confirm existing workload namespace and SSH Secret reference (`authorized_keys`).
  Disconnected mode needs no agent Secret; the opt-in API adapter requires a
  separate explicit Secret reference with key `api-key`. Provisioning is
  outside this repo. Never put actual values in files, commands, logs or tickets.
- Product Owner must approve the live credential/account and any spend choice through
  Architect before SS-35. PM review is scope advice, not spending authorization.
  Subscription mode uses attended device login and this instance’s writable
  private auth file. Confirm account entitlement and device-login eligibility;
  never copy another instance’s auth.json. API Secrets must not be shared between
  instances. No credential is supplied or provisioned by the renderer.
- Confirm Longhorn class, available capacity and healthy replica placement;
  compute selection does not constrain storage replicas. Do not change Longhorn.
- Confirm image digest, client Herdr version, host-key enrollment channel and
  rollback image. Preserve separate storage backups; replication is not backup.

## 4. Manual deploy (only after those gates)

```sh
kubectl --context "$APPROVED_CONTEXT" -n "$NAMESPACE" apply -f rendered/poc/storage.json
kubectl --context "$APPROVED_CONTEXT" -n "$NAMESPACE" apply -f rendered/poc/compute.json
kubectl --context "$APPROVED_CONTEXT" -n "$NAMESPACE" rollout status deployment/"$INSTANCE"
```

Record PVC/PV identities, placement, volume health, pod security and readiness.
No separate liveness restart is configured: readiness failure should not kill
live agents; the supervisor exits on either service's death. Initial startup has
a bounded startup probe. Secret mounts and fsGroup must be readable by UID 10001.

Through the already-approved private SSH route (restricted ProxyJump if needed),
verify the SSH host fingerprint out of band and pin it in a dedicated known-hosts
file. Do not disable host-key checking. Client SSH config should include:

```sshconfig
Host herdr-poc
    HostName <approved-private-target>
    Port 2222
    User herdr
    StrictHostKeyChecking yes
    UserKnownHostsFile ~/.ssh/known_hosts.herdr-poc
    ForwardAgent no
    # ProxyJump <existing-approved-gateway>
```

Before saving a native Herdr machine, run read-only checks:

```sh
ssh herdr-poc 'herdr status client --json'
ssh herdr-poc 'herdr status server --json'
sftp herdr-poc
```

Readiness has three distinct layers, none of which invokes a model:

1. SSH: `readiness.py` verifies the SSH-2.0 banner locally. Host-key trust and
   authenticated remote command/SFTP checks remain separate human-run gates.
2. Herdr: the same probe checks running/compatible endpoint and surface-interest/
   health-check capabilities. This drives pod transport readiness.
3. Credentials: `ssh herdr-poc 'codex --credential-status'` reports only
   `disconnected`, `unsupported-mode`, `credential-unavailable`, or
   `credential-present-unvalidated`, `subscription-login-required`,
   `subscription-wrong-auth-mode`, or `subscription-present-unvalidated`. It never prints tokens or contacts a
   provider. A present key does not prove authorization, account eligibility,
   quota or successful model use. Credential availability deliberately does not
   gate transport readiness: disconnected SSH/Herdr remains available.

No credential reference is selected by default. Agent launch fails clearly when
not explicitly configured; a session resume with unavailable credentials may
restore a shell or show an adapter error, never proof of resumed work.

Validate native capabilities, not merely port openness. Then use the pinned client's native `herdr machine add` interactive
flow for this SSH target. **Decline all install/update/server replacement prompts**;
resolve mismatches in the reviewed image. No remote setup auto-install is allowed.
Client `herdr machine status --json` must show compatible/reachable transport.

## Subscription login, recovery and auth-mode switching

These are future **explicitly authorized, attended** operations, not actions
performed by this PR. From the target instance's private SSH shell, when its
selected mode is subscription:

```sh
codex --credential-status
codex login --device-auth
codex --credential-status
```

Complete device authorization privately in the requesting user's browser. Do not
paste codes, URLs, auth.json, login logs or account identifiers into a shared
channel. Device-login entitlement/organization policy may reject the flow; stop
and report that result, never fall back to API. The wrapper deliberately supports
only device login, `login status`, and `logout` in subscription mode, not key or
access-token import. Native Codex atomically maintains the writable mode-0600
file and refreshes tokens. A local `*-present-unvalidated` result is not proof of
valid authentication, subscription capacity, account eligibility or model access.

On expired/revoked login: stop affected agent work, retain its explicit native
session ID, run `codex logout` then `codex login --device-auth` in the **same
instance**, and resume the chosen ID after successful re-authentication. Do not
remove CODEX_HOME or session files. A quota/limit error may require waiting or
account-owner intervention, not re-login; report it and stop. No automatic API
retry exists. Native Codex's runtime error text/refresh behavior remain a live
test gate, not an offline-tested claim. Logout can revoke provider credentials;
perform it only for the approved account after quiescing other same-instance
Codex processes.

To switch modes or accounts safely (including returning to disconnected):

1. Preserve work and session IDs. Quiesce **all** agent PTYs. If retiring the
   subscription credential, explicitly log out before stopping compute.
2. Use section 6 to scale this instance to zero and wait for the old pod to be
   gone. Confirm no writers; fence an unreachable node before proceeding.
3. Render into a new output directory with the same instance/namespace/storage
   parameters and the new explicit mode. API requires its own approved,
   instance-specific Secret. Review the diff: claims unchanged, selected mode
   and optional credential mount changed. Never apply stale render output.
4. Apply only the reviewed `compute.json` after the old pod has terminated.
   The immutable mode-specific ConfigMap and changed pod template prevent a
   live in-place mode flip; Recreate is an additional safeguard, not permission
   to skip quiescing. Do not prune PVCs or delete the namespace. Old unused mode
   ConfigMaps contain no secrets and can remain until reviewed cleanup.
5. Verify mode and credentials in the replacement pod before manually resuming
   a saved session. Re-authenticate if required. Retained subscription auth is
   inactive in API/disconnected modes; API keys are never persisted by the wrapper.

API use must always be deliberate: quota/login failure is never authorization
to change modes. Disconnected leaves transport and saved state available but
refuses agent/login execution. Per-instance isolation depends on separate PVCs,
Secret references and approved access controls, not just differing mode labels.

### Supported wrapper configuration

Use command-first syntax (`codex resume ID`, `codex exec --model MODEL PROMPT`).
Leading options are rejected except standalone help/version. Auth commands must
be exactly `login --device-auth`, `login status`, or `logout` in subscription mode.
Directory overrides (`-C` / `--cd`) are disabled; change shell directory before
launching so the wrapper can inspect that directory's config layers.

Before launch the adapter parses user, system, current-directory and ancestor
`.codex/config.toml` files. Its intentionally narrow allowlist permits only
`approval_policy="on-request"`, `sandbox_mode="workspace-write"` or `"read-only"`,
baseline `cli_auth_credentials_store="ephemeral"` (overridden by selected mode),
and project `trust_level` entries. Provider/auth endpoints, headers, profiles,
unknown keys, malformed TOML and symlink config files are rejected, not ignored.
Local managed config/requirements files are unsupported and rejected as well.
Remove unsupported settings before retrying; do not delete auth or session data.
The adapter never rewrites these files. Enterprise cloud-managed configuration
is outside this PoC's supported configuration and is not validated by offline
fixtures. Same-user config changes after startup/native reloads are not a
security boundary; live pinned-CLI integration remains an acceptance gate.

## 5. Acceptance evidence (approval-gated, not claimed)

| Test | Required evidence |
| --- | --- |
| Native SSH/SFTP | strict known-host verification, protocol capabilities, transfer integrity; no public route |
| Least privilege | UID 10001, no token/privileged/host networking/capabilities; sandbox runs without weakening controls |
| Agent integration | exact versions, bundled integration version 10, native Codex session ID observed without exposing transcript |
| Provider failure | invalid/unavailable auth fails visibly without implying Herdr transport failure; no silent retry/spend loop |
| Disconnect/reattach | disconnect client; same server/pane process remains; reconnect without replaying task |
| Restart/resume | quiesce agent; record explicit conversation ID and cwd; stop/restart compute; new process resumes saved state after attach |
| Data retention | committed/uncommitted/untracked sample hashes, same PVC/PV and SSH host fingerprint after restart |
| Graceful stop | saved Herdr layout/references; shutdown finishes within 45s; no active writer before detach |
| Cleanup retention | compute deleted while both claims/data remain; separate approved backup evidence |

Do not claim tasks continue through pod loss. SQLite/session state must remain
consistent; forced termination can lose recent state. Native resume is not a
conversation fork and cannot reconstruct missing/corrupt session files. Provider
calls/authenticated tests need separate explicit authorization.

## 6. Stop, resume, rollback and compute deletion

Quiesce work and collect non-secret evidence first. Stop compute only:

```sh
kubectl --context "$APPROVED_CONTEXT" -n "$NAMESPACE" scale deployment/"$INSTANCE" --replicas=0
kubectl --context "$APPROVED_CONTEXT" -n "$NAMESPACE" wait --for=delete pod \
  -l "app.kubernetes.io/instance=$INSTANCE" --timeout=120s
```

Confirm no writers and expected Longhorn detach before relocation. To resume,
scale the same deployment to one (or reapply only `compute.json`); retain both
PVCs, stable workspace paths and host identity. Reattach and verify explicit
native conversation IDs. Never start a second pod against the same claims.

For rollback, stop/quiesce first, preserve state, review backward compatibility,
then replace the compute image with a previously verified digest. Do not assume
an older binary can read newer databases. Repository-only rollback is a normal
reviewed revert; it makes no cluster changes.

For compute removal after explicit live-change approval:

```sh
kubectl --context "$APPROVED_CONTEXT" -n "$NAMESPACE" delete -f rendered/poc/compute.json
```

**Do not delete `storage.json`, PVCs or the namespace.** Existing class reclaim
policy is Delete; deleting a claim can destroy backing storage. No data-destruction
command is supplied. A future decommission requires separate backup/retention and
explicit human approval. No cleanup command creates, clones or deletes credentials.

## Out of scope

Controller/CRD, Helm/minimal herdctl CLI, cloning, conversation fork/templates,
additional agents, remote auto-install, VPN/network changes, paid services,
credential provisioning, native ARM, Longhorn changes and production guarantees.

## Local container upgrade while retaining data

For a wrapper/config compatibility fix, rebuild the image from the reviewed exact
commit (`docker build -f container/Dockerfile -t herdr-local:FIXED_COMMIT .`).
Do not edit/delete Codex config, hooks, auth or session files to bypass validation.
The wrapper supports the pinned integration's exact `[features] hooks = true`
setting; other feature flags and provider/auth/profile overrides remain rejected.

1. Record the existing container's mounts, image, mode, port mapping and security
   options locally (`docker inspect CONTAINER`). Do not post full inspect output:
   user-added environment variables may contain secrets. Verify `/private` and
   `/workspace` are backed by persistent named volumes or bind mounts. If either
   lives only in the container writable layer, preserve it before replacing compute.
2. Quiesce work and stop gracefully (`docker stop -t 45 CONTAINER`). Make a private
   backup of both data locations while stopped, preserving ownership/permissions.
3. Recreate **compute only**, using the new image and the same `/private`,
   `/workspace`, access and auth mounts and existing security settings. Keep
   subscription selected, one writer, and no API key. With Compose, update only
   the service image/build and recreate that service; never use `down -v`, volume
   removal/prune, or an empty replacement home. Keep the stopped old container
   until the replacement is verified when using manual `docker run`.
4. Reconnect using the retained SSH host key (a dynamically allocated host port
   may change). Check readiness, retained files, then `codex --credential-status`
   and `codex login status`. `subscription-login-required`/`Not logged in` is
   expected before login; it is not proof of an auth failure.
5. When login is needed, use the wrapper's `codex login --device-auth`. Complete
   the private device flow yourself; do not share its code/token. No logout is
   required for this config fix. Use `codex logout` only when intentionally
   clearing an existing login, then log in again. Verify native resume separately.

Readiness verifies services, not subscription validity or native sandbox support.
CI checks real startup-generated config, mocked device-login dispatch, and real
unauthenticated status/logout; it does not authenticate an account or run a model.

Wrapper diagnostics distinguish `[configuration-rejected]` (check config
readability, TOML syntax and supported fields; logout cannot repair this) from
`[native-exec-failed]` (check the image architecture and bundled executable
installation/permissions). Neither prints config values, paths from exceptions,
or credentials. Retain both data mounts when replacing a faulty image. Errors
after the CLI successfully starts are native CLI diagnostics, not wrapper errors.
