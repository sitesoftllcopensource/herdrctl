# Single-instance PoC runbook

## Scope and owners

Developer owns repository implementation and offline evidence. Architect reviews
architecture/PR; PM provides product-scope and credential-mode recommendations.
Dustin authorizes the live account/credential mode and any spend through Architect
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
Only after explicit auth-mode approval, add `--auth-mode api-key
--credential-secret "$AGENT_SECRET"` to select the proposed API adapter.
Use a fresh output directory; the renderer refuses to overwrite existing files.

```sh
python3 scripts/render.py \
  --namespace "$NAMESPACE" --instance "$INSTANCE" --worker "$APPROVED_WORKER" \
  --image "$IMAGE" --ssh-secret "$SSH_SECRET" \
  --workspace-size "$WORKSPACE_SIZE" --private-size "$PRIVATE_SIZE" \
  --output rendered/poc
```

`storage.json` contains two independent PVCs; `compute.json` contains only the
one-replica Deployment, ClusterIP Service and non-secret auth-mode ConfigMap. Resource defaults (500m/1Gi request,
2 CPU/4Gi limit) are a proposed starting profile, not a capacity finding. Review
resource/PVC sizes and the explicit worker before any apply.

## 2. Build gate (not executed here)

Use a trusted, no-spend Docker/BuildKit host and review package resolution first:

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
- Dustin must approve the live credential/account and any spend choice through
  Architect before SS-35. PM review is scope advice, not spending authorization.
  OAuth remains unimplemented/deferred as described in boundaries.md.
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
   `credential-present-unvalidated`. It never prints the key or contacts a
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
