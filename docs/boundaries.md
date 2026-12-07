# Boundaries and extension points

## Persistent state

| Location | Backing | Meaning | Clone policy |
| --- | --- | --- | --- |
| `/workspace` | dedicated Longhorn RWO PVC | source, uncommitted/untracked files | future reviewed seed only |
| `/private/home` | separate private Longhorn RWO PVC | user home/history | never raw-clone |
| `/private/codex` | private PVC | session rollouts, indexes, SQLite and config | never raw-clone |
| `/private/config`, `/private/state` | private PVC | Herdr layout and native session references | resume same instance only |
| `/private/identity` | private PVC | stable SSH host identity | new identity on future clone |
| `/run/access` | explicit existing Secret | inbound SSH public authorized keys | management access, not agent credentials |
| `/run/credentials` | optional separate explicit existing Secret | opt-in proposed API credential | never cloned or baked into image |
| `/tmp` | bounded emptyDir | sockets, temporary files | discarded on pod replacement |

This separates *managed* state; an interactive process can still write secrets,
histories or caches in the workspace. Cloneability is not a certification that
arbitrary user files are safe. Future clone/template work must inventory and
sanitize content. Raw PVC clones cannot exclude individual files. Do not clone
private state, auth, sockets, host identities or an entire HOME.

The default adapter is **disconnected**, selects no credential reference and mounts
no agent credential. There is no ambient credential discovery or fallback. A non-secret
ConfigMap at `/run/auth/mode` selects the adapter independently of compute/storage
lifecycle. Unknown modes and missing/empty credentials fail clearly. The optional
`api-key` adapter requires an explicit Secret reference and uses `env_key` with
ephemeral Codex **authentication**, not ephemeral conversation execution.
The adapter never uses `codex --ephemeral`; `CODEX_HOME=/private/codex` always
retains conversation/session data on the private PVC. Provider overrides are
process arguments, not an API-only assumption stored in session configuration.
The wrapper reads the mounted key only into its own process environment; no key
is supplied here, copied to the PVC, passed as an argument or loaded into sshd.
This wrapper is a workflow guard, not a security sandbox against the instance user.
Same-UID processes are one trust domain and can read the credential mount; this
is not multi-tenant isolation. Secret rotation affects newly launched processes,
not already running ones. Do not log environments.

**This API adapter is not an approved account or spending choice.** Dustin must
approve the live credential/account and any spend choice through Architect before
SS-35; PM review is scope advice, not spending authorization.
OAuth is unimplemented/deferred. Attended OAuth requires a separately reviewed
writable credential-store adapter: do not mount refreshable
`auth.json` read-only, symlink it without testing atomic writes, or share a refresh
token file between clones. Do not run `codex login` with the ephemeral adapter.

## Compute/storage lifecycle

Storage manifests have no owner references, namespace object, Helm ownership or
compute lifecycle cleanup. Stop/delete compute retains both claims. Existing
`longhorn` has Delete reclaim behavior: PVC or namespace deletion can destroy
data. This design does not prevent an administrator from deleting a claim.
Replication is not backup. No Longhorn setting or reclaim policy is changed.

`Recreate`, one replica and explicit node selection reduce overlapping writers;
RWO does not enforce a single process or single pod. Never force-delete an
unreachable pod and start another writer without fencing and detach evidence.
Compute eligibility does not constrain Longhorn replica disks. Inspect capacity,
health and replica placement separately under future authorization.

## Networking and security

OpenSSH runs as UID/GID 10001 on port 2222, without PAM, password/root login,
forwarding, extra capabilities, privileged mode, hostNetwork or Kubernetes API
token. `internal-sftp` is baseline; SSHFS is optional client-side future work.
Native Herdr transport carries commands over SSH; users retain command execution
inside their own instance. Access to the instance is not access to cluster
management credentials.

ClusterIP prevents direct public exposure but is not a firewall. Reuse approved
private routes/SSH ProxyJump and existing isolation; never publish this service
through a public load balancer. No network policy, gateway or VPN is installed
here. Strict host-key verification remains mandatory.

The extension boundary is the pod's transport/environment configuration in the
renderer, separate from image tooling and storage. Outbound client VPN support
is deliberately absent: no sidecar, tunnel device, NET_ADMIN, credential schema
or route mutation. A future VPN profile requires explicit design/security review.

## Four distinct operations

- **Reattach:** reconnect to the same live Herdr server/PTY; processes continue.
- **Restart/resume:** new processes after server/pod loss; same PVCs/path and saved
  session references may restore native conversations. No process checkpointing.
- **Workspace clone:** future new PVC/identity/credentials; not conversation fork.
- **Conversation fork/template:** future separately specified operations; not a
  blind block-volume copy. No clone, fork or template commands are implemented.

Herdr working/blocked screen detection is not authoritative provider telemetry.
Its version-10 Codex SessionStart hook records native session references;
malformed/missing references may restore shells rather than conversations.

PM confirmed the optional adapter is within repository-only scope, not live auth
selection. SS-35 must choose eligible attended ChatGPT OAuth (preferred if suitable)
or an explicitly approved API billing account and spend limit; never silently fall
back. Live login, refresh and resume are unverified until separately approved tests.
Removing the adapter leaves both persistent claims and their mount paths unchanged.
