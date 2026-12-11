# Boundaries and extension points

## Persistent state

| Location | Backing | Meaning | Clone policy |
| --- | --- | --- | --- |
| `/workspace` | dedicated Longhorn RWO PVC | source, uncommitted/untracked files | future reviewed seed only |
| `/private/home` | separate private Longhorn RWO PVC | user home/history | never raw-clone |
| `/private/codex` | private PVC | session rollouts, indexes, SQLite, config and subscription auth | never raw-clone |
| `/private/config`, `/private/state` | private PVC | Herdr layout and native session references | resume same instance only |
| `/private/identity` | private PVC | stable SSH host identity | new identity on future clone |
| `/run/access` | explicit existing Secret | inbound SSH public authorized keys | management access, not agent credentials |
| `/run/credentials` | optional separate explicit existing Secret | opt-in instance-specific API credential | never cloned or baked into image |
| `/tmp` | bounded emptyDir | sockets, temporary files | discarded on pod replacement |

This separates *managed* state; an interactive process can still write secrets,
histories or caches in the workspace. Cloneability is not a certification that
arbitrary user files are safe. Future clone/template work must inventory and
sanitize content. Raw PVC clones cannot exclude individual files. Do not clone
private state, auth, sockets, host identities or an entire HOME.

## Per-instance authentication

The renderer selects exactly one mode per server instance. The default is
**disconnected**. Unknown modes fail closed; there is no ambient credential
discovery, automatic account selection or paid fallback.

| Mode | Credential source | Codex enforcement |
| --- | --- | --- |
| disconnected | no agent Secret mounted; retained auth is not used | model/login execution refused |
| subscription | attended ChatGPT device login; writable `/private/codex/auth.json` | `forced_login_method="chatgpt"`, file store, OpenAI provider |
| api-key | explicitly selected instance-specific Secret at `/run/credentials/api-key` | `forced_login_method="api"`, ephemeral auth store, explicit API `env_key` provider |

Subscription requires no API key. Login/refresh writes a normal private file in
CODEX_HOME, not a read-only Secret or auth-file symlink. The adapter rejects
missing/malformed, group/world-accessible, symlinked or wrong-mode cached auth
before agent execution. It does not infer entitlement, expiry or quota from token
shape; pinned Codex owns refresh and provider errors. Re-login is deliberate, not
a retry loop. API mode never loads subscription file auth; the key goes only into
the launched process environment, not argv or persistent config. Provider auth
and endpoint environment overrides are stripped in every mode. CLI configuration,
profile, alternate-provider and ephemeral-execution overrides are refused.

`CODEX_HOME=/private/codex` and both persistent claims stay unchanged across
modes. Auth recovery does not delete sessions. Subscription auth remains sensitive
on the private PVC while disconnected or in API mode, but is not selected there.
Disconnecting is not remote token revocation or credential erasure. Explicit
subscription logout is the separate credential-removal/revocation action; quiesce
all Codex processes before logout, account changes, or mode switching.

Each instance has distinct workspace/private claims and its own immutable
mode ConfigMap. Subscription auth is created **inside that instance only**.
API Secret references must be unique per instance and must not be reused across
servers. Cluster administrators must enforce this provisioning rule; a renderer
cannot verify that differently named Secrets contain different account material.
No shared HOME, auth store, hostPath, credential-copy operation, PVC dataSource,
clone or template command is provided. **Never clone the private PVC**, including
its auth file, login logs, SQLite and session history. A future workspace seed
must exclude credentials and use a new private claim and fresh login.

Mode changes create a different immutable ConfigMap reference and pod template,
so Deployment `Recreate` replaces old processes. Do not edit a mounted mode file
or reuse mutable auth ConfigMaps. Follow the runbook's quiesce/scale-zero/wait
procedure before applying a changed mode. Running processes retain old credentials
until stopped: neither file rotation nor changing desired configuration revokes
an already-running process. This also applies to key rotation and account swaps.

The wrapper is a workflow guard, not a sandbox against the instance shell user.
Same-UID processes inside an instance are one trust domain; a user with shell
access can invoke the underlying binary or edit local configuration. Keep native
Codex provider/auth configuration at the image defaults; custom provider/login
configuration is unsupported by this adapter. Kubernetes volume isolation, no
service-account token and approved network/RBAC controls protect different
instances; offline tests do not certify cluster-level tenant isolation.

Product Owner approves live credential/account selection and any spend through Architect
at SS-35. PM provides product-scope advice, not financial authorization. Repository
support for subscription login does not authorize performing that login.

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

The three auth modes are repository-only scope, not live auth selection.
Live login, refresh, quota failure and resume remain unverified until separately
approved tests. No subscription failure may trigger API selection.
Removing the adapter leaves both persistent claims and their mount paths unchanged.
