# Engine-default native sandbox diagnostic

A single credential-free feasibility gate on a disposable Ubuntu 24.04 AMD64
GitHub-hosted runner. This is not a persistent service, deployment, login flow,
portable-image delivery or authenticated user-trial acceptance.

## Connected execution path

The manual-only `native-default.yml` workflow verifies the event SHA, the selected
reviewed SHA and the checked-out SHA before executing repository code. Its branch
guard is `experiment/ss-24-userns`; permissions are read-only. It does not use the
legacy smoke supervisor/finalizer or provision a host tmpfs.

`diagnostic.py` builds the unchanged pinned Dockerfile with an exact source label,
inspects the unique build tag once, and uses only the resulting immutable image ID
for runtime. The local default builder is used; no Buildx bootstrap action, registry
push, image export, policy modification or second diagnostic container is added.
The Docker CLI uses an explicit local Unix socket, fresh empty configuration, fixed
cwd and minimal environment. It inherits no Docker context, registry credentials,
SSH agent, loader/proxy variables or provider keys from the calling shell.

Container policy:

- UID/GID 10001, read-only root, zero capabilities, no-new-privileges.
- Engine-default seccomp and enforcing `docker-default` AppArmor. No userns-allow
  variant, unconfined profile, added capability or host sysctl change.
- Network none; no host bind mounts, ports, devices or Docker socket.
- 1 GiB memory, two CPUs, 256 PIDs. Docker-managed tmpfs: 256 MiB `/tmp`,
  16 MiB `/workspace`, 16 MiB `/private` (288 MiB total configured mount sizes).
- Daemon container logging disabled. Attached output is captured privately.

Before running the existing `scripts/check-native-sandbox.py` unchanged, the stdin
wrapper checks effective CapEff=0, NoNewPrivs=1, Seccomp=2 and enforcing
`docker-default`. The checker must actually perform its native workspace sandbox
write; inability to establish policy or native execution is failure, never a skip.
No login, model prompt or provider request occurs.

The exact returned CID, source image and unique run label must match before starting
and before ordinary removal of the stopped container. Missing CID, ambiguous/late
commands, unknown process-group absence, malformed observations or persistence
failure stop further resource operations. No cleanup by guessed name, forced
removal of an unverified object, second cleanup owner, prune or automatic retry.
A known native failure still permits removal of the verified stopped container.

## Bounds and evidence

| Boundary | Source-design limit |
| --- | --- |
| Build command, including termination/reap reserve | 600 seconds |
| Image inspect / container inspect / absence query | 15 seconds each |
| Create / ordinary remove | 20 seconds each |
| Attached native command, including termination/reap reserve | 100 seconds |
| Termination/reap allowance inside each command cap | Final 5 seconds |
| Entire driver through final publication | 805 seconds from driver construction |
| External shell timeout | TERM at815 seconds, KILL attempt5 seconds later |
| Export process | 15 seconds plus5-second KILL-attempt delay |
| Entire hosted job | 20 minutes |
| Private combined command output | 4 MiB per command,16 MiB total |
| Export report size | At most64 KiB per fixed-schema input |

Every command deadline is the smaller of its individual cap and its phase deadline.
Setup/persistence consume the existing absolute envelope. These are observation and
termination-attempt bounds, not kernel-effect cancellation or VM-destruction claims.
A blocked syscall may outlive a deadline. Detached descendants/daemon work are not
contained merely by local process-group observation.

Initial evidence is exclusive, fsynced and read back before build. Ownership remains
private. Terminal evidence uses a separate exclusive file and never overwrites the
initial non-PASS record. Failed/missing/late publication is not success. Source, run
ID, run attempt and fresh token bind reports; no report from another attempt is valid.

Only validated `launch.json`, `outer.json`, `initial.json` and `final.json` may be
uploaded. The artifact name includes run ID and attempt. No raw logs, paths, daemon
inspect JSON, ownership receipt, arbitrary exception text or wildcard directory is
exported. A failed checkout/source gate may leave no uploaded artifact; absence is
non-PASS, not an inferred successful probe.

`internal_result=PASS` means the driver observed its build, native gate, local command
groups and exact container absence. It is NOT whole-run acceptance. Outside the guest,
the observer must verify the actual GitHub run/attempt/revision/workflow conclusion,
fetch that attempt's artifact and validate its digest, exact member allowlist, matching
report context and zero outer exit. The report retains
`external_run_observation=REQUIRED`; the guest cannot certify external observation.
Hosted run completion is not independently observed VM destruction.

## Deliberately unresolved platform limits

There is no aggregate host-disk, Docker-daemon, image-layer or BuildKit-cache quota,
and no build CPU/memory hard limit. Private capture and runtime tmpfs caps are not
substitutes. Image/cache/private files are not broadly pruned; disposal relies on the
dedicated hosted runner lifecycle. Current tool availability/default-builder behavior,
runner billing eligibility/cost disposition, platform teardown reliance, and external
observation ownership must be resolved for an actual run. The workflow's
`native-default-residuals-v1` input selects this declared residual-risk scope; typing
it is not independent review or evidence of authorization.

No compatible persistent trial host or transferable image follows from this workflow.
The most recent historical native failure is not fixed by this diagnostic: unchanged
engine policy may fail again. Native failure must remain a no-go for an authenticated
trial; do not disable restrictions to make the gate green.

## Offline validation

```
python3 -m unittest discover -s tests -p test_native_default.py -v
```

These tests mock process/OS boundaries and use disposable synthetic files. They do
not launch Docker, a worker/helper process, read live proc, build an image or contact
a service. The complete repository test suite includes different subprocess/socket
fixtures and is not equivalent to this narrowly bounded validation command.
