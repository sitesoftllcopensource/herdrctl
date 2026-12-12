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

Before running `scripts/check-native-sandbox.py`, the stdin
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


## Fixed phase classification

The launch/outer reports retain schema 1. Initial/final reports use schema 3,
adding `phases`, `detail_status` and `sandbox_invocation`. The fixed phases are POLICY_GUARD,
PRECONDITIONS, HELPER_STARTUP, CLI_HELP, WATCH_SETUP, NATIVE_COMMAND,
HELPER_OBSERVATION and MARKER_VALIDATION. Each contains only `outcome` and
`exit_code`: NOT_RUN, PASS, NONZERO, TIMEOUT, OS_ERROR, FAIL or UNKNOWN;
exit code is null or an integer from -255 to 255 (only PASS/NONZERO).
No errno, raw message, traceback, path, transcript or command output is exported.

The checker observer is opt-in; ordinary checker callers retain existing output.
Diagnostic mode suppresses child output and emits one complete schema-2 JSON envelope of
at most 1024 bytes, bound to source/run/attempt/token. The host rejects duplicate,
extra, malformed, oversized or mismatched data. `detail_status` is NOT_RUN, VALID, INVALID or
EXIT_STATUS_MISMATCH. Missing/invalid detail cannot produce PASS. All phase
outcomes must be PASS in addition to the original host gates for overall PASS.

Phases are observations, not root causes. NONZERO does not establish EPERM.
NATIVE_COMMAND denotes the existing CLI invocation, not proof a sandbox launched.
Separate native-command and helper-observation results preserve simultaneous
failures without changing existing checker failure ordering. The separate
unshare check remains informational/non-gating. Docker attach/container exit
mismatch overrides detail validity. Existing cleanup ownership/quarantine and
runtime restrictions are unchanged; report validation never authorizes cleanup.

External observers must explicitly support schema 3 before accepting new reports;
historical schema-1 reports remain interpreted under their original contract.
This classification change is not a sandbox fix or a portable-image/endpoint claim.

`sandbox_invocation` is derived only from the NATIVE_COMMAND phase: NOT_REACHED,
RETURNED_ZERO, RETURNED_NONZERO, OS_ERROR, TIMEOUT or UNKNOWN. A timeout or OS
error never becomes RETURNED_NONZERO, and no value proves successful sandbox
launch. Native return, helper-event assertion, native nonzero handling, then
marker validation retain their existing order. The first raised failure stops
later checks, while earlier native-command outcomes remain in `phases` even if
a later helper-observation assertion fails.

After native start is attempted, absent, malformed, truncated, oversized or
wrong-context detail yields `sandbox_invocation=UNKNOWN`, never NOT_REACHED.
Exit-status disagreement also yields UNKNOWN even if phase detail was retained.
Projection from NATIVE_COMMAND is accepted only with VALID detail. NOT_REACHED
is reserved for a pre-native NOT_RUN report or valid checker detail that did not
reach the invocation. Without valid detail after attempted start, every phase is UNKNOWN rather than
NOT_RUN; absence of evidence cannot establish that those operations never ran.

## Targeted native-command stderr

Only the existing native command gets private stderr capture: at most 16 KiB in
process memory, with its existing 30-second deadline and a one-second reap attempt.
The capture process starts a private process group and uses nonblocking stderr
reads. On overflow, timeout or setup failure it attempts group termination only
while the direct child remains unreaped. After successful reap it never signals
the old numeric PGID, which could be reused. Remaining descendants then depend
on the existing outer owned-container observation and cleanup. The outer deadline and
ownership-checked cleanup still apply; this does not prove kernel cancellation.
No raw stderr is written to logs, stdout, disk artifacts or the public reports.

`native_error` contains only NOT_RUN, UNKNOWN, EMPTY, UNRECOGNIZED,
NAMESPACE_DENIED, NAMESPACE_UNSUPPORTED, NAMESPACE_LIMIT, CAP_EXCEEDED, TIMEOUT
or OS_ERROR. Namespace categories match complete fixed stderr lines in pinned
Codex source `2d42293d1d32079068f1e4ed8aa70fdbf146ec01`,
`codex-rs/vendor/bubblewrap/bubblewrap.c`, namespace-creation error branch.
They mean that the helper reported that condition, not which host security layer
caused it. Multiple distinct known messages remain UNRECOGNIZED. No instructions
from stderr are executed; in particular, suggested sysctl changes are never applied.

Overflow is UNKNOWN, not a natural nonzero exit; timeout and OS error keep their
distinct outcomes. Invalid/absent detail or host exit mismatch forces native_error
UNKNOWN. Valid pre-invocation failures remain NOT_RUN. The optional observer's
default behavior, policy, probe command and phase precedence remain unchanged.

Additional local, credential-free subprocess fixtures test exact matching,
redaction, cap boundaries, flooding and inherited-pipe timeouts:

```sh
python3 -m unittest discover -s tests -p 'test_native*.py'
```
