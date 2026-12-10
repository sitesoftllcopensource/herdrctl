# User-namespace policy diagnostic

Disposable GitHub-hosted Ubuntu AMD64 runner only. This does not change the
production container or baseline acceptance gate.
The workflow is manual-only and restricted to `experiment/ss-24-userns`.
Checkout uses SHA-256 repository initialization and verifies the exact event
revision before running checks or building the image.

`default.json` and `LICENSE` are vendored from
https://github.com/moby/profiles/tree/a0fa70805f742f7da15b367770d802ea2a86c68b
(seccomp/default.json and LICENSE). This maintained upstream profile is the
comparison foundation, not a claim that it exactly matches the runner engine.

Three fresh containers run the existing credential-free native sandbox gate:
engine default, pinned upstream default, then pinned default plus one rule
allowing `unshare` with flags exactly `CLONE_NEWUSER` (268435456).
The script asserts that this is the only semantic profile difference.
AppArmor docker-default, no-new-privileges, non-root and zero capabilities stay
in place. Containers have no network or host mounts, and only disposable tmpfs
storage. No global host policy is changed.

This first experiment isolates the standalone user-namespace probe. It does not
permit Bubblewrap's complete namespace/mount sequence and is not expected to
be a complete runtime fix. A changed probe outcome can narrow attribution;
unchanged EPERM does not establish which other layer denied it. The native gate
still runs in every case and its failure remains a failing workflow outcome.
All three policies are attempted; any nonzero gate exit fails the workflow,
including either baseline failure even if the candidate succeeds. Each policy's
exit status and gate output are retained. Host kernel ring-buffer logs are not
collected because they may include unrelated, unattributed activity.
Review evidence before proposing any additional syscall or LSM changes.
