# User-namespace policy diagnostic

Disposable GitHub-hosted Ubuntu AMD64 runner only. This does not change the
production container or baseline acceptance gate.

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
Review evidence before proposing any additional syscall or LSM changes.
