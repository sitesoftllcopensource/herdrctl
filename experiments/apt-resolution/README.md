# Matching APT resolution diagnostic

This manual diagnostic is a preparation artifact, not runtime acceptance or a package-source fallback. It must be reviewed and authorized before publication or execution. It uses the native APT version in the already-pinned Ubuntu AMD64 base; it does not substitute the host solver.

## Evidence transfer

Keep compressed indexes outside Git. Once all six are authenticated and available, assemble an uncompressed tar containing only the public Ubuntu keyring, three original InRelease files and six original compressed indexes:

```sh
python3 experiments/apt-resolution/bundle.py CHECKPOINT_DIRECTORY bundle.tar
sha256sum bundle.tar
```

Review that digest and the full source diff. Following separate transfer authorization, upload the tar as an asset of a dedicated draft GitHub release in this repository. Record the release asset ID and reviewed SHA256 out of band. Draft asset creation/upload is an external publication/storage action requiring separate explicit approval, even while unpublished; it is not performed by this preparation. A draft release is proposed so package-index data does not enter Git history or become a published product release. Confirm the workflow token can read that draft asset before dispatch; if not, stop and choose a separately reviewed transfer route, never widen credentials silently. Credentials remain runner-only in the download step and must never enter the allowlisted bundle, container environment, solver output or retained artifacts. Do not enable shell tracing or record request authorization headers.

The manual workflow accepts only a numeric asset ID in this fixed repository and a SHA256. It downloads once with a 32 MiB/60-second bound, validates the bundle digest, rejects links, unexpected names, duplicate names and missing indexes, then independently verifies the pinned keyring, exact signed InRelease bytes, signatures and every compressed index size/hash before decompression. It does not fetch indexes or package payloads again. A wrong or incomplete bundle fails before Docker invocation.

## Exact local preparation and future hosted commands

```sh
timeout 120 python3 experiments/apt-resolution/prepare.py bundle.tar REVIEWED_SHA256 prepared
bash experiments/apt-resolution/run.sh prepared/input.tar evidence
python3 experiments/apt-resolution/map_transaction.py evidence/solver.txt prepared/metadata.jsonl evidence/transaction.json
```

The second command executes image binaries and is not covered by data-only preparation permission. These commands are for a separately authorized fresh hosted runner, not a local workaround. The workflow must first be registered using the normal workflow-only registration review if unavailable on the default branch; do not change triggers or merge product code to bypass registration.

## Isolation and solver inputs

The image child manifest is tied to the reviewed multiarchitecture index. Docker pulls the child by digest; the diagnostic checks native apt package version 2.8.4ubuntu0.1. The container uses nonroot UID 10001, read-only root, dropped capabilities, no-new-privileges, default seccomp, docker-default AppArmor, network none, resource/time limits, no bind mounts/socket/secrets, and private noexec tmpfs. Only reviewed input data enters over stdin.

APT_CONFIG is set in the container environment before any APT command. Its bootstrap points config parts to an empty private directory and the main config to /dev/null. No image apt.conf parts are parsed. Hook keys are cleared, and the effective dump is rejected if hook keys remain. All source, preference, list, cache and log paths are explicitly isolated; dpkg status and existing extended state are read from the pinned base. Simulation does not modify them.

Resolution-relevant settings from the inspected base are copied explicitly: the 01autoremove rules and docker-autoremove-suggests setting. Native APT built-in defaults remain; no target/default release or preference pins were present in the inspected base. The original three snapshot suites/components and --no-install-recommends install inputs are retained. Network user-agent/changelog settings, periodic updates, index compression and download cleanup hooks are intentionally irrelevant/disabled in this offline simulation. Compare effective configuration during independent review; do not claim general equivalence to arbitrary image configs.

All six index lists must be present even if some packages appear in other suites. The mapper requires complete simulation markers and maps every install/configure entry to signed-index Filename/Size/SHA256 plus full metadata. Differing archive identities across suites fail rather than guessing source priority. Removals, purges, nonzero-removal summaries and unsupported output fail review rather than being silently accepted. Resulting unchanged base entries are pinned-image inventory, not proof their package archives are available in this snapshot. This is a parsed simulated transaction, never installed state or full closure acceptance.

## Base configuration comparison

This comparison uses the digest-verified base filesystem, not host configuration. Native matching version alone does not establish equivalent resolution.

| Input | Recovered base / original build | Supplied diagnostic / remaining validation |
|---|---|---|
| APT binary | 2.8.4ubuntu0.1 | Same pinned child image; version assertion before simulation. Host 2.6.1 not used. |
| Sources and priority order | Dockerfile replaces ubuntu.sources with noble, noble-updates, noble-security; main/universe; fixed snapshot; no preference files, main apt.conf or default-release override found | Same order/components/snapshot and native default priorities; empty preferences/config parts explicitly selected. Effective dump retained. No artificial target release. |
| Install selection | Original nine requested packages; --no-install-recommends; no version arguments | Same names/options; simulation only. No individual-version pinning introduced. |
| 01autoremove | NeverAutoRemove, VersionedKernelPackages, Never-MarkAuto-Sections, Move-Autobit-Sections | Exact inspected rule values copied explicitly into isolated config. No image part is parsed. |
| docker-autoremove-suggests | Apt::AutoRemove::SuggestsImportant false | Preserved explicitly. Native built-in Install-Suggests/defaults unchanged. |
| extended_states | One entry: libdb5.3t64, amd64, Auto-Installed:1; file SHA256 2fb19da651e94d6eec27fa30770b54e5bfec77b68446945fd4c14545cad93a6e | Original image path read only; exact hash asserted before simulation. No invented empty auto-installed state. |
| Machine ID | /etc/machine-id is a regular zero-byte file; no /var/lib/dbus/machine-id entry found in the single base layer | Empty machine ID asserted at runtime. No host ID passed, no ID generated, and no APT::Machine-ID override supplied. |
| Phased updates | No Always/Never-Include-Phased-Updates or APT::Machine-ID override found in recovered config; 28 verified noble-updates/main and 22 updates/universe records contain Phased-Update-Percentage | Fields retained; no force-include/exclude flag added. Capture effective phasing/machine-ID/default-release settings. Identical phasing behavior is not claimed until native run results are reviewed; two missing indexes still prevent complete assessment. |
| Runtime privilege | Original image-build APT installation runs as root | Proposed nonroot offline simulation; permissions and simulation can affect diagnostics. Compare complete transaction to historical 50-new/one-upgrade plan; any difference requires explanation, not forced agreement. |
| Other parts/hooks | Vendor online changelog/user-agent options, index gzip/no-languages settings, periodic-update controls, debconf preinstall and cleanup hooks | Network/download/install-only settings not applied; hooks never loaded, then explicitly cleared and checked absent. No install/postinst/update phase occurs. |

The retained historical log does not record a complete original effective APT configuration/phasing trace. Base provenance and matching inputs narrow the gap but do not replace runtime comparison or authorize fallback implementation.

## Checks and limits

Offline tests cover bundle integrity/completeness, traversal/links/duplicates, decompression/stanza/output bounds, missing caches, streamed metadata filtering, transaction provenance/ambiguity, rejected removals/unknown output and mocked Docker control arguments. They do not establish hosted execution, artifact access, APT output compatibility, identical resolution or successful package retrieval.

Preparation streams decompression to disk and metadata stanza-by-stanza: 768 MiB address-space limit, 128 MiB LZMA dictionary limit, 512 MiB aggregate expansion, 2 MiB stanza limit, 256 MiB inventory limit, 544 MiB single-file limit, 120-second timeout. It no longer holds expanded indexes or all paragraphs in memory. The retained scratch working set is bounded by approximately 1.4 GiB (bundle, expanded indexes, inventory and input tar); only compact evidence paths are uploaded, not those bulk intermediates.

Mapper streams the inventory and retains only selected versions: 256 MiB address space, 16 MiB selected metadata, 4096 selected versions, 2 MiB JSONL record, 256 MiB metadata input, 8 MiB solver input, 32 MiB output-file limit and a 60-second workflow timeout. Native solver output is file-limited to 8 MiB. Artifact paths retain the capped transaction, solver output, image identity, signed metadata and input checksums; no credentials or full index cache. Exceeding a bound fails the diagnostic, not partial acceptance. No product image build, package installation or deployment is part of this diagnostic.
