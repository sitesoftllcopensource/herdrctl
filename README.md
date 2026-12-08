# herdrctl

Repository-only tooling for independent [Herdr TUI](https://herdr.dev/tui/)
instances. This is the **SS-24 single-instance PoC**, not the future controller
or a production-ready deployment.

- Original Herdr TUI **0.9.5** + Codex CLI **0.174.0**, checksum-locked assets.
- One AMD64 instance on an explicitly approved Ryzen worker.
- Non-root SSH/SFTP, private ClusterIP, separate retained workspace/private PVCs.
- Per-instance disconnected (default), ChatGPT subscription, or explicit API-key auth.
- Offline renderer and tests using only Python's standard library.
- Architecture-aware build inputs; native ARM validation deferred.

```sh
make test
python3 scripts/render.py --help
```

Start with the [runbook](docs/runbook.md), [compatibility and evidence](docs/compatibility.md),
and [security/storage boundaries](docs/boundaries.md).
See the [D2 architecture inventory and reproducible renders](docs/diagrams/README.md)
for explicitly scoped current and proposed views.

Repository scope does **not** confer SS-34 full design approval, live-change
authorization, credential provisioning, API-spend approval or permission to merge.
Architect reviews the PR; PM owns product choices. No cluster changes are
performed by the renderer or tests.
