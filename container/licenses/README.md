# Bundled notices and redistribution scope

The complete official Codex package is preserved unchanged under
`/usr/local/libexec/codex-package`, including its voice `NOTICE.md`, `licenses/`,
`sources.json`, `manifest.json` and `runtime.json`. Supplemental source notices in
this directory are copied to `/opt/herdr/licenses`. `sources.json` records their
source URLs and hashes; versions and release archive digests are locked in
`../versions.json`.

- Herdr 0.9.5 and Codex 0.174.0: Apache-2.0; preserve Codex NOTICE too.
- Bundled Bubblewrap: Codex's vendored source at the pinned Codex commit, with
  custom `codex-rs/bwrap` build. Its version string is `bubblewrap built for Codex`,
  not Ubuntu Bubblewrap 0.9.0. Upstream LICENSE points to COPYING; both are retained.
  Review individual source notices as well as the aggregate LGPL COPYING text.
- Ripgrep 16.0.0: MIT/Unlicense notices retained; resolved by the pinned Codex
  `scripts/codex_package/rg` distribution manifest.
- Code Mode host uses rusty_v8 152.2.0 (pinned Codex Cargo.lock). The Rust binding's
  MIT license is retained; it does not replace V8's own/transitive notices.
- Voice runtime: retain its shipped LGPL/permissive dependency notices and source
  manifest, including linked library hashes. The runtime has GNU/glibc dependencies
  despite the outer package's musl target. Presence is not audio acceptance.

**Redistribution review is incomplete.** These files are not a complete SBOM or
license clearance. Still reconcile all Rust/C/C++/V8 transitive dependencies,
individual source notices, source availability and any applicable LGPL
source/relinking obligations for the exact image. Voice source URLs/hashes are
metadata, not a statement that corresponding source has been supplied. Preserve
Ubuntu's `/usr/share/doc/*/copyright` and package inventory separately. Do not
claim this image is redistribution-ready or publish it based on these checks.
