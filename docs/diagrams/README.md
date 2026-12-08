# Architecture diagrams

Canonical editable sources are the `.d2` files in this directory. SVGs and PNGs are
committed review artifacts generated from those sources, never manually edited.
`inventory.json` maps every view to its canonical architecture page; Confluence
owns the decision history, ADR acceptance and operational evidence.

## Reproduce

Prerequisites: Python 3 standard library, Node.js 20+ / npm, and Linux AMD64 (the same platform used
by the free standard GitHub-hosted diagram workflow). No Docker, cluster access,
model calls, Graphviz, paid layout engine or paid diagram platform is used.

```sh
make diagrams-install   # explicit network download; verifies archive + binary hashes
make diagrams          # offline SVG + PNG render with the installed pinned tool
make diagrams-check    # format, compile, passive SVG checks, byte-for-byte SVG/PNG drift check
make test              # includes renderer guard tests; does not install/download tools
```

D2 **0.10.1**, builtin **Dagre**, theme **0**, **32 px** padding, per-view stable
salt and bundled Source Sans Pro fonts are locked in [d2.lock.json](d2.lock.json).
Install extracts only the exact regular binary and license/notice members; it
never runs the upstream install script. Cache lives in ignored `.cache/d2` and
cached executable bytes are checked on every render. Update the release URL,
archive and executable hashes together, inspect upstream provenance/licensing,
render twice and review the SVG diff before accepting a pin change. Hash checks
are not signature verification. D2 is MPL-2.0; upstream LICENSE and third-party
notices remain alongside the cached binary. SVGs embed the renderer's font data. PNG conversion uses exact
`@resvg/resvg-js` **2.6.2**, installed via the committed npm integrity lock with
lifecycle scripts disabled. Four full Source Sans Pro TTFs and their OFL license
are SHA256-pinned to the D2 source commit in the same lock. The converter maps
D2's generated WOFF family aliases to those identical full fonts; it does not
use system fonts. Native rasterizer bytes come from npm's platform-specific
integrity-locked package. `make diagrams-install` installs both renderers; it is
the only network-enabled step. Node executes the small conversion driver only;
layout and rasterization versions are pinned independently.

The installer does not modify global tools. `render`/`check` do not download
anything for this asset-free inventory. D2 sources and the driver are reviewed
code, not an untrusted-input execution sandbox. Current diagrams use no imports,
external icons, images, hyperlinks or remote fonts inside the SVG. XML checks
reject active/image/foreign-object elements and external href/src references;
these checks are not a general-purpose SVG sanitizer.

The dedicated `Architecture diagrams` workflow pins actions, checks the exact
head revision, runs offline tests, installs the locked renderer and reproduces
all committed SVG and PNG bytes. It fails on invalid/unformatted D2, absent/extra SVGs or PNGs,
missing scope labels, unsafe output elements or stale rendering. It uploads review artifacts only:
no image registry publication, Confluence edits, deployment or merge. A passing
diagram workflow says nothing about native sandbox or product acceptance.

## Conventions and evidence

- C4 context: people, software-system boundary and external systems; labelled,
  directed relationships. C4 level 2 identifies applications/data stores and
  technology. A C4 container is a deployable unit, not necessarily a Docker image.
- Blue: current software or person; amber: proposed behavior; purple: persistent
  storage; grey: external system; red: failed gate/risk; green: narrowly stated
  verified result or explicit documentation authorization. Text labels carry
  the status too, so color is not the sole meaning.
- Every view has a scope/status subtitle. Proposed target topology is not a live
  inventory. Current PoC repository artifacts are not Kubernetes acceptance.
- PoC packaging/build/transport evidence is bounded to the exact
  [hosted run](https://github.com/sitesoftllcopensource/herdrctl/actions/runs/48170602148)
  at `1d5826f20fdddaceb36578a0f8c5e6a79801d3022ea630b0ed2570188cd6703a`.
  Native namespace creation failed with `EPERM`; no sandbox success is implied.
  Full live authentication, native-client reconnect, Kubernetes/Longhorn recovery,
  clone sanitization, ARM execution and controller behavior remain unvalidated.
- Same-instance restart means new processes using retained state, not live process
  migration. Workspace clone is neither backup nor conversation fork. Private
  credentials/session/host identity are never raw-cloned. RWO is not a writer lock.
- `herdctl` is the proposed command name; `herdrctl` is this repository. Neither
  proposed create/controller flow is an implemented CLI/API contract.
- The target phase pages are proposals; some predate the current two-PVC PoC.
  Current layout follows [boundaries](../boundaries.md); target changes require
  Architect review. No automatic conversion of all older ADRs to Accepted.

## Inventory

| ID | D2 source | Renders | Scope/status | Design / story |
| --- | --- | --- | --- | --- |
| 01-system-context | [System context · C4 level 1](01-system-context.d2) | [SVG](svg/01-system-context.svg) / [PNG](png/01-system-context.png) | PROPOSED target · no production acceptance | [Architecture](https://sitesoftllc.atlassian.net/wiki/spaces/SiteSoft/pages/180387877) / [SS-45](https://sitesoftllc.atlassian.net/browse/SS-45) |
| 02-c4-containers | [Execution and management · C4 level 2](02-c4-containers.d2) | [SVG](svg/02-c4-containers.svg) / [PNG](png/02-c4-containers.png) | PROPOSED · logical applications and data stores, not Docker boundaries | [Architecture](https://sitesoftllc.atlassian.net/wiki/spaces/SiteSoft/pages/180453397) / [SS-45](https://sitesoftllc.atlassian.net/browse/SS-45) |
| 03-poc-vs-target | [PoC versus target deployment](03-poc-vs-target.d2) | [SVG](svg/03-poc-vs-target.svg) / [PNG](png/03-poc-vs-target.png) | MIXED evidence · repository and hosted Docker checks only | [Architecture](https://sitesoftllc.atlassian.net/wiki/spaces/SiteSoft/pages/180420619) / [SS-45](https://sitesoftllc.atlassian.net/browse/SS-45) |
| 04-network-trust-ssh | [Private routes and trust boundaries](04-network-trust-ssh.d2) | [SVG](svg/04-network-trust-ssh.svg) / [PNG](png/04-network-trust-ssh.png) | PROPOSED access topology · no gateway/VPN deployed here | [Architecture](https://sitesoftllc.atlassian.net/wiki/spaces/SiteSoft/pages/180453429) / [SS-45](https://sitesoftllc.atlassian.net/browse/SS-45) |
| 05-namespace-topology | [Management and workload namespaces](05-namespace-topology.d2) | [SVG](svg/05-namespace-topology.svg) / [PNG](png/05-namespace-topology.png) | PROPOSED target · namespaces are not hostile-tenant isolation | [Architecture](https://sitesoftllc.atlassian.net/wiki/spaces/SiteSoft/pages/180125716) / [SS-45](https://sitesoftllc.atlassian.net/browse/SS-45) |
| 06-image-hierarchy | [Runtime image hierarchy](06-image-hierarchy.d2) | [SVG](svg/06-image-hierarchy.svg) / [PNG](png/06-image-hierarchy.png) | MIXED · current image implemented; alternative bases/profiles proposed | [Architecture](https://sitesoftllc.atlassian.net/wiki/spaces/SiteSoft/pages/180355098) / [SS-45](https://sitesoftllc.atlassian.net/browse/SS-45) |
| 07-storage-credentials | [Persistent data and credential boundaries](07-storage-credentials.d2) | [SVG](svg/07-storage-credentials.svg) / [PNG](png/07-storage-credentials.png) | IMPLEMENTED repository layout · live persistence/tenant acceptance pending | [Architecture](https://sitesoftllc.atlassian.net/wiki/spaces/SiteSoft/pages/180486156) / [SS-45](https://sitesoftllc.atlassian.net/browse/SS-45) |
| 08-reconnect | [Client disconnect and reattach](08-reconnect.d2) | [SVG](svg/08-reconnect.svg) / [PNG](png/08-reconnect.png) | PROPOSED native-client acceptance flow · not process migration | [Architecture](https://sitesoftllc.atlassian.net/wiki/spaces/SiteSoft/pages/180453407) / [SS-46](https://sitesoftllc.atlassian.net/browse/SS-46) |
| 09-pod-recovery | [Pod loss and same-instance recovery](09-pod-recovery.d2) | [SVG](svg/09-pod-recovery.svg) / [PNG](png/09-pod-recovery.png) | PROPOSED live recovery test · running processes do not survive pod loss | [Architecture](https://sitesoftllc.atlassian.net/wiki/spaces/SiteSoft/pages/180486178) / [SS-46](https://sitesoftllc.atlassian.net/browse/SS-46) |
| 10-clone-sanitization | [Stopped-source workspace clone](10-clone-sanitization.d2) | [SVG](svg/10-clone-sanitization.svg) / [PNG](png/10-clone-sanitization.png) | PROPOSED · no clone command implemented; not backup or conversation fork | [Architecture](https://sitesoftllc.atlassian.net/wiki/spaces/SiteSoft/pages/180486178) / [SS-46](https://sitesoftllc.atlassian.net/browse/SS-46) |
| 11-create-reconciliation | [Controller-era create and reconciliation](11-create-reconciliation.d2) | [SVG](svg/11-create-reconciliation.svg) / [PNG](png/11-create-reconciliation.png) | PROPOSED target sequence · CLI/API naming not implemented | [Architecture](https://sitesoftllc.atlassian.net/wiki/spaces/SiteSoft/pages/180453473) / [SS-46](https://sitesoftllc.atlassian.net/browse/SS-46) |
| 12-lifecycle | [Instance lifecycle state machine](12-lifecycle.d2) | [SVG](svg/12-lifecycle.svg) / [PNG](png/12-lifecycle.png) | PROPOSED candidate states · requested, observed and verified differ | [Architecture](https://sitesoftllc.atlassian.net/wiki/spaces/SiteSoft/pages/180355120) / [SS-46](https://sitesoftllc.atlassian.net/browse/SS-46) |
| 13-multiarch-build-scheduling | [Multiarch build and scheduling](13-multiarch-build-scheduling.d2) | [SVG](svg/13-multiarch-build-scheduling.svg) / [PNG](png/13-multiarch-build-scheduling.png) | MIXED · AMD64 checks exist; native ARM acceptance deferred | [Architecture](https://sitesoftllc.atlassian.net/wiki/spaces/SiteSoft/pages/180486200) / [SS-47](https://sitesoftllc.atlassian.net/browse/SS-47) |
| 14-roadmap-gates | [Phases and approval gates](14-roadmap-gates.d2) | [SVG](svg/14-roadmap-gates.svg) / [PNG](png/14-roadmap-gates.png) | PROPOSED execution roadmap · docs/tooling approval is not deployment approval | [Architecture](https://sitesoftllc.atlassian.net/wiki/spaces/SiteSoft/pages/180420619) / [SS-47](https://sitesoftllc.atlassian.net/browse/SS-47) |
| 15-controller-recovery | [Controller reconciliation and failure handling](15-controller-recovery.d2) | [SVG](svg/15-controller-recovery.svg) / [PNG](png/15-controller-recovery.png) | PROPOSED control loop · no controller or CRD deployed | [Architecture](https://sitesoftllc.atlassian.net/wiki/spaces/SiteSoft/pages/180355120) / [SS-46](https://sitesoftllc.atlassian.net/browse/SS-46) |
| 16-imperative-create | [Minimal herdctl create · before controller](16-imperative-create.d2) | [SVG](svg/16-imperative-create.svg) / [PNG](png/16-imperative-create.png) | PROPOSED imperative phase · no controller/CRD dependency | [Architecture](https://sitesoftllc.atlassian.net/wiki/spaces/SiteSoft/pages/180453473) / [SS-46](https://sitesoftllc.atlassian.net/browse/SS-46) |
| 17-auth-state | [Orthogonal authentication and request denial](17-auth-state.d2) | [SVG](svg/17-auth-state.svg) / [PNG](png/17-auth-state.png) | MIXED · offline guards implemented; live authentication unvalidated | [Architecture](https://sitesoftllc.atlassian.net/wiki/spaces/SiteSoft/pages/180453451) / [SS-46](https://sitesoftllc.atlassian.net/browse/SS-46) |
| 18-clone-sequence | [Workspace clone and identity sanitization](18-clone-sequence.d2) | [SVG](svg/18-clone-sequence.svg) / [PNG](png/18-clone-sequence.png) | PROPOSED sequence · source unchanged; target quarantined until accepted | [Architecture](https://sitesoftllc.atlassian.net/wiki/spaces/SiteSoft/pages/180486178) / [SS-46](https://sitesoftllc.atlassian.net/browse/SS-46) |

## Review and publication

Developer owns source/tooling and compile evidence. Architect reviews visual and
architectural accuracy and publishes supported rendered images inline on the
linked Confluence pages; PM reviews product semantics. Review at readable width,
including arrow direction, boundary membership, title/status visibility and text
clipping. An SVG download or a code block alone is not verified Confluence inline
publication. The reproducible PNGs are generated from the committed SVGs for surfaces
that cannot display SVG; keep the canonical source/SVG and commit link adjacent.
Confluence decisions and Jira references are linked below; acceptance remains owned
by Architect and PM, not inferred from successful rendering.


## Decision and delivery traceability

- [ADR-035 - Adopt diagrams-as-code](https://sitesoftllc.atlassian.net/wiki/spaces/SiteSoft/pages/182157313/ADR-035+-+Adopt+diagrams-as-code)
- [ADR-036 - D2 as standard diagram language](https://sitesoftllc.atlassian.net/wiki/spaces/SiteSoft/pages/182190081/ADR-036+-+D2+as+standard+diagram+language)
- [ADR-037 - C4 conventions for structural diagrams](https://sitesoftllc.atlassian.net/wiki/spaces/SiteSoft/pages/182222849/ADR-037+-+C4+conventions+for+structural+diagrams)
- [ADR-038 - Canonical D2 sources versioned in Git](https://sitesoftllc.atlassian.net/wiki/spaces/SiteSoft/pages/182255617/ADR-038+-+Canonical+D2+sources+versioned+in+Git)
- [ADR-039 - Publish rendered diagrams inline in Confluence](https://sitesoftllc.atlassian.net/wiki/spaces/SiteSoft/pages/182255639/ADR-039+-+Publish+rendered+diagrams+inline+in+Confluence)
- [ADR-040 - Validate and render diagrams through CI CD](https://sitesoftllc.atlassian.net/wiki/spaces/SiteSoft/pages/182255661/ADR-040+-+Validate+and+render+diagrams+through+CI+CD)

- [SS-44: Herdr: Establish reproducible D2 source and render contract](https://sitesoftllc.atlassian.net/browse/SS-44)
- [SS-45: Herdr: Diagram system structure and trust boundaries](https://sitesoftllc.atlassian.net/browse/SS-45)
- [SS-46: Herdr: Diagram recovery clone and lifecycle behavior](https://sitesoftllc.atlassian.net/browse/SS-46)
- [SS-47: Herdr: Diagram phased roadmap and multiarch delivery](https://sitesoftllc.atlassian.net/browse/SS-47)
- [SS-48: Herdr: Validate and render D2 diagrams in CI](https://sitesoftllc.atlassian.net/browse/SS-48)
- [SS-49: Herdr: Publish inline architecture diagrams and verify readability](https://sitesoftllc.atlassian.net/browse/SS-49)

## Roadmap gate evidence and rollback

The main product sequence is design → manual AMD64 → clone → minimal CLI →
controller. Native ARM is an **independent eligibility/acceptance gate** after a
compatible baseline and suitable SSD worker; it is not blocked on implementing a
controller. Multiarch planning/build inputs start earlier. No phase progression
is authorized by a diagram or inferred from a passing docs workflow.

| Gate / issues | Accountable roles | Required evidence | Failure / rollback boundary |
| --- | --- | --- | --- |
| [SS-34](https://sitesoftllc.atlassian.net/browse/SS-34) design; [SS-35](https://sitesoftllc.atlassian.net/browse/SS-35) explicit credential provisioning | Product Owner approves; Architect reviews | Recorded design, runtime/security path and explicit selected auth mode | Remain repository-only; no credential provisioning or spend |
| [SS-36](https://sitesoftllc.atlassian.net/browse/SS-36) manual AMD64; [SS-37](https://sitesoftllc.atlassian.net/browse/SS-37) laptop/hotspot usability | Product Owner authorizes change; Developer executes only granted scope; Architect/PM review | Exact image, native sandbox, private SSH, persistence, reconnect and failure evidence | Stop affected compute; retain both claims and prior image; no policy relaxation |
| [SS-38](https://sitesoftllc.atlassian.net/browse/SS-38) independent clone | Developer implements; Architect/PM review | Stopped writers, source unchanged, target sanitized, fresh identity, independent writes | Quarantine target; preserve source; destruction only explicitly approved |
| [SS-39](https://sitesoftllc.atlassian.net/browse/SS-39) minimal CLI; [SS-40](https://sitesoftllc.atlassian.net/browse/SS-40) controller | Developer; Architect/PM review | Idempotency, authorization denial, bounded retries, observed status, retention tests | Retain manual equivalent; disable reconciliation without deleting persistent state |
| [SS-41](https://sitesoftllc.atlassian.net/browse/SS-41) SSD worker commissioning; [SS-42](https://sitesoftllc.atlassian.net/browse/SS-42) native trial; [SS-43](https://sitesoftllc.atlassian.net/browse/SS-43) assessment | Product Owner commissions/authorizes; Developer validates; Architect/PM assess | Suitable SSD worker, native dependencies/runtime tests, separate compute/replica-placement evidence | Keep ARM ineligible; retain accepted AMD64 baseline; no management/SD-Pi workloads |
