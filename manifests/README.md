# Manifests

Generate Kubernetes-native JSON with `scripts/render.py`; see the runbook.
Operational placement/storage inputs have no deployable defaults. Auth defaults to
disconnected; API credentials require both an opt-in mode and explicit reference. Rendering is offline.
Storage and compute are separate files; compute includes a non-secret auth-mode ConfigMap. No Namespace, Secret, RBAC, public service,
VPN, controller or storage-class resources are created. No PVC owner references.

A Deployment with `Recreate` avoids overlapping replicas during updates. RWO is
not a distributed single-writer lock: never create another pod using these claims
or force-delete a pod on an unreachable node. Confirm fencing/detach first.

The Service is private ClusterIP, not an isolation policy. Existing approved
private routing/access controls are prerequisites. NetworkPolicy and routing
changes are intentionally not included in this repository-only PoC.
