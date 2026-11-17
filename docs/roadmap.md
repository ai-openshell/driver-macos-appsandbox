<!-- rumdl-disable MD013 -->

# Roadmap

Updated November 17, 2026. AppSandbox changes land on this repository's
`v1alpha1` branch. Alpha12 is published and installed; exact tagged-bundle
qualification and acceptance passed without rebooting the Mac.

## Current state

| Work | Status |
|---|---|
| Alpha12 | Published November 17, 2026 and installed on macOS 26.7.2 (25G332). Exact tagged-bundle qualification, lifecycle/terminal/network parity and cleanup passed without rebooting; see [release readiness](release-readiness.md). |
| Pi and native C examples | Shipped in Alpha8. Pi uses one provider-generated explicit REST rule; [policy inspection](../examples/pi/README.md#inspect-the-policy-and-reconnect) explains the IP and application rules. |
| Read-only operator status | Shipped in Alpha8; reads service identity, recorded qualification, sandbox inventory and account capacity. |
| Narrow read policies and stopped-watch fix | Shipped in Alpha8 with matching OpenShell tools. |
| Supervisor file access | Shipped in Alpha12. Launch proof v2 authenticates the root-verified path without workload file reads; retained Alpha8 policies remain admissible. Exact-bundle qualification and selected installed acceptance passed. |
| MCP example | Shipped in Alpha12. Its separate installed Alpha8 exercise passed allowed `read_status`, proxy-denied `echo`, full effective policy and cleanup. That MCP result retains its Alpha8 scope. |
| Root-snapshot qualification | Shipped in Alpha12 at `1190ca26`. Same-descriptor kernel queries and explicit authenticated-root protection verify the booted root. Exact-bundle qualification and acceptance passed without rebooting; no security setting or qualification result was overridden. |
| Release preparation | Alpha9, Alpha10 and Alpha11 remain unpublished candidates. Alpha12 includes the reviewed fixes, matched source and qualified Z3 pin; source CI, tagged build and artifact verification passed. |
| Matched OpenShell | Alpha12 selects policy-only `02c286ce55240a35b4f0ba389d8461abb3655ee6`; selected binary source, lockfiles, eight patches and pristine pin remain identical to Alpha8. |
| Gateway connection diagnostics | Implemented in [OpenShell PR 5640](https://github.com/NVIDIA/OpenShell/pull/5640), with all 49 ordinary checks passed. Automatic reviewer routing is blocked on maintainer access/roster correction. Not included in Alpha12's matched CLI. |

## Next work, in order

1. **Adopt gateway connection diagnostics.** The shared OpenShell CLI change adds
   context to `term` errors: the selected gateway name, actual endpoint and the offline
   `openshell gateway list` hint, while retaining the transport cause. The
   implementation is ready for review in [OpenShell PR 5640](https://github.com/NVIDIA/OpenShell/pull/5640),
   tracked by [issue 5639](https://github.com/NVIDIA/OpenShell/issues/5639).
   All 49 ordinary checks passed; automatic reviewer routing needs a maintainer
   access/roster correction. Alpha12's matched source retains the earlier error;
   adopting the change requires compatible shared tools. The current
   [operator checks](operations.md#gateway-connection-failures) remain usable.
2. **Reduce the OpenShell backports.** Coordinate the existing
   [contract PRs](../patches/OpenShell/README.md#upstream-coverage), adapt the
   driver to a compatible upstream source and remove only covered patches.
   Check lifecycle and effective-policy behavior when adopting that source.
   Keep Alpha12's matched source and eight patches until that replacement is qualified.

## Later work

| Area | Remaining decision or work |
|---|---|
| Signing and Full Disk Access | Evaluate Developer ID/notarization with the private SBPL entitlement before promising a stable upgrade identity. Current ad hoc helpers still require an exact-build FDA grant. |
| Networked generated tools | Design an executable identity model for locally built or mutable programs. They execute today, but cannot supply the immutable digest required for proxy authorization. |
| Account lifetime | A safe UID-reuse design is needed before removing the 1,000-create lifetime limit. Delete does not restore capacity. |
| Independent security review | Review the root/FDA helper and isolation boundaries before expanding the product's trust claims. Internal change reviews are not an independent product security assessment. |
| SQLite compatibility copy | Remove the local SQLx manifest adjustment when a compatible released binding update is available; [SQLx #4516](https://github.com/transact-rs/sqlx/issues/4516) remains open as of this update. |

## Deferred scope

Recurring Pi acceptance automation, credential-renewal qualification and
additional physical Mac coverage are deferred. Existing results retain their
recorded host and client scope. None of these is a gate for the next prerelease.
Do not add a new qualification framework or repeat completed Pi work to update
this roadmap.

Linux images/syscalls, private guest networking, Intel support, GPU/CDI and
portable hard aggregate resource quotas remain outside this native driver's
current contract. The [parity matrix](parity.md) records those limits. The
[rootless Seatbelt sibling](../README.md#rootless-seatbelt-native-subset) keeps
its separate launcher, state and release path.
