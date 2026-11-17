<!-- rumdl-disable MD013 -->

# Roadmap

Updated November 17, 2026. AppSandbox changes land on this repository's
`v1alpha1` branch. The published installation remains Alpha8; source changes
after its tag take effect only after a matching bundle is installed.

## Current state

| Work | Status |
|---|---|
| Alpha8 | Published and installed on macOS 26.7.2 (25G332). Exact tagged-bundle acceptance and the narrow-policy check passed; see [release readiness](release-readiness.md). |
| Pi and native C examples | Shipped in Alpha8. Pi uses one provider-generated explicit REST rule; [policy inspection](../examples/pi/README.md#inspect-the-policy-and-reconnect) explains the IP and application rules. |
| Read-only operator status | Shipped in Alpha8; reads service identity, recorded qualification, sandbox inventory and account capacity. |
| Narrow read policies and stopped-watch fix | Shipped in Alpha8 with matching OpenShell tools. |
| Supervisor file access | Fixed in source at [165d915a](https://github.com/ai-openshell/driver-macos-appsandbox/commit/165d915a0d5ef09ec0b963a9012e4a36d21b333d). Launch proof v2 authenticates the root-verified path without workload file reads; Alpha8 policy upgrades remain admissible. [Source CI](https://github.com/ai-openshell/driver-macos-appsandbox/actions/runs/43304126979) passed. Installed validation of this change is pending. |
| MCP example | Source-ready with an installed Alpha8 check: allowed `read_status`, proxy-denied `echo`, full effective policy and cleanup. Included in the Alpha12 candidate. |
| Root-snapshot qualification | Source correction at `1190ca26` verifies the booted root through same-descriptor kernel queries and explicit authenticated-root protection. Existing unit/read-only host checks passed without reboot. Exact-bundle installed validation is pending. |
| Alpha12 candidate | Includes the supervisor fix, MCP example, qualified Z3 pin and root-snapshot correction. Alpha9/10/11 remain unpublished candidates; exact-bundle installed qualification is pending. |
| Matched OpenShell | Alpha12 selects policy-only `02c286ce55240a35b4f0ba389d8461abb3655ee6`; selected binary source, lockfiles, eight patches and pristine pin remain identical to Alpha8. |

## Next work, in order

1. **Ship the supervisor and root-snapshot fixes in Alpha12.** Build a complete matched
   bundle, verify its provenance, then run the existing installed qualification
   and lifecycle checks for the changed launch contract. Reuse passing source
   checks while their inputs are unchanged. Preserve accounts, credentials and
   Pi sessions through the normal [upgrade](operations.md#upgrade). No next
   release has been published yet.
2. **Explain gateway connection failures.** Improve the shared OpenShell CLI's
   `term` error with the selected gateway name, actual endpoint and the offline
   `openshell gateway list` hint, while retaining the transport cause. The
   implementation is ready for review in [OpenShell PR #5640](https://github.com/NVIDIA/OpenShell/pull/5640); all 49 ordinary checks passed. Reviewer routing needs a maintainer access/roster fix. This
   belongs at the CLI connection boundary. The current
   [operator checks](operations.md#gateway-connection-failures) remain usable.
3. **Reduce the OpenShell backports.** Coordinate the existing
   [contract PRs](../patches/OpenShell/README.md#upstream-coverage), adapt the
   driver to a compatible upstream source and remove only covered patches.
   Check lifecycle and effective-policy behavior when adopting that source.
   Upstream adoption is separate from shipping the next AppSandbox fix.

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
