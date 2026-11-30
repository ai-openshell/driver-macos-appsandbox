<!-- rumdl-disable MD013 -->

# Roadmap

Updated November 30, 2026. AppSandbox changes land on this repository's
`v1alpha1` branch. Alpha13 is published and installed. The exact tagged bundle
passed qualification and acceptance without a reboot.

## Current state

| Work | Status |
|---|---|
| Alpha13 | Published November 29, 2026. The matched driver and gateway passed all 54 installed checks on macOS 26.7.3 (25G342). [Release readiness](release-readiness.md#published-alpha13-evidence) |
| Alpha12 | Published November 17, 2026 and installed on macOS 26.7.2 (25G332). Exact tagged-bundle qualification, lifecycle/terminal/network parity and cleanup passed without rebooting; see [release readiness](release-readiness.md). |
| Pi and native C examples | Shipped in Alpha8. Pi uses one provider-generated explicit REST rule; [policy inspection](../examples/pi/README.md#inspect-the-policy-and-reconnect) explains the IP and application rules. |
| Read-only operator status | Shipped in Alpha8; reads service identity, recorded qualification, sandbox inventory and account capacity. |
| Narrow read policies and stopped-watch fix | Shipped in Alpha8 with matching OpenShell tools. |
| Supervisor file access | Shipped in Alpha12. Launch proof v2 authenticates the root-verified path without workload file reads; retained Alpha8 policies remain admissible. Exact-bundle qualification and selected installed acceptance passed. |
| MCP example | Shipped in Alpha12. Its separate installed Alpha8 exercise passed allowed `read_status`, proxy-denied `echo`, full effective policy and cleanup. That MCP result retains its Alpha8 scope. |
| Root-snapshot qualification | Shipped in Alpha12 at `1190ca26`. Same-descriptor kernel queries and explicit authenticated-root protection verify the booted root. Exact-bundle qualification and acceptance passed without rebooting; no security setting or qualification result was overridden. |
| Release preparation | Alpha9, Alpha10 and Alpha11 remain unpublished candidates. Alpha12 includes the reviewed fixes, matched source and qualified Z3 pin; source CI, tagged build and artifact verification passed. |
| Matched OpenShell | Alpha13 uses ten patches, including the `url` and `curve25519-dalek` advisory fixes. The pristine pin is unchanged. [Patch inventory](https://github.com/ai-openshell/driver-macos-appsandbox/blob/v1alpha1/patches/OpenShell/README.md#published-and-development-sources) |
| Gateway connection diagnostics | [OpenShell PR #5640](https://github.com/ai-openshell/openshell/pull/5640) is in review. Its required checks passed after the rebase. Alpha13 uses the earlier CLI diagnostic. |
| Networked generated tools | A client built in a sandbox used the managed proxy from an approved installation path on Alpha12. The proxy denied the workspace copy and the disallowed MCP call. [Installed check](release-readiness.md#generated-client-on-alpha12) |

## Work in progress

| Area | Current work | Next |
|---|---|---|
| OpenShell pin | The candidate uses `ee006bb8` and four compatibility patches. It adopts the upstream integer converter and dependency fixes. | Run the matched bundle through installed lifecycle and policy acceptance before promoting the pin. |
| Account lifetime | Alpha13 skips slot allocation for Inspect, Stop and Delete of unknown sandboxes. The qualification Mac showed no current users, groups or processes in 63000–63999. | Verify prior assignments on a newly provisioned Mac before reserving a second single-use range. [Account capacity proposal](account-capacity.md) |

## Next work, in order

1. **Adopt gateway connection diagnostics.** The shared OpenShell CLI change adds
   context to `term` errors: the selected gateway name, actual endpoint and the offline
   `openshell gateway list` hint, while retaining the transport cause. The
   implementation is in [OpenShell PR #5640](https://github.com/ai-openshell/openshell/pull/5640),
   tracked by [issue #5639](https://github.com/ai-openshell/openshell/issues/5639).
   After upstream review and merge, adopt it in a compatible CLI and gateway. The current
   [operator checks](operations.md#gateway-connection-failures) remain usable.
2. **Reduce the OpenShell backports.** Coordinate the existing
   contract PRs. The merge of #5117 covers integer driver configuration on
   upstream `main`, and nine of the original contract PRs remain open. Adapt
   the driver to a compatible source before advancing the pin or removing
   covered hunks. Check lifecycle and effective-policy behavior against that
   source. [Adoption status](https://github.com/ai-openshell/driver-macos-appsandbox/blob/v1alpha1/patches/OpenShell/README.md#adoption-status)

## Later work

| Area | Remaining decision or work |
|---|---|
| Developer ID and Full Disk Access | Use an approved signing environment to notarize two builds and check whether the Full Disk Access grant survives the upgrade. The experimental MDM profile checks the helper identifier, team and Developer ID certificate class. [Signing workflow](development.md#releases) |
| Typed CPU and memory | The proposed OpenShell API gives scheduler requests, hard limits and sampled budgets distinct fields. Review the wire and migration design independently of gateway diagnostics and the AppSandbox release path. [Resource API proposal](https://github.com/ai-openshell/driver-macos-appsandbox/blob/v1alpha1/docs/resource-api-proposal.md) |
| Independent security review | Review the root/FDA helper and isolation boundaries before expanding the product's trust claims. Internal change reviews are not an independent product security assessment. |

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
