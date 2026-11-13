<!-- rumdl-disable MD013 -->

# Roadmap

Updated November 13, 2026. AppSandbox changes land on this repository's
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
| Matched OpenShell | Still `a5809e004891d5dc2ef09d5d43e1dfcb0725adf9`, with eight patches over the unchanged pristine pin. |

## Next work, in order

1. **Ship the supervisor fix in the next prerelease.** Build a complete matched
   bundle, verify its provenance, then run the existing installed qualification
   and lifecycle checks for the changed launch contract. Reuse passing source
   checks while their inputs are unchanged. Preserve accounts, credentials and
   Pi sessions through the normal [upgrade](operations.md#upgrade). No next
   release has been published yet.
2. **Explain gateway connection failures.** Improve the shared OpenShell CLI's
   `term` error with the selected gateway name, actual endpoint and the offline
   `openshell gateway list` hint, while retaining the transport cause. The
   diagnosis and proposal are complete; implementation has not started. This
   belongs at the CLI connection boundary. The current
   [operator checks](operations.md#gateway-connection-failures) remain usable.
3. **Add a small MCP example.** Show one allowed and one denied tool call through
   the existing mediated proxy, with explicit JSON-RPC/tool rules and policy
   inspection. The shared proxy supports MCP rules; no native MCP client/server
   combination is qualified by the Pi REST example.
4. **Reduce the OpenShell backports.** Coordinate the existing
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
