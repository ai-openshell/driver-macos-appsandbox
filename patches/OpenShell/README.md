<!-- rumdl-disable MD013 -->

# OpenShell compatibility patches

These are temporary backports for the exact commit in [UPSTREAM_REVISION](../../UPSTREAM_REVISION), currently `1d880c9acdf0bbd5b5cedeba26c9ee37bb0a5c97`. The goal is to land their shared contracts in OpenShell, advance the pin and delete the covered patches. An open PR or a local draft does not replace an implementation in the pinned source.

Status checked on 2026-11-01 (Asia/Kolkata), against upstream `main` at `42671c2dd2c02b744850e0bda72b99d5509969c1`. [upstream-status.json](upstream-status.json) records the checked PR heads, local implementation commits, patch digests and removal conditions. It is a dated snapshot, not live PR status.

## Upstream coverage

| Backport | Contract | Upstream route | Current coverage |
|---|---|---|---|
| `0001` | Prebound proxy listeners and per-connection executable identity | [PR #4806](https://github.com/NVIDIA/OpenShell/pull/4806), [issue #4804](https://github.com/NVIDIA/OpenShell/issues/4804) | Open PR. The backport originates at `e03394d122bdced2ed10a8e3d91de7cefdb52b5d`; review the newer PR head when adopting it. |
| `0002` | Report isolation-backend Attach refusals | [PR #4791](https://github.com/NVIDIA/OpenShell/pull/4791), [issue #4739](https://github.com/NVIDIA/OpenShell/issues/4739) | Open PR. Covers this part of the combined backport only. |
| `0002` | Preserve integers in typed driver configuration | Local proposal `07-protobuf-config-integers` | No matching PR; separate implementation and local issue/PR drafts. |
| `0002` | Bounded Build/Attach/Confirm startup status | Local proposal `06-attachment-error-status`, following [#4791](https://github.com/NVIDIA/OpenShell/pull/4791) | No follow-up PR. Rebase onto the landed parent without duplicating its Attach fix. |
| `0002` | Backend filesystem prerequisites and consistent endpoint-policy identity | Local proposal `04-backend-filesystem-baseline` | No matching PR. Its worktree includes two staged endpoint-policy corrections beyond the committed HEAD. |
| `0002` | Generation-bound launch-policy input | Local proposal `05-restart-policy-inputs`; reconcile with frozen-policy [PR #4735](https://github.com/NVIDIA/OpenShell/pull/4735) | Frozen policy is related work, not the missing driver launch transport. Frozen snapshots must take precedence. |
| `0002` | Early ingress/service-port admission | Local proposal `02-port-admission`; coordinate service exposure with [issue #4310](https://github.com/NVIDIA/OpenShell/issues/4310) and merged RFC [PR #4267](https://github.com/NVIDIA/OpenShell/pull/4267) | The merged RFC is design coverage, not an implementation of this contract. CLI forwarding remains a separate scope. |
| `0002` | Resource enforcement kind/scope and explicit sampled budgets | Extend typed-resource [PR #3012](https://github.com/NVIDIA/OpenShell/pull/3012) with local proposal `03-resource-enforcement` | Partial overlap. Typed requests/limits alone do not cover sampled budgets, enforcement guarantees or gateway acknowledgement checks. |
| `0002` | Validate client TCP forward targets before binding listeners | Local proposal `08-forward-target-preflight` | No matching PR; keep this client fix separate from the generic ingress contract. |
| `0003` | Source-owned Git metadata and archive package-version fallback | [PR #3844](https://github.com/NVIDIA/OpenShell/pull/3844), [issue #4186](https://github.com/NVIDIA/OpenShell/issues/4186) | Open PR now includes the archive-ownership guard and regression. Do not create a duplicate source-version issue or PR. |

`0002` is a validation composition of separately scoped changes. It also contains the resolutions needed to compose them. Do not publish it as one combined OpenShell PR, or treat a related PR as coverage for every hunk in the file.

## Local proposals

Seven issue/PR draft pairs have been refreshed from the existing implementation worktrees using OpenShell's issue forms and PR template at the inspected `main` revision. They remain private local handoff material, outside this repository. No upstream issue, PR, comment or source branch was published by this refresh. Stable draft IDs below identify the pairs in the maintainer's handoff index.

| Draft ID | Existing worktree | Branch | Committed implementation |
|---|---|---|---|
| `02-port-admission` | `port-admission` | `feat/port-admission/shiju-nv` | `9a327658c3674c1d7c89d23ce100db52d33d24a2` |
| `03-resource-enforcement` | `resource-enforcement` | `feat/resource-enforcement/shiju-nv` | `c2dc9c41c59a01f325ae935d902aac35b1602d2e` |
| `04-backend-filesystem-baseline` | `backend-filesystem-baseline` | `feat/backend-filesystem-baseline/shiju-nv` | `0701fc3b1e435a5d3dc775b3707d60448b110c32`, plus the staged correction |
| `05-restart-policy-inputs` | `restart-policy-inputs` | `feat/restart-policy-inputs/shiju-nv` | `415215239b93051b9bfd3e017d692d7add611222` |
| `06-attachment-error-status` | `attachment-error-status` | `fix/attachment-error-status/shiju-nv` | `ebad0e3d8e5f117a09e30ec0d1e25a9240a9e51c`, including the parent Attach fix |
| `07-protobuf-config-integers` | `typed-driver-config` | `fix/typed-driver-config/shiju-nv` | `2876edb6df579051eec01d97d63a120313692260` |
| `08-forward-target-preflight` | `forward-target-preflight` | `fix/forward-target-preflight/shiju-nv` | `3a8045e6c2f04db7dd9f9fbefa2f4dc258288453` |

Each draft records its source fingerprint, related upstream work, required issue linkage and checks that still need verification on reconciled current-main source. Existing source tests and receipts are historical evidence; this metadata refresh does not claim a new Rust, SDK or installed-runtime test pass. Pending staged source is preserved, not silently amended or discarded.

## Removing the backports

1. Use the existing PRs where they cover the contract. For the local proposals, file or link the scoped issue before publishing its PR, reconcile the overlaps above, and validate the final source. Do not file a competing resource model or a duplicate source-version fix.
2. Land overlapping protobuf changes in a coordinated order. After each lands, replay the remaining changes against actual `main` and regenerate the schema inventory from the combined resulting source. Individual proposal fingerprints cannot be combined.
3. Advance `UPSTREAM_REVISION` only to a reviewed commit or release containing the required implementation. Remove only its covered patch or hunks and retain any unresolved composition fixes.
4. Prepare fresh pristine/derived snapshots in an isolated checkout. Update the reviewed source-digest pins in `scripts/prepare-upstream.sh` and `scripts/prepare-native-upstream.py`, and review the resulting source and protocol inventories. Existing differing snapshots must remain available for inspection.
5. Build the driver, CLI and gateway from the same source, run the relevant source checks and installed lifecycle/parity qualification, then publish the pin/backport reduction together. Revalidate the source-version archive fallback as part of adopting #3844.
6. Once every required contract is upstream and validated, remove the remaining patch files and the derived-tree preparation path. The driver can then build against one stock OpenShell revision.

`prepare-upstream.sh` verifies the pristine source inventory; `prepare-native-upstream.py` currently applies the ordered patch set and verifies the complete derived inventory. This tracking update changes neither the pin nor patch bytes. The driver still imports APIs supplied by these backports and requires their generation-bound launch policy at runtime, so removing them before upstream adoption would break the build or startup.
