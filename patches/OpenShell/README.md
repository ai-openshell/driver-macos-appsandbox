<!-- rumdl-disable MD013 -->

# OpenShell compatibility patches

These are temporary backports for the exact commit in [UPSTREAM_REVISION](../../UPSTREAM_REVISION), currently `1d880c9acdf0bbd5b5cedeba26c9ee37bb0a5c97`. The goal is to land their shared contracts in OpenShell, advance the pin and delete the covered patches. An open PR or a local draft does not replace an implementation in the pinned source.

Status checked on 2026-11-02 (Asia/Kolkata), against upstream `main` at `42671c2dd2c02b744850e0bda72b99d5509969c1`. [upstream-status.json](upstream-status.json) records published PR heads, reviewed local candidates, patch digests and removal conditions. It is a dated snapshot, not live PR status.

## Upstream coverage

[OpenShell #5114](https://github.com/NVIDIA/OpenShell/issues/5114) tracks the complete admission and lifecycle work. All ten scoped issues below are linked as its sub-issues. Use these existing issues and PRs for upstream tracking.

| Backport | Contract | OpenShell tracking | Current coverage |
|---|---|---|---|
| `0001` | Prebound proxy listeners and per-connection executable identity | [#4804](https://github.com/NVIDIA/OpenShell/issues/4804), [PR #4806](https://github.com/NVIDIA/OpenShell/pull/4806) | Existing implementation PR; adopt its reviewed head. |
| `0002` | Report denied backend Attach | [#4739](https://github.com/NVIDIA/OpenShell/issues/4739), [PR #4791](https://github.com/NVIDIA/OpenShell/pull/4791) | Existing PR; local corrections distinguish transport failures and acknowledge only a policy revision this startup created. |
| `0002` | Preserve integers in typed driver configuration | [#5106](https://github.com/NVIDIA/OpenShell/issues/5106) | Reviewed local implementation and PR draft; no new PR created. |
| `0002` | Bounded Build/Attach/Confirm startup status | [#5107](https://github.com/NVIDIA/OpenShell/issues/5107), following [PR #4791](https://github.com/NVIDIA/OpenShell/pull/4791) | Reviewed follow-up without the duplicate parent Attach fix. Only a denied Attach is a policy refusal. |
| `0002` | Backend filesystem prerequisites and endpoint-policy identity | [#5108](https://github.com/NVIDIA/OpenShell/issues/5108) | Reviewed candidate includes both endpoint-policy corrections and one captured provider snapshot. |
| `0002` | Generation-bound launch policy | [#5109](https://github.com/NVIDIA/OpenShell/issues/5109), based on frozen-policy [PR #4735](https://github.com/NVIDIA/OpenShell/pull/4735) | Live launches capture under the full mutation scope; retries and frozen sandboxes retain their admitted input. |
| `0002` | Early ingress/service-port admission | [#5110](https://github.com/NVIDIA/OpenShell/issues/5110) | Includes service exposure and CLI/TUI/SDK preflight. Coordinate with [#4310](https://github.com/NVIDIA/OpenShell/issues/4310); merged [RFC #4267](https://github.com/NVIDIA/OpenShell/pull/4267) is design coverage. |
| `0002` | Resource enforcement and explicit sampled budgets | [#5111](https://github.com/NVIDIA/OpenShell/issues/5111), coordinated with typed-resource [PR #3012](https://github.com/NVIDIA/OpenShell/pull/3012) | Keeps enforcement distinct from sampling. Sampled-budget tag4 leaves typed CPU2/memory3 available; adopting the separate typed migration must also preserve stored budgets. |
| `0002` | TCP target validation before local listeners | [#5112](https://github.com/NVIDIA/OpenShell/issues/5112) | Reviewed client fix, separate from ingress admission. |
| `0003` | Source-owned Git metadata and archive version fallback | [#4186](https://github.com/NVIDIA/OpenShell/issues/4186), [PR #3844](https://github.com/NVIDIA/OpenShell/pull/3844) | Existing PR includes the nested archive guard; no duplicate proposal is needed. |

`0002` composes separately scoped changes and their integration resolutions. Do not publish it as one combined OpenShell PR or infer complete implementation from a related PR. The parent issue tracks combined validation and eventual patch retirement.

## Implementation worktrees

The seven additional scopes have signed, pushed issue branches and local PR drafts using OpenShell's template. Existing PR #4791 and frozen-policy prerequisite #4735 also have their reviewed corrections pushed. [upstream-status.json](upstream-status.json) records exact source heads, verification and publication state. Local drafts remain private maintainer handoff material. No new PRs were created.

The public API additions target the next minor OpenShell release. Maintainers must seed and qualify that release train; these additions must not be backported into the active 0.1.x patch train. The [combined integration branch](https://github.com/shiju-nv/OpenShell/tree/integration/5114-native-contracts/shiju-nv) is signed and pushed. Its native lifecycle, frozen-policy, SDK and protocol checks pass; installed-driver qualification remains an adoption step.

| Issue | Existing worktree | Review branch | Base |
|---|---|---|---|
| [#5106](https://github.com/NVIDIA/OpenShell/issues/5106) | `typed-driver-config` | `fix/5106-protobuf-config-integers/shiju-nv` | Inspected main |
| [#5107](https://github.com/NVIDIA/OpenShell/issues/5107) | `attachment-error-status` | `fix/5107-bounded-backend-startup-status/shiju-nv` | Corrected PR #4791 |
| [#5108](https://github.com/NVIDIA/OpenShell/issues/5108) | `backend-filesystem-baseline` | `feat/5108-backend-filesystem-baseline/shiju-nv` | Inspected main |
| [#5109](https://github.com/NVIDIA/OpenShell/issues/5109) | `restart-policy-inputs` | `feat/5109-generation-launch-policy/shiju-nv` | Corrected frozen-policy PR #4735 |
| [#5110](https://github.com/NVIDIA/OpenShell/issues/5110) | `port-admission` | `feat/5110-service-port-admission/shiju-nv` | Inspected main |
| [#5111](https://github.com/NVIDIA/OpenShell/issues/5111) | `resource-enforcement` | `feat/5111-resource-enforcement/shiju-nv` | Inspected main; #3012 integration coordinated separately |
| [#5112](https://github.com/NVIDIA/OpenShell/issues/5112) | `forward-target-preflight` | `fix/5112-forward-target-preflight/shiju-nv` | Inspected main |

Original implementation branches and the pre-existing filesystem corrections are preserved. Existing fork-based dependencies need serialized landing: land the parent, replay only the remaining layer onto actual `main`, regenerate shared schema identities and verify the resulting code before queuing it.

## Removing the backports

1. Use the existing PRs where they cover the contract. Use the linked child issues for the prepared local proposals, reconcile the overlaps above, and validate the final source before publishing their PRs. Do not file a competing resource model or a duplicate source-version fix.
2. Land overlapping protobuf changes in a coordinated order. After each lands, replay the remaining changes against actual `main` and regenerate the schema inventory from the combined resulting source. Individual proposal fingerprints cannot be combined.
3. Advance `UPSTREAM_REVISION` only to a reviewed commit or release containing the required implementation. Remove only its covered patch or hunks and retain any unresolved composition fixes.
4. Prepare fresh pristine/derived snapshots in an isolated checkout. Update the reviewed source-digest pins in `scripts/prepare-upstream.sh` and `scripts/prepare-native-upstream.py`, and review the resulting source and protocol inventories. Existing differing snapshots must remain available for inspection.
5. Build the driver, CLI and gateway from the same source, run the relevant source checks and installed lifecycle/parity qualification, then publish the pin/backport reduction together. Revalidate the source-version archive fallback as part of adopting #3844.
6. Once every required contract is upstream and validated, remove the remaining patch files and the derived-tree preparation path. The driver can then build against one stock OpenShell revision.

`prepare-upstream.sh` verifies the pristine source inventory; `prepare-native-upstream.py` currently applies the ordered patch set and verifies the complete derived inventory. This tracking update changes neither the pin nor patch bytes. The driver still imports APIs supplied by these backports and requires their generation-bound launch policy at runtime, so removing them before upstream adoption would break the build or startup.
