<!-- rumdl-disable MD013 -->

# OpenShell compatibility patches

The [App Sandbox driver](https://github.com/ai-openshell/driver-macos-appsandbox) applies temporary backports to the exact commit in [UPSTREAM_REVISION](../../UPSTREAM_REVISION), currently `1d880c9acdf0bbd5b5cedeba26c9ee37bb0a5c97`. Adopt the required OpenShell changes, validate the driver against that source, then advance the pin and remove the covered patches. An open PR does not replace code in the pinned source.

Status checked on 2026-11-02 (Asia/Kolkata). Source qualification uses baseline `c92c2c7983b1307715f6a922366dd3759e41b35b`; inspected upstream `main` is [8ca7ecf6](https://github.com/NVIDIA/OpenShell/commit/8ca7ecf6910b851fa8943c65df5b339f1f5846a7). [upstream-status.json](upstream-status.json) records verified published heads, dependencies, patch digests and removal conditions. This is a dated snapshot.

## Current compatible source

All three tracked patches are included in the complete compatible source at [27809392](https://github.com/NVIDIA/OpenShell/commit/278093921ccd2103baa8cc3d7feab501507aa2a0), published on [integration/appsandbox-v1alpha1/shiju-nv](https://github.com/NVIDIA/OpenShell/tree/integration/appsandbox-v1alpha1/shiju-nv). Its prepared file contents, modes and symlinks exactly match this driver's dependency snapshot.

`UPSTREAM_REVISION` remains the unpatched base commit so preparation can apply the patches once. The newer contract integration below tracks future upstream adoption; it is not a drop-in replacement for the currently compatible source.

## Upstream coverage

[OpenShell #5114](https://github.com/NVIDIA/OpenShell/issues/5114) tracks the complete admission and lifecycle work. Its ten scoped issues now have implementation PRs.

| Backport | Contract | OpenShell tracking | Adoption coverage |
|---|---|---|---|
| `0001` | Reserved proxy listeners and per-connection executable identity | [#4804](https://github.com/NVIDIA/OpenShell/issues/4804), [PR #4806](https://github.com/NVIDIA/OpenShell/pull/4806) | Preserves the launcher's socket reservation and identifies each proxy connection. |
| `0002` | Report denied backend Attach | [#4739](https://github.com/NVIDIA/OpenShell/issues/4739), [PR #4791](https://github.com/NVIDIA/OpenShell/pull/4791) | Separates policy refusal from transport failure and protects concurrently authored policy revisions. |
| `0002` | Integer driver configuration | [#5106](https://github.com/NVIDIA/OpenShell/issues/5106), [PR #5117](https://github.com/NVIDIA/OpenShell/pull/5117) | Preserves integer settings through typed driver decoding. |
| `0002` | Bounded backend startup status | [#5107](https://github.com/NVIDIA/OpenShell/issues/5107), [PR #5118](https://github.com/NVIDIA/OpenShell/pull/5118) | Reports construction, attachment and confirmation failures; follows PR #4791. |
| `0002` | Backend filesystem prerequisites and policy identity | [#5108](https://github.com/NVIDIA/OpenShell/issues/5108), [PR #5120](https://github.com/NVIDIA/OpenShell/pull/5120) | Uses the same effective policy and provider snapshot for admission, delivery and endpoint evidence. |
| `0002` | Generation-bound launch policy | [#5109](https://github.com/NVIDIA/OpenShell/issues/5109), [PR #5121](https://github.com/NVIDIA/OpenShell/pull/5121) | Retains admitted input across retries and recovery; follows frozen-policy PR #4735. |
| `0002` | Service-port admission | [#5110](https://github.com/NVIDIA/OpenShell/issues/5110), [PR #5116](https://github.com/NVIDIA/OpenShell/pull/5116) | Checks service exposure and forwarding before provisioning or opening client listeners. Coordinate with [#4310](https://github.com/NVIDIA/OpenShell/issues/4310); [RFC #4267](https://github.com/NVIDIA/OpenShell/pull/4267) provides design context. |
| `0002` | Resource enforcement and sampled budgets | [#5111](https://github.com/NVIDIA/OpenShell/issues/5111), [PR #5119](https://github.com/NVIDIA/OpenShell/pull/5119) | Distinguishes hard limits, scheduler requests and sampled termination. The typed-resource migration in [PR #3012](https://github.com/NVIDIA/OpenShell/pull/3012) remains separately coordinated. |
| `0002` | TCP target validation | [#5112](https://github.com/NVIDIA/OpenShell/issues/5112), [PR #5115](https://github.com/NVIDIA/OpenShell/pull/5115) | Rejects invalid targets before gateway lookup or local listener allocation. |
| `0003` | Git version freshness and archive ownership | [#4186](https://github.com/NVIDIA/OpenShell/issues/4186), [PR #3844](https://github.com/NVIDIA/OpenShell/pull/3844) | Covers source-owned Git metadata and the nested archive guard. |

`0002` combines separately scoped changes and their integration resolutions. Use the existing PRs; do not publish the backport as one combined OpenShell PR.

## Adoption status

The reviewed source heads are signed, pushed and verified on the existing PR branches. PR #5118 now follows the exact published parent for #4791, and PR #5121 follows the exact published parent for [#4735](https://github.com/NVIDIA/OpenShell/pull/4735). Other scoped PRs target `main`.

The public API additions target the next minor OpenShell release. Maintainers must qualify that release; do not backport these additions into the active `0.1.x` patch series.

The [combined integration branch](https://github.com/shiju-nv/OpenShell/tree/integration/5114-native-contracts/shiju-nv) is signed and published at [dba1672b](https://github.com/shiju-nv/OpenShell/commit/dba1672bd1084693f073bc61065a5432d2b4e564). It includes the shared [stopped-driver lifecycle correction](https://github.com/NVIDIA/OpenShell/commit/d104104f6e0f8c0d88f937cd5158f10255762d6d). Independent source reviews and focused checks pass. Hosted CI and runtime qualification for this integration revision remain pending.

PR #5116 and PR #5120 retain their current published heads while their lifecycle-dependent revisions await publication. Runtime qualification for those revisions also remains pending. The implementation PRs carry `test:e2e`; applying that label alone does not dispatch tests or establish a runtime pass.

## Removing the backports

1. Land the required existing PRs and preserve their combined integration resolutions. Keep the separate typed-resource migration coordinated with PR #3012.
2. After a parent or overlapping protobuf change lands, replay only the remaining layer onto actual `main`, regenerate shared schema identities and verify the resulting source.
3. Advance `UPSTREAM_REVISION` only to a reviewed commit or release containing the required implementation. Remove only its covered patch or hunks.
4. Prepare fresh pristine and patched snapshots in an isolated checkout. Update the reviewed source-digest pins in `scripts/prepare-upstream.sh` and `scripts/prepare-native-upstream.py`, preserving prior snapshots for inspection.
5. Build the driver, CLI and gateway from the same source and run installed lifecycle/parity qualification. Recheck archive version fallback when adopting PR #3844, then publish the pin and backport reduction together.
6. Once every required contract is upstream and validated, remove the remaining patches and derived-tree preparation path.

The driver pin and patch bytes remain unchanged by this tracking update. The driver still requires these backported APIs and launch guarantees, so retain them until the replacement source passes adoption checks.
