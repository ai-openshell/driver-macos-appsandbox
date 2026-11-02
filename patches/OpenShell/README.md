<!-- rumdl-disable MD013 -->

# OpenShell compatibility patches

The [App Sandbox driver](https://github.com/ai-openshell/driver-macos-appsandbox) applies temporary backports to the exact commit in [UPSTREAM_REVISION](../../UPSTREAM_REVISION), currently `1d880c9acdf0bbd5b5cedeba26c9ee37bb0a5c97`. Adopt the required OpenShell changes, validate the driver against that source, then advance the pin and remove the covered patches. An open PR does not replace code in the pinned source.

The upstream adoption and PR snapshot below was checked on 2026-11-02 (Asia/Kolkata). Scoped PR source qualification uses baseline `c92c2c7983b1307715f6a922366dd3759e41b35b`; the combined integration remains qualified with [be5e4949](https://github.com/NVIDIA/OpenShell/commit/be5e4949976e47b49de78ebef770735e198f8b06). Inspected upstream `main` at that snapshot was [00528d24](https://github.com/NVIDIA/OpenShell/commit/00528d24a6c361349a3e5d4926c22a5aa4b8a978). [upstream-status.json](upstream-status.json) separately records the 2026-11-03 compatibility-source update.

## Current compatible source

All five tracked patches are included in the complete compatible source at [95351a9c](https://github.com/NVIDIA/OpenShell/commit/95351a9c153c66936d3d0877b90151e3bca1776d), published on [integration/appsandbox-v1alpha1/shiju-nv](https://github.com/NVIDIA/OpenShell/tree/integration/appsandbox-v1alpha1/shiju-nv). Its selected build files, modes and symlinks exactly match this driver's dependency snapshot. The complete source also includes the dependency-audit policy and updated example/test workspace lockfiles, which are outside the binary build selection.

The release target is [Alpha.3](https://github.com/ai-openshell/driver-macos-appsandbox/releases/tag/v0.1.0-alpha.3), with the driver and matched CLI/gateway from this compatible source. The tag and each bundle's `source-manifest.json` identify the exact release inputs. Alpha.1 retains [27809392](https://github.com/NVIDIA/OpenShell/commit/278093921ccd2103baa8cc3d7feab501507aa2a0); [Alpha.2](https://github.com/ai-openshell/driver-macos-appsandbox/releases/tag/v0.1.0-alpha.2) retains [9ebca89b](https://github.com/NVIDIA/OpenShell/commit/9ebca89ba854c85fb22e927387d703d464bbd6d3). Follow the [installation guide](../../docs/install.md) for host qualification.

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
| `0004` | Dependency security fixes | [PR #5122](https://github.com/NVIDIA/OpenShell/pull/5122), [PR #5123](https://github.com/NVIDIA/OpenShell/pull/5123) | Updates the SSH and Markdown dependencies while retaining the current driver contracts. |
| `0005` | Dependency advisory remediation | [PR #4924](https://github.com/NVIDIA/OpenShell/pull/4924), [PR #5026](https://github.com/NVIDIA/OpenShell/pull/5026), [PR #5030](https://github.com/NVIDIA/OpenShell/pull/5030) | Backports SPIFFE/crypto, Tokio and Z3/compression updates. The driver's TLS lockfile update is separate. |

`0002` combines separately scoped changes and their integration resolutions. Use the existing PRs; do not publish the backport as one combined OpenShell PR.

## Adoption status

The reviewed source heads are signed, pushed and verified on the existing PR branches. PR #5118 now follows the exact published parent for #4791, and PR #5121 follows the exact published parent for [#4735](https://github.com/NVIDIA/OpenShell/pull/4735). PR #5116 and PR #5120 follow the shared lifecycle correction. Other scoped PRs target `main`.

The public API additions target the next minor OpenShell release. Maintainers must qualify that release; do not backport these additions into the active `0.1.x` patch series.

The [combined integration branch](https://github.com/shiju-nv/OpenShell/tree/integration/5114-native-contracts/shiju-nv) is signed and published at [dd1a55bf](https://github.com/shiju-nv/OpenShell/commit/dd1a55bf54144796d706f6e31899e2dca7368913). It includes the shared [stopped-driver lifecycle correction](https://github.com/NVIDIA/OpenShell/commit/d104104f6e0f8c0d88f937cd5158f10255762d6d) and the qualified upstream main revision. Independent source reviews, focused checks and dependency checks pass. Hosted runtime qualification for this integration revision remains pending.

All 15 tracked PR heads passed Branch Checks and Core E2E, including #5116 and #5120. The ledger links each run and distinguishes executed tests, skipped lanes and historical check results.

## Removing the backports

1. Land the required existing PRs and preserve their combined integration resolutions. Keep the separate typed-resource migration coordinated with PR #3012.
2. After a parent or overlapping protobuf change lands, replay only the remaining layer onto actual `main`, regenerate shared schema identities and verify the resulting source.
3. Advance `UPSTREAM_REVISION` only to a reviewed commit or release containing the required implementation. Remove only its covered patch or hunks.
4. Prepare fresh pristine and patched snapshots in an isolated checkout. Update the reviewed source-digest pins in `scripts/prepare-upstream.sh` and `scripts/prepare-native-upstream.py`, preserving prior snapshots for inspection.
5. Build the driver, CLI and gateway from the same source and run installed lifecycle/parity qualification. Recheck archive version fallback when adopting PR #3844, then publish the pin and backport reduction together.
6. Once every required contract is upstream and validated, remove the remaining patches and derived-tree preparation path.

The driver pin and first four patch files remain unchanged. The fifth patch carries the additional dependency updates for Alpha.3. The driver still requires these backported APIs and launch guarantees, so retain them until the replacement source passes adoption checks.
