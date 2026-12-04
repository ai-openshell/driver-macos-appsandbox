<!-- rumdl-disable MD013 -->

# OpenShell compatibility patches

The [App Sandbox driver](https://github.com/ai-openshell/driver-macos-appsandbox) applies temporary backports to the exact commit in [UPSTREAM_REVISION](../../UPSTREAM_REVISION). Adopt the required OpenShell changes, validate the driver against that source, then advance the pin and remove the covered patches. An open PR does not replace code in the pinned source.

The published release and development sources are distinguished below. [Adoption status](#adoption-status) tracks the newer OpenShell work; [upstream-status.json](upstream-status.json) retains exact source revisions and historical check evidence. Its `source_status` and `current_compatible_source` fields identify the current selection. The driver [roadmap](../../docs/roadmap.md) records priorities.

## Published and development sources

Alpha8's eight release patches are included in the complete compatible source at
[a5809e00](https://github.com/ai-openshell/openshell/commit/a5809e004891d5dc2ef09d5d43e1dfcb0725adf9),
published on [integration/appsandbox-alpha8/shiju-nv](https://github.com/ai-openshell/openshell/tree/integration/appsandbox-alpha8/shiju-nv).
Its selected build files, modes and symlinks match this driver's dependency
snapshot. The complete source also includes the dependency-audit policy,
example/test workspace lockfiles and CLI guidance outside the binary selection.
Patch `0007` backports [OpenShell #5204](https://github.com/ai-openshell/openshell/pull/5204)
from `bfa68b208b3e8bf816f983326a4f19466dba0572`, retaining the matched source's
async boxing and the upstream regression tests.
Patch `0008` updates Hickory/rustix and keeps SQLx 0.9.0 Rust source unchanged
while selecting patched bundled SQLite through a local manifest adjustment.

The post-Alpha8 driver changes through `165d915a` use the same matched source
and eight patches. The supervisor path-authentication change is driver-local;
it does not advance the OpenShell pin or remove a backport.

Alpha12 selects [02c286ce](https://github.com/ai-openshell/openshell/commit/02c286ce55240a35b4f0ba389d8461abb3655ee6)
on `integration/appsandbox-alpha10/shiju-nv`. Its only change from Alpha8's
complete source is a reasoned exception for the informational unmaintained-chrono
advisory RUSTSEC-2026-0543. The selected binary source, lockfiles and all eight
patches are unchanged. Migrating the workspace and transitive SQLx/Kubernetes
consumers is separate work; no patched chrono version is available. Alpha9's
source audit refused this advisory, and that candidate remains unpublished.

Alpha13 used pristine pin `1d880c9a` and ten patches.
Patch `0009` updates `url` to 2.5.9 and
`form_urlencoded` to 1.2.3 for [RUSTSEC-2026-0592](https://rustsec.org/advisories/RUSTSEC-2026-0592.html).
Patch `0010` updates `curve25519-dalek` to 5.1.0 for
[RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html).
The [matching OpenShell snapshot](https://github.com/ai-openshell/openshell/tree/1e391128f29f71a216b64e1641bc29538aaed462)
includes both lockfile updates and retains the audit exception for RUSTSEC-2026-0600.
The audit bans the affected `kube-client` feature, `openssl-tls`. The
workspace uses `rustls-tls`.

Development uses OpenShell [ee006bb8](https://github.com/ai-openshell/openshell/commit/ee006bb8015b1451b696021d6bddaa9d725bd306) and four patches. The pin includes the integer converter, the URL fix and the `curve25519-dalek` update. `0002` carries the remaining App Sandbox contracts across the newer gateway and supervisor APIs. It uses the v2 launch-policy capability for the changed Start request field and preserves the persisted launch-policy field. Keep the gateway, CLI and driver from the same build.

The release tag and each bundle's `source-manifest.json` identify its exact
inputs. Historical Alpha7 retains the six-patch source
[39d52ab7](https://github.com/ai-openshell/openshell/commit/39d52ab7804be50652f84e833fe311e1fe21ab54)
on `integration/appsandbox-alpha6/shiju-nv`. Alpha5 retains
[95351a9c](https://github.com/ai-openshell/openshell/commit/95351a9c153c66936d3d0877b90151e3bca1776d).
Alpha.1 retains [27809392](https://github.com/ai-openshell/openshell/commit/278093921ccd2103baa8cc3d7feab501507aa2a0);
[Alpha.2](https://github.com/ai-openshell/driver-macos-appsandbox/releases/tag/v0.1.0-alpha.2)
retains [9ebca89b](https://github.com/ai-openshell/openshell/commit/9ebca89ba854c85fb22e927387d703d464bbd6d3).
Follow the [installation guide](../../docs/install.md) for host qualification.

`UPSTREAM_REVISION` remains the unpatched base commit so preparation can apply the patches once. The newer contract integration below tracks future upstream adoption; it is not a drop-in replacement for the currently compatible source.

## Upstream coverage

[OpenShell #5114](https://github.com/ai-openshell/openshell/issues/5114) tracks admission, lifecycle and workload compatibility. The ten original contracts have implementation PRs. Filesystem status [#5041](https://github.com/ai-openshell/openshell/issues/5041), entrypoint failures [#3519](https://github.com/ai-openshell/openshell/issues/3519) and workload compatibility [#5201](https://github.com/ai-openshell/openshell/issues/5201) extend that coverage. Restart reliability is tracked in [#4932](https://github.com/ai-openshell/openshell/issues/4932) and [#4981](https://github.com/ai-openshell/openshell/issues/4981).

| Backport | Contract | OpenShell tracking | Adoption coverage |
|---|---|---|---|
| `0001` | Reserved proxy listeners and per-connection executable identity | [#4804](https://github.com/ai-openshell/openshell/issues/4804), [PR #4806](https://github.com/ai-openshell/openshell/pull/4806) | Preserves the launcher's socket reservation and identifies each proxy connection. |
| `0002` | Report denied backend Attach | [#4739](https://github.com/ai-openshell/openshell/issues/4739), [PR #4791](https://github.com/ai-openshell/openshell/pull/4791) | Separates policy refusal from transport failure and protects concurrently authored policy revisions. |
| Upstream | Integer driver configuration | [#5106](https://github.com/ai-openshell/openshell/issues/5106), [PR #5117](https://github.com/ai-openshell/openshell/pull/5117) | The current pin supplies the shared typed converter. |
| `0002` | Bounded backend startup status | [#5107](https://github.com/ai-openshell/openshell/issues/5107), [PR #5118](https://github.com/ai-openshell/openshell/pull/5118) | Reports construction, attachment and confirmation failures; follows PR #4791. |
| `0002` | Backend filesystem prerequisites and policy identity | [#5108](https://github.com/ai-openshell/openshell/issues/5108), [PR #5120](https://github.com/ai-openshell/openshell/pull/5120) | Uses the same effective policy and provider snapshot for admission, delivery and endpoint evidence. |
| `0002` | Generation-bound launch policy | [#5109](https://github.com/ai-openshell/openshell/issues/5109), [PR #5121](https://github.com/ai-openshell/openshell/pull/5121) | Retains admitted input across retries and recovery; follows frozen-policy PR #4735. |
| `0002` | Service-port admission | [#5110](https://github.com/ai-openshell/openshell/issues/5110), [PR #5116](https://github.com/ai-openshell/openshell/pull/5116) | Checks service exposure and forwarding before provisioning or opening client listeners. Coordinate with [#4310](https://github.com/ai-openshell/openshell/issues/4310); [RFC #4267](https://github.com/ai-openshell/openshell/pull/4267) provides design context. |
| `0002` | Resource enforcement and sampled budgets | [#5111](https://github.com/ai-openshell/openshell/issues/5111), [PR #5119](https://github.com/ai-openshell/openshell/pull/5119) | Distinguishes hard limits, scheduler requests and sampled termination. [Typed CPU and memory proposal](../../docs/resource-api-proposal.md) |
| `0002` | TCP target validation | [#5112](https://github.com/ai-openshell/openshell/issues/5112), [PR #5115](https://github.com/ai-openshell/openshell/pull/5115) | Rejects invalid targets before gateway lookup or local listener allocation. |
| `0003` | Git version freshness and archive ownership | [#4186](https://github.com/ai-openshell/openshell/issues/4186), [PR #3844](https://github.com/ai-openshell/openshell/pull/3844) | Covers source-owned Git metadata and the nested archive guard. |

`0008` keeps the bundled SQLite update to 3.54.1 through `libsqlite3-sys` 0.39.1. The pinned SQLx 0.9.1 accepts this binding. The matched audit policy permits the driver's existing SHA-256 implementation for native launch and executable integrity checks.

`0002` combines separately scoped changes and their integration resolutions. Use the existing PRs; do not publish the backport as one combined OpenShell PR.

## Adoption status

As checked on November 26, 2026, [#5117](https://github.com/ai-openshell/openshell/pull/5117)
merged into `main` at [`1a0f0fb6`](https://github.com/ai-openshell/openshell/commit/1a0f0fb66904b5d8469d9208cf3dfa576dfc4f11).
Nine of the original contract PRs remain open. PRs #4806, #4791, #5115, #5116, #5119 and #5120
conflict with `main`. PR #3844 is mergeable and awaits review. PR #5118 has
failing checks and targets #4791. PR #5121 has passing checks on
the open frozen-policy branch, which conflicts with `main`.
[Frozen-policy PR #4735](https://github.com/ai-openshell/openshell/pull/4735)
and [parent issue #5114](https://github.com/ai-openshell/openshell/issues/5114)
remain open.

The typed-resource PR [#3012](https://github.com/ai-openshell/openshell/pull/3012)
closed without merging. #5119 targets `main` and treats the typed migration as
separate work. The [resource API proposal](../../docs/resource-api-proposal.md)
describes a migration for review.

The development pin includes dependency fixes #5122, #5123, #4924, #5026, #5030 and #6078, the Completed-stop fix #4873 and stopped-watch fix #5204.

The separately reviewed future-contract integration was recorded on 2026-11-03
at [0cd51131](https://github.com/ai-openshell/openshell/commit/0cd511316bc023db2aba0f24175d07a87b04d0bd),
on `integration/native-contracts-20261103/shiju-nv`. It combines the scoped
changes with main [255e1683](https://github.com/ai-openshell/openshell/commit/255e1683ebef94ea131493af7ca57c7c31a37f97),
including the additional workflow implementations above. This is a dated
integration snapshot, not the installed Alpha8 source or current upstream main.

The PR-head records in the JSON retain that dated snapshot. Use #5114 and its linked PRs for live adoption status. PR #5118 follows #4791, PR #5121 follows [#4735](https://github.com/ai-openshell/openshell/pull/4735), and PR #5116 and #5120 share the stopped-sandbox lifecycle fix. Other scoped PRs target OpenShell `main`; AppSandbox changes land on this repository's `v1alpha1`. The separate #4145/#4359 stack is historical context and needs a fresh state check before adoption.

The matching [qualification revision c31e56ee](https://github.com/ai-openshell/openshell/commit/c31e56eee01c0037dce1b47aa76fb68436e958c8) passed [Branch Checks](https://github.com/ai-openshell/openshell/actions/runs/41648227509) and [Core E2E](https://github.com/ai-openshell/openshell/actions/runs/41648236130). Driver adoption still requires adaptation and installed lifecycle qualification. Earlier check results apply to their recorded revisions. The published Alpha12 bundle has its own [installed evidence](../../docs/release-readiness.md#published-alpha12-evidence).

The public API additions target the next minor OpenShell release. Maintainers must qualify that release; do not backport these additions into the active `0.1.x` patch series.

## Removing the backports

1. Follow the open contract PRs and preserve their integration fixes. Record which changes are present in the candidate upstream revision.
2. After a parent or overlapping protobuf change lands, replay only the remaining layer onto actual `main`, regenerate shared schema identities and verify the resulting source.
3. Advance `UPSTREAM_REVISION` only to a reviewed commit or release containing the required implementation. Remove only its covered patch or hunks.
4. Prepare fresh pristine and patched snapshots in an isolated checkout. Update the reviewed source-digest pins in `scripts/prepare-upstream.sh` and `scripts/prepare-native-upstream.py`, preserving prior snapshots for inspection.
5. Build the driver, CLI and gateway from the same source and run installed lifecycle/parity qualification. Recheck archive version fallback when adopting PR #3844, then publish the pin and backport reduction together.
6. Once every required contract is upstream and validated, remove the remaining patches and derived-tree preparation path.
