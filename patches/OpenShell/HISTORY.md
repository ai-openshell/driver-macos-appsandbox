<!-- rumdl-disable MD013 -->

# Compatible OpenShell sources by release

This page records which OpenShell source each published release was built from. The [patch guide](README.md) describes the patches that the development branch applies today. The release tag and each bundle's `source-manifest.json` identify a release's exact inputs, and [upstream-status.json](upstream-status.json) keeps the source revisions and check evidence behind the entries here.

## Alpha13

Alpha13 used pristine pin `1d880c9a` and ten patches. Patch `0009` updates `url` to 2.5.9 and `form_urlencoded` to 1.2.3 for [RUSTSEC-2026-0592](https://rustsec.org/advisories/RUSTSEC-2026-0592.html). Patch `0010` updates `curve25519-dalek` to 5.1.0 for [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html). The [matching OpenShell snapshot](https://github.com/ai-openshell/openshell/tree/1e391128f29f71a216b64e1641bc29538aaed462) includes both lockfile updates and retains the audit exception for RUSTSEC-2026-0600. The audit bans the affected `kube-client` feature, `openssl-tls`. The workspace uses `rustls-tls`.

## Alpha12

Alpha12 selects [02c286ce](https://github.com/ai-openshell/openshell/commit/02c286ce55240a35b4f0ba389d8461abb3655ee6) on `integration/appsandbox-alpha10/shiju-nv`. Its only change from Alpha8's complete source is a reasoned exception for the informational unmaintained-chrono advisory RUSTSEC-2026-0543. The selected binary source, lockfiles and all eight patches are unchanged. Migrating the workspace and transitive SQLx/Kubernetes consumers is separate work; no patched chrono version is available. Alpha9's source audit refused this advisory, and that candidate remains unpublished. The published Alpha12 bundle has its own [installed evidence](../../docs/release-readiness.md#published-alpha12-evidence).

## Alpha8

Alpha8's eight release patches are included in the complete compatible source at [a5809e00](https://github.com/ai-openshell/openshell/commit/a5809e004891d5dc2ef09d5d43e1dfcb0725adf9), published on [integration/appsandbox-alpha8/shiju-nv](https://github.com/ai-openshell/openshell/tree/integration/appsandbox-alpha8/shiju-nv). Its selected build files, modes and symlinks match this driver's dependency snapshot. The complete source also includes the dependency-audit policy, example/test workspace lockfiles and CLI guidance outside the binary selection. Patch `0007` backports [OpenShell #5204](https://github.com/ai-openshell/openshell/pull/5204) from `bfa68b208b3e8bf816f983326a4f19466dba0572`, retaining the matched source's async boxing and the upstream regression tests. Patch `0008` updates Hickory/rustix and keeps SQLx 0.9.0 Rust source unchanged while selecting patched bundled SQLite through a local manifest adjustment.

The post-Alpha8 driver changes through `165d915a` use the same matched source and eight patches. The supervisor path-authentication change is driver-local; it does not advance the OpenShell pin or remove a backport.

## Earlier releases

Alpha7 retains the six-patch source [39d52ab7](https://github.com/ai-openshell/openshell/commit/39d52ab7804be50652f84e833fe311e1fe21ab54) on `integration/appsandbox-alpha6/shiju-nv`. Alpha5 retains [95351a9c](https://github.com/ai-openshell/openshell/commit/95351a9c153c66936d3d0877b90151e3bca1776d). Alpha.1 retains [27809392](https://github.com/ai-openshell/openshell/commit/278093921ccd2103baa8cc3d7feab501507aa2a0); [Alpha.2](https://github.com/ai-openshell/driver-macos-appsandbox/releases/tag/v0.1.0-alpha.2) retains [9ebca89b](https://github.com/ai-openshell/openshell/commit/9ebca89ba854c85fb22e927387d703d464bbd6d3).

## The 2026-11-03 contract integration

The separately reviewed future-contract integration was recorded on 2026-11-03 at [0cd51131](https://github.com/ai-openshell/openshell/commit/0cd511316bc023db2aba0f24175d07a87b04d0bd), on `integration/native-contracts-20261103/shiju-nv`. It combines the scoped changes with main [255e1683](https://github.com/ai-openshell/openshell/commit/255e1683ebef94ea131493af7ca57c7c31a37f97), including the additional workflow implementations. This is a dated integration snapshot, not the installed Alpha8 source or current upstream main.

The PR-head records in the JSON retain that dated snapshot. PR #5118 follows #4791, PR #5121 follows [#4735](https://github.com/ai-openshell/openshell/pull/4735), and PR #5116 and #5120 share the stopped-sandbox lifecycle fix. Other scoped PRs target OpenShell `main`. The separate #4145/#4359 stack is historical context and needs a fresh state check before adoption.

The matching [qualification revision c31e56ee](https://github.com/ai-openshell/openshell/commit/c31e56eee01c0037dce1b47aa76fb68436e958c8) passed [Branch Checks](https://github.com/ai-openshell/openshell/actions/runs/41648227509) and [Core E2E](https://github.com/ai-openshell/openshell/actions/runs/41648236130). Driver adoption still requires adaptation and installed lifecycle qualification. Earlier check results apply to their recorded revisions.
