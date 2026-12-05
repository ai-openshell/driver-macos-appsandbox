<!-- rumdl-disable MD013 -->

# OpenShell compatibility patches

The [App Sandbox driver](https://github.com/ai-openshell/driver-macos-appsandbox) builds against one exact OpenShell commit, named in [UPSTREAM_REVISION](../../UPSTREAM_REVISION), with the patches in this directory applied. Each patch backports a change that the driver needs and that commit lacks. A patch goes away when the pin moves to a commit that contains its change. An open pull request does not replace code in the pinned source.

## What is here

| File | Role |
|---|---|
| `NNNN-*.patch` | The patches. Preparation applies them in file-name order. |
| [patchset.json](patchset.json) | The reviewed record: the pin, the digests of the pristine and patched trees, and each patch's digest, purpose, upstream pull requests and removal condition. |
| [HISTORY.md](HISTORY.md) | Which OpenShell source each published release was built from. |
| [upstream-status.json](upstream-status.json) | A dated ledger of source revisions and check evidence. `source_status` and `current_compatible_source` describe the current selection. Every other entry keeps the scope of the date it was recorded. |

[tests/test_openshell_patchset.py](../../tests/test_openshell_patchset.py) fails when `patchset.json` disagrees with the patch files, `UPSTREAM_REVISION`, the two preparation scripts, the workflows or a prepared tree.

## How the patches are applied

`scripts/prepare-upstream.sh` extracts the pinned commit into `.upstream/OpenShell` and checks its digest. `scripts/prepare-native-upstream.py` copies that tree, applies every patch with `git apply`, and leaves the result in `.upstream/OpenShell-native`. The driver, the gateway and the CLI are all built from the patched tree. Keep the three from the same build.

A release also needs a published OpenShell commit that holds exactly the patched tree. That is the compatibility commit, `OPENSHELL_COMPATIBILITY_COMMIT` in the workflows, and `scripts/package-release.py` refuses to package when the two differ. This decides what a patch edit costs:

- **The patched tree stays byte-identical.** Moving a hunk to another patch or splitting a patch are edits of this kind. Update the digests in `patchset.json` and nothing else.
- **The patched tree changes.** This needs a new compatibility commit in OpenShell that holds the new tree, the new `native_snapshot_sha256` in `patchset.json`, the new commit in both workflows, and installed qualification of the resulting build.

Patch numbers are identifiers, not a sequence. A gap means the pin now contains that backport. Don't renumber the remaining patches, because [HISTORY.md](HISTORY.md) and the release notes refer to them by number.

## The patches

[OpenShell #5114](https://github.com/ai-openshell/openshell/issues/5114) is the parent issue for the contracts below.

### 0001: reserved proxy listeners and per-connection identity

The supervisor's network proxy gains `ProxyListenerConfig`, which accepts a listener that the backend bound earlier and a `ProxyPeerIdentityResolver` that the proxy calls for each accepted connection. The pinned proxy binds its own socket and reads the caller's executable from procfs.

The driver needs both. The root helper reserves the proxy port before the workload account can run, so the supervisor has to adopt that socket and can't bind a new one. macOS has no procfs, so `NativePeerResolver` in `src/network.rs` finds the process that owns each loopback connection and returns its executable and ancestors. The pin has no extension point for either.

Tracking: [#4804](https://github.com/ai-openshell/openshell/issues/4804), [PR #4806](https://github.com/ai-openshell/openshell/pull/4806).

### 0002: compute-driver contracts

This patch combines separately scoped upstream changes and the resolutions needed to make them work together on this pin. Use the existing pull requests upstream. Don't publish the patch as one combined OpenShell pull request.

| Contract | Tracking | What the driver uses it for | Needed by the driver |
|---|---|---|---|
| Report a denied backend Attach | [#4739](https://github.com/ai-openshell/openshell/issues/4739), [PR #4791](https://github.com/ai-openshell/openshell/pull/4791) | The supervisor linked into `appsandbox-supervisor` tells the gateway that the backend refused the policy, instead of only exiting. | For diagnosis. Without it a refused launch looks like a transport failure. |
| Bounded backend startup status | [#5107](https://github.com/ai-openshell/openshell/issues/5107), [PR #5118](https://github.com/ai-openshell/openshell/pull/5118) | Names the stage that failed: construction, Attach or confirmation. The [operator guide](../../docs/operations.md) tells operators to look for this report. | For diagnosis. Follows PR #4791. |
| Proxy filesystem baseline and policy identity | [#5108](https://github.com/ai-openshell/openshell/issues/5108), [PR #5120](https://github.com/ai-openshell/openshell/pull/5120) | `AppSandboxComputeDriver::capabilities` in `src/compute.rs` declares the paths the proxy needs, and the gateway admits them before launch. | Yes. The driver marks the capability as required. |
| Generation-bound launch policy | [#5109](https://github.com/ai-openshell/openshell/issues/5109), [PR #5121](https://github.com/ai-openshell/openshell/pull/5121) | The gateway sends the admitted policy with each Start request, and `src/manager.rs` binds it to the launch generation. | Yes. Required capability. Follows frozen-policy [PR #4735](https://github.com/ai-openshell/openshell/pull/4735). |
| Service-port admission | [#5110](https://github.com/ai-openshell/openshell/issues/5110), [PR #5116](https://github.com/ai-openshell/openshell/pull/5116) | `ingress_admission` in `src/manager.rs` accepts or refuses a service port before the gateway provisions a sandbox or a client opens a listener. | Yes. Required capability. |
| Sampled resource budgets | [#5111](https://github.com/ai-openshell/openshell/issues/5111), [PR #5119](https://github.com/ai-openshell/openshell/pull/5119) | `src/resources.rs` advertises CPU-time and resident-memory budgets that the watchdog samples. The driver declines hard limits and scheduler requests. See the [resource API proposal](../../docs/resource-api-proposal.md). | Yes. Required capability. |
| TCP target validation | [#5112](https://github.com/ai-openshell/openshell/issues/5112), [PR #5115](https://github.com/ai-openshell/openshell/pull/5115) | The CLI rejects an invalid forward target before it opens a local listener. | No. The pinned gateway and supervisor already reject these targets, and the backend enforces the rule again. It only makes the CLI fail earlier. |

The patch also edits the in-tree Docker, Kubernetes, Podman, VM and MXC drivers, as the upstream changes do. The App Sandbox driver depends on none of those edits.

### 0003: source version metadata

`crates/openshell-core/build.rs` asks Git for the version. The pinned source is extracted inside this repository's checkout, so the unpatched script walks up into the driver's repository and stamps OpenShell with a version taken from the driver's history. The patch makes the script use Git metadata only when the OpenShell source root owns it, and fall back to the package version otherwise.

Tracking: [#4186](https://github.com/ai-openshell/openshell/issues/4186), [PR #3844](https://github.com/ai-openshell/openshell/pull/3844).

### 0008: SQLite binding

The patch moves `libsqlite3-sys` from 0.39.0 to 0.39.1 in the OpenShell lockfile, so the gateway bundles SQLite 3.54.1. The pinned SQLx 0.9.1 accepts this binding. No OpenShell pull request carries this change yet, so the patch stays until the pin locks 0.39.1 or a later patched release.

## Known differences from the upstream pull requests

`0002` gives `ResourceRequirements.sampled_budget` field number 2 in `proto/openshell.proto` and `proto/compute_driver.proto`. PR #5119 gives it number 4, and the [resource API proposal](../../docs/resource-api-proposal.md) assigns number 2 to `cpu`. `SandboxSpec.resource_requirements` is stored, so a sandbox record written by the patched gateway keeps its budget under number 2. A gateway built from the pull request ignores that field and loses the budget, and a later `cpu = 2` would misread it. Moving the patch to number 4 changes the patched tree, so it needs a new compatibility commit and a decision about the sandbox records that already exist.

`0002` carries the first shape of PR #4791 and the shape of PR #5118 that was built on it. The backport adds `ReportSandboxConfigurationRequest.refused_before_start` as field number 4 in `proto/openshell.proto`, treats a `BackendError::Denied` or `BackendError::Attach` from any startup stage as a backend refusal, and sends stage codes such as `openshell.backend.attach.denied` in the admission error. PR #4791 has changed since then. It adds no field to that request. A backend reports a policy refusal with `BackendError::AttachPolicyRefused` and one of two reasons (a workload user or group mismatch, or a policy that does not match the admitted profile), and the supervisor sends the reason to the gateway in the `openshell-attach-policy-refusal` gRPC metadata header. PR #5118 still uses the first shape. When the pin moves to a tree with the merged form, `validate_runtime_policy` and `validate_execution_policy` in `src/backend.rs` have to return `AttachPolicyRefused` with the matching reason. A plain `Denied` is then an ordinary startup failure, and the gateway does not report it as a policy refusal.

The capability names and the remaining field numbers in `0002` are those of the pull requests at the time of the backport. Compare them with the merged change before you remove a contract from the patch.

## Adoption status

Checked on December 5, 2026 against OpenShell `main` at `b7626bfb`.

- Every contract pull request in the patch sections is open and waits for review. None has merged, so no patch can be dropped by moving the pin today.
- [#3844](https://github.com/ai-openshell/openshell/pull/3844) and [#4791](https://github.com/ai-openshell/openshell/pull/4791) target `main` and merge cleanly.
- #4806, #5115, #5116, #5119, #5120 and the prerequisite #4735 include `main` at that commit and merge cleanly. #5115 no longer changes the TypeScript SDK, and #5119 no longer changes the TypeScript or Python SDK, because OpenShell moved those SDKs to their own repositories.
- #5116 and #5119 also change the Docker, Podman and VM drivers, which OpenShell is moving to [ai-openshell/desktop](https://github.com/ai-openshell/desktop). The "Frozen Paths" check fails on both until the driver part is split out. [The migration tracker](https://github.com/ai-openshell/openshell/issues/6167) lists both.
- #5118 is stacked on the first shape of #4791, and #5121 is stacked on an earlier #4735. Both parents changed after the children were published, so each child has to be ported to its parent's current form before it can land.
- `main` still locks `libsqlite3-sys` 0.39.0 and still reads Git metadata without the ownership guard, so `0003` and `0008` are needed there too.
- The pin already contains the integer driver configuration from [#5117](https://github.com/ai-openshell/openshell/pull/5117), the Completed-stop fix #4873, the stopped-watch fix #5204 and the dependency fixes #5122, #5123, #4924, #5026, #5030 and #6078.

The typed-resource [PR #3012](https://github.com/ai-openshell/openshell/pull/3012) closed without merging. #5119 targets `main` and treats the typed migration as separate work.

The public API additions target the next minor OpenShell release. Maintainers must qualify that release. Don't backport these additions into the active `0.1.x` patch series. Use #5114 and its linked pull requests for the live state.

## Changing a patch

1. Prepare a clean pristine tree with `scripts/prepare-upstream.sh` in a checkout that has no older `.upstream` directory.
2. Edit the patch. Keep one upstream change per file section where the upstream changes allow it, and put a hunk in the patch whose upstream change it belongs to.
3. Remove `.upstream/OpenShell-native` and prepare again. The script prints `native_snapshot_sha256`.
4. If that digest equals the one in `patchset.json`, update only the patch digests there. If it differs, follow the second case under [How the patches are applied](#how-the-patches-are-applied).
5. Run `scripts/test.sh`.

`0002` is one file because its upstream changes edit the same functions, and `storage_proto.rs` pins the schema hashes of the combined result. Splitting it by pull request means an ordered series in which each layer regenerates those hashes. Do that when you replay the contracts onto a new pin, where the series can follow the order in which the pull requests merge.

## Removing the backports

1. Follow the open contract pull requests and keep their integration fixes. Record which changes the candidate upstream revision contains.
2. After a parent or overlapping protobuf change lands, replay only the remaining layer onto actual `main`, regenerate the shared schema identities and verify the resulting source.
3. Advance `UPSTREAM_REVISION` only to a reviewed commit or release that contains the required implementation. Remove only the patch or hunks it covers.
4. Prepare fresh pristine and patched snapshots in an isolated checkout. Update the pristine digest in `scripts/prepare-upstream.sh` and `scripts/prepare-native-upstream.py`, and update `patchset.json`.
5. Publish the compatibility commit for the new patched tree and set it in both workflows.
6. Build the driver, CLI and gateway from the same source and run installed lifecycle and parity qualification. Recheck the archive version fallback when adopting PR #3844. Publish the pin and the backport reduction together.
7. Once every required contract is upstream and validated, remove the remaining patches and the derived-tree preparation path.
