<!-- rumdl-disable MD013 -->

# Native macOS feature parity

This driver runs native macOS processes under App Sandbox. The table describes
the released Alpha12 implementation; [validation](#validation) separately records the
scope and source identity of each run. Install the complete release named
in the [quick start](../README.md#quick-start), with its matched CLI and gateway.
The [roadmap](roadmap.md) distinguishes unreleased source changes and priorities.

| Capability | macOS implementation |
|---|---|
| Lifecycle, main process, exec, signal, wait and exit status | Dedicated accounts, generation fencing and whole-account cleanup |
| Foreground creation, scratch shell, main and exec PTYs | `/bin/sh` default, raw termios, foreground process groups and resizing; input injection denied |
| Create and exec environment | Template < sandbox < exec; platform and credential namespaces reserved; persisted across restart |
| Upload/download, SFTP and SCP | Sealed `realpath -e --` and container-rooted SFTP v3; no SFTP symlink traversal |
| Generated executables and scripts | New workspace files avoid quarantine; all descendants inherit App Sandbox; existing quarantine is retained |
| Network policy and inference | Explicit authenticated HTTP(S)/CONNECT proxy using OpenShell OPA, TLS interception, provider rewriting and audits; direct TCP/UDP/DNS and Unix sockets denied |
| Connection identity | Kernel socket tuple, UID, PID birth and executable path; digests only for immutable root-owned executables; unavailable or ambiguous evidence fails closed |
| Ports and services | Explicitly opted-in host service ports and authenticated localhost forwarding; verifies the actual connected server socket belongs to the sandbox |
| Filesystem policy | Deterministic per-generation entitlements, root-owned copied bundle, signature verification and measured execution-profile digest; narrower reads with fixed runtime prerequisites and a writable workdir. |
| Host resource paths | Explicit read-only/read-write source grants and container-relative links, with control-plane exclusions and symlink-safe publication |
| Native resource budgets | Inherited PID/file/CPU rlimits and a sampled workload RSS/CPU/process watchdog |
| Portable CPU/memory reservations and hard aggregate limits, GPU/CDI | Rejected; these guarantees cannot be supplied by the native watchdog |
| Linux images, syscalls, namespace and guest kernel | Platform differences; no Linux guest is introduced |

## Choosing a backend

Pick the operating system the workload needs, then decide whether it needs a
separate kernel.

| Backend | When to use it | What to account for |
|---|---|---|
| Native App Sandbox | Run Apple silicon Mach-O commands or build against the host macOS SDK with the installed Command Line Tools. | Runs on the Mac's kernel with App Sandbox and a dedicated account. The host's OS and admitted tools determine what the workload can run. See [Apple toolchains](workloads.md#apple-toolchains). |
| Docker Desktop or Podman on macOS | Use Linux packages, share OCI images with CI or reproduce a Linux deployment environment. | Local containers run in a Linux VM and share its kernel. See [Docker Desktop](https://docs.docker.com/desktop/setup/install/mac-permission-requirements/) and [Podman machine](https://docs.podman.io/en/latest/markdown/podman-machine.1.html). |
| OpenShell microVM | Run a Linux workload that requires a separate guest kernel for each sandbox. | The VM driver provisions a Linux guest with its own virtual CPUs, memory and guest filesystem. See the [matched VM driver guide](https://github.com/ai-openshell/openshell/blob/a5809e004891d5dc2ef09d5d43e1dfcb0725adf9/crates/openshell-driver-vm/README.md). |
| macOS VM | Run macOS tools with a separate guest kernel or test a different supported macOS release. | Install and maintain macOS and its toolchain inside the guest. See [Apple's macOS VM guide](https://developer.apple.com/documentation/virtualization/running-macos-in-a-virtual-machine-on-apple-silicon). |

Native execution skips guest provisioning, boot and disk images. Startup still
includes account provisioning and checks that the workload is properly confined.
The [published timing records](operations.md#performance) cover individual
lifecycle runs on the tested Mac.

Choose this alpha for your own workloads on a Mac you administer. It relies on a
root helper with Full Disk Access and shares the host network stack. The native
watchdog samples CPU and memory use, and each admitted create permanently
consumes an account ID. See the [security model](security-model.md#before-you-rely-on-this)
and [account lifetime limit](operations.md#account-lifetime-limit).

## Scope and external gaps

Compared with the matched Docker and microVM implementations:

| Area | Native App Sandbox | Docker | microVM |
|---|---|---|---|
| Workload platform | macOS arm64 executables | Linux containers; Docker Desktop supplies a Linux VM on macOS | Linux guest on libkrun |
| Kernel boundary | Shares the Mac kernel | Containers share a Linux kernel. On Docker Desktop for Mac, that kernel runs in a VM. | Separate Linux guest kernel per sandbox |
| Images and retained storage | Native account container; explicit path grants/links | OCI images and container storage/volumes | Image filesystem plus retained writable `overlay.ext4` |
| OpenShell policy path | Native explicit HTTP(S) proxy; clients need immutable executable identities | Linux supervisor/proxy integration | Host supervisor/proxy over protected vsock; guest has no virtual NIC |
| Service scope | Explicit host-interface exposure; shared host ports | Container/runtime-specific networking | Guest/runtime-specific forwarding |
| Resource guarantees | Per-process rlimits and sampled account budgets; portable hard aggregate limits rejected | Runtime-specific controls and admission | VM allocation and runtime-specific controls/admission |
| Current coding-agent evidence here | Exact CLI versions only; Codex 0.166.0 failed macOS preference synchronization in the recorded checks | Not rerun in this milestone | Not rerun in this milestone |

This comparison uses Alpha8's compatible source
`a5809e004891d5dc2ef09d5d43e1dfcb0725adf9`; historical Alpha5 uses
`95351a9c153c66936d3d0877b90151e3bca1776d`. It is not a benchmark or a claim that
all three backends passed the same installed suite. See the matched
[VM driver guide](https://github.com/ai-openshell/openshell/blob/a5809e004891d5dc2ef09d5d43e1dfcb0725adf9/crates/openshell-driver-vm/README.md)
and [Docker driver guide](https://github.com/ai-openshell/openshell/blob/a5809e004891d5dc2ef09d5d43e1dfcb0725adf9/crates/openshell-driver-docker/README.md)
for their own configuration and limitations. Native lifecycle and CLI familiarity
do not establish Linux, networking, isolation or resource-guarantee parity.

- The root broker port spans every IPv4 interface. A per-launch bind probe from the dropped UID must prove the reservation before workload execution; rootless same-UID sockets deliberately fail that proof. Its resolver rejects non-loopback requests. Applications must support explicit HTTP(S) proxies. Arbitrary direct TCP, UDP, transparent DNS and Linux networking syscalls are not emulated. Direct networking remains denied even if a caller replaces its proxy environment.
- A dedicated account shares the host network namespace. Configured service ports are host resources, can conflict with host services, and may bind wildcard/host interfaces. Other host or network clients can reach these services; `allow_host_network_services: true` is required. Forwarding rejects a listener or accepted server socket belonging to another UID. This is not private guest loopback.
- Mutable workspace executables have no trusted content digest. Current proxy identity validation requires a digest for the leaf and every supplied ancestor before policy evaluation, including endpoint rules without binary restrictions. Network clients therefore need an immutable root-owned executable chain. Same-UID ancestors are resolved from kernel parent edges, rechecked for changes, and stop before the unsandboxed supervisor. Uploading an executable proves execution support, not network authorization.
- The watchdog excludes the unsandboxed supervisor and samples the other account processes every 100 ms, may overshoot budgets, and can miss work completed between samples. Startup and boundary-probe processes consume these account budgets, so configured budgets must cover their cost. It terminates the sandbox on an exceeded budget or unavailable live counters. Kernel PID limits include supervisor overhead; CPU rlimits are per process and round up to whole seconds. None of these are advertised as portable hard CPU/memory quotas or reservations.
- Filesystem grants and the broker envelope are fixed when root signs a generation. Network policy can reload within that envelope. Stop/update/start captures a fresh admitted policy for the next generation; same-generation retries cannot change its grants. The `appsandbox:offline` image continues to reject network policy.
- This checkout backports the shared OpenShell contracts for early port admission, backend filesystem prerequisites, generation-bound restart policy, startup failure status, typed configuration and explicit sampled budgets. Build the CLI and gateway from the same derived source. The [patch inventory](https://github.com/ai-openshell/driver-macos-appsandbox/blob/v1alpha1/patches/OpenShell/README.md) records the upstream proposals; these changes are not a claim that an upstream release contains them.

## Usage

Follow the normal [upgrade workflow](operations.md#upgrade). Launch/descriptor version 6 requires matching driver, helper, supervisor and runner artifacts. Use `appsandbox:native` for network rules and `appsandbox:offline` for an explicitly offline workload. Both require an explicit policy.

```bash
openshell --gateway appsandbox --workspace default sandbox create --name demo \
    --from appsandbox:native --policy deploy/native-policy.yaml \
    --label openshell.ai/sandbox-attachable=true \
    --label openshell.ai/sandbox-attachable-workspace=default \
    --no-auto-providers --env PROJECT=example --detach --tty
openshell --gateway appsandbox sandbox exec demo --no-tty -- /usr/bin/printenv PROJECT
openshell --gateway appsandbox sandbox upload demo ./input.txt input.txt
openshell --gateway appsandbox sandbox download demo input.txt ./output.txt
```

Native driver options are described in [request admission](request-profile.md). The gateway and driver must both enable `allow_driver_config` before mounts, service ports or driver-specific budgets can be supplied. Host mounts and explicit host filesystem grants additionally require an administrator to disable resource admission because native host paths have no trusted label resolver. Typed sampled CPU/RSS budgets use the common resource contract and require the patched gateway acknowledgement; they do not require driver configuration access. Duplicate typed and driver-specific budgets are rejected. Unknown fields and unsafe paths are rejected.

## Validation

Each result applies to its exact binaries, harness and host. Source tests,
package verification and installed acceptance establish different facts.

| Check | What it establishes | Scope limit |
|---|---|---|
| Rootless suite (`scripts/test.sh`) | Disposable signed kernel probes, network bypass denials, socket identity, publication, SFTP, environment, resource accounting, installer and manifest checks | Does not install or qualify the root helper or gateway. |
| Package verification | Complete inventories, Mach-O architecture/signatures/dependencies, bundled Z3 and relocation smoke checks | Does not create a sandbox. |
| Installed lifecycle (`scripts/e2e-lifecycle.sh`) | Create, exec, stop/start under the same UID, delete and account/process cleanup | Requires an empty gateway; does not cover provider or recovery scenarios. |
| Installed parity (`scripts/e2e-parity.py`) | Environment, terminals, transfers, SFTP and restart persistence; optional network, toolchain and sampled-budget checks | Covers only the host and flags actually exercised. |
| Installed acceptance (`scripts/accept-installed-release.py`) | Verifies exact installed/running artifacts, preserves existing sandboxes and records lifecycle/parity results | Never installs or restarts services; optional checks must be selected explicitly. |
| Additional development harnesses | Actual Codex tool loops, service/helper/reboot recovery and opted-in host-resource scenarios | Separate receipts are required; availability of a script is not a passing result. |
| Hosted nightly `macos-e2e` | Installation and qualification refusal when SIP is disabled | A green no-SIP run is not installed lifecycle evidence. |

### Published Alpha12

| Identity | Value |
|---|---|
| Release | `v0.1.0-alpha.12`, published November 17, 2026 |
| Driver source | `4929e05614335c23e78bb803f9f435ee62b40a6a` |
| Matched OpenShell | `02c286ce55240a35b4f0ba389d8461abb3655ee6`, eight compatibility patches |
| Installation manifest SHA-256 | `22d3a7810fcb7e2303aa0e8f1b87b21807fdbfed5b1f68b676a31a93253e676f` |
| Installed host | Apple silicon, macOS 26.7.2 (25G332), the same physical Mac and boot session |
| Installed acceptance | Passed: `--repeat 1 --network --terminal`, 57 checks |
| Compiled minimum / bundled Z3 | macOS 15.0 / Z3 5.3.3.0 |

[Source CI](https://github.com/ai-openshell/driver-macos-appsandbox/actions/runs/44116552992)
and the [tagged build](https://github.com/ai-openshell/driver-macos-appsandbox/actions/runs/44116564188)
passed on this exact driver commit. The downloaded archive, installer and FDA
profile passed checksums and attestations bound to this tag and release
workflow. Extracted package verification and expected source identities passed.
Installed host qualification passed in the same boot after the new helper
received Full Disk Access. The exact downloaded bundle passed one
create/exec/stop/start/exec/delete repetition, terminal Stop/Start from both
Completed (exit 0) and Error (exit 9), fresh Start without replay, retained
UID/data, transfer/network parity and owned account/process cleanup. See the
[installed acceptance receipt](https://github.com/ai-openshell/driver-macos-appsandbox/releases/download/v0.1.0-alpha.12/installed-acceptance-v0.1.0-alpha.12.json).

Alpha12 includes the reviewed root-snapshot correction at `1190ca26`.
Same-descriptor kernel mount and sealing-state queries verify the booted root
alongside full SIP and explicit current authenticated-root protection. Existing
unit and read-only host checks passed without rebooting. Alpha11's earlier
helper installed, but its unchanged probe rejected the update-staging parent
seal report; no installed acceptance or publication is claimed for Alpha11.
The exact Alpha12 helper passed host qualification without rebooting. Matching
operator services are running. Pi was stopped for the upgrade, then restarted
Ready with its original UID `62208`, files, saved sessions and canonical Pi
1.5.0 process. No model task was repeated. The existing `alpha5-test` remains
Stopped.

The release removes workload reads/execs of the supervisor while preserving
admission of retained Alpha8 policies. Its MCP example was exercised separately
on the exact installed Alpha8 runtime: initialization, tool listing, allowed
`read_status`, proxy-denied `echo`, full effective policy and owned
account/process cleanup passed. That result does not qualify Alpha12 MCP or
other clients, server features or protocol revisions.

Alpha12 did not rerun Alpha8's separate narrow-policy check or the older
Codex, toolchain/budget, service-recovery and host-resource scenarios below.
Those results retain their exact original release scope.

### Supervisor launch-proof source checks

Commits `4db2c1b8` and `165d915a` remove the supervisor read prerequisite and
deny workload reads/execs of that file. Root verifies the installed executable;
launch proof v2 binds its protected path, which the runner checks through the
kernel alongside existing launch authentication. Retained Alpha8 policies
remain admissible without widening their write envelope.

[CI on 165d915a](https://github.com/ai-openshell/driver-macos-appsandbox/actions/runs/43304126979)
passed both dependency audits, strict Clippy, the complete rootless suite and
signed installation build. Signed tests cover path authentication with denied
supervisor reads, parent-image replacement and broad/narrow policy enforcement.
Alpha12 ships this change and passed exact-bundle qualification and selected
installed acceptance. See [the published record](#published-alpha12).

### Published Alpha8

| Identity | Value |
|---|---|
| Release | `v0.1.0-alpha.8`, published November 13, 2026 IST |
| Driver source | `c9440bb22578798a77f47613ad7efa3bb95a3426` |
| Matched OpenShell | `a5809e004891d5dc2ef09d5d43e1dfcb0725adf9`, eight compatibility patches |
| Installation manifest SHA-256 | `83a57fcb5ecbf6ef11ca7e208e73e39a84850e275235df5548a4c724f71351a4` |
| Installed host | Apple silicon, macOS 26.7.2 (25G332), the same physical Mac used for historical results |
| Compiled minimum / bundled Z3 | macOS 15.0 / Z3 5.3.3.0 |

[Source CI](https://github.com/ai-openshell/driver-macos-appsandbox/actions/runs/43286173044)
and the [tagged build](https://github.com/ai-openshell/driver-macos-appsandbox/actions/runs/43288255060)
passed. Downloaded archive, installer and FDA-profile provenance were verified
against the exact tag and workflow. The installed tagged bundle passed host
qualification, one create/exec/stop/start/exec/delete repetition, terminal
Stop/Start from successful and failed main, transfer/network parity and
account/process cleanup. Existing workloads and their data were preserved.

The attached [installed acceptance receipt](https://github.com/ai-openshell/driver-macos-appsandbox/releases/download/v0.1.0-alpha.8/installed-acceptance-v0.1.0-alpha.8.json)
identifies these binaries and checks. A separate
[manual narrow-policy result](https://github.com/ai-openshell/driver-macos-appsandbox/releases/download/v0.1.0-alpha.8/manual-narrow-check-v0.1.0-alpha.8.json)
passed workspace reads/writes, denial of `/etc/hosts`, retained UID/data across
stop/start and cleanup on the exact tagged bundle. Source tests also cover
ordinary child execution under inherited narrow grants.

Pi 1.5.0 was stopped for the upgrade, then restarted with its original account,
files and saved sessions and left running. The working REST allow/deny example
was established on the preceding runtime; Alpha8 did not repeat a model-task
acceptance run. Alpha8's checks did not rerun the older toolchain, sampled-budget,
Codex, service-recovery or opted-in host-resource scenarios below.

### Published Alpha7

| Identity | Value |
|---|---|
| Release | `v0.1.0-alpha.7` |
| Driver source and archive SHA-256 | Recorded in the attested archive's `source-manifest.json` and release checksum asset |
| Matched OpenShell | `39d52ab7804be50652f84e833fe311e1fe21ab54` |
| Installation manifest SHA-256 | `aa7bce2621232484fe4488e69dea3637740d00cb774e523e574c75704d63fd4d` |
| Installed host | Apple silicon, macOS 26.7.1 (25G241), one physical Mac |
| Acceptance date | 2026-11-04 |

The exact tagged bundle passed archive/installer provenance, package verification,
installed/running binary identity, host qualification, two lifecycle repetitions,
and terminal Stop/Start for both Completed and failed-main workloads. Extended
parity covers terminals, environment, transfer, SFTP/SCP, generated programs,
native C compilation, HTTPS allow/deny, direct-network refusal and sampled CPU/RSS
active/idle controls. Test accounts and processes were removed; the preexisting
sandbox and its data were retained.

The release includes an
[installed acceptance receipt](https://github.com/ai-openshell/driver-macos-appsandbox/releases/download/v0.1.0-alpha.7/installed-acceptance-v0.1.0-alpha.7.json)
and a
[validation summary](https://github.com/ai-openshell/driver-macos-appsandbox/releases/download/v0.1.0-alpha.7/release-validation-v0.1.0-alpha.7.json).
The summary separately identifies binary-equivalent review builds and harness
hashes for gateway/driver restart without replay, helper restart and actual
reboot recovery, opted-in read-only/writable host mappings and forwarding with
replacement-listener UID refusal, and Codex 0.156.1 mock/live tool loops.
The reboot checkpoint was resumed after an actual boot-session change; recovery
verified Stopped process absence, retained account/data, fresh Start and cleanup.
Normal host-attachment gates were restored after the opted-in tests.

Codex mock validation covered credential rewriting, rotation and detachment;
the live coding task used `gpt-6-sol` and its matching code-mode host. Codex
0.166.0 still fails mandatory macOS managed-preference synchronization before a
model request. Long-lived provider renewal remains unqualified. See
[workload compatibility](workloads.md#codex-with-openai).

### Historical Alpha5

| Identity | Value |
|---|---|
| Release | `v0.1.0-alpha.5` |
| Driver source | `7172c4ffe25ce48abde8ce7545e70ca502e24be2` |
| Matched OpenShell | `95351a9c153c66936d3d0877b90151e3bca1776d` |
| Archive SHA-256 | `9a9b486662332d8036a878b6e32b0f088a1c23e9693c753ca88b986913b3f023` |
| Installation manifest SHA-256 | `5849a9e333947d6d6c849fd87fa202a0c70be154734abe8ba194850b8b9caee9` |
| Installed host | Apple silicon, macOS 26.7.1 (25G241), one physical Mac |
| Acceptance date | 2026-11-04 |

The tagged bundle passed provenance, inventories, running-gateway identity and
host qualification after an upgrade that preserved existing account/data and
mTLS access. Two lifecycle repetitions and extended parity passed terminals,
environment, SFTP/SCP, generated executables, native C compilation, HTTPS
allow/deny and direct-network refusal. Sampled CPU/RSS active workloads were
terminated while their idle controls remained Ready. All test accounts and
processes were removed. These checks do not establish hard quotas.

The release includes a
[portable acceptance receipt](https://github.com/ai-openshell/driver-macos-appsandbox/releases/download/v0.1.0-alpha.5/installed-acceptance-v0.1.0-alpha.5.json).
The same Mac passed installed-release CI from the immutable tag, recorded in a
[second receipt](https://github.com/ai-openshell/driver-macos-appsandbox/releases/download/v0.1.0-alpha.5/installed-ci-acceptance-v0.1.0-alpha.5.json);
the ephemeral runner unregistered after its one job.
That adds repeatability on the existing host, not another host's coverage.

Alpha5's CLI stop on Completed can leave the retained supervisor running and
wait indefinitely for Stopped. The upgrade used the exact driver's stop RPC and
verified process absence, preserving account/data. This is an
[operational workaround](operations.md#restarts-and-reboots), not a passing
CLI Stop-from-Completed result. Provider rewriting, host mappings, admitted
forwarding, helper/reboot recovery and long-lived provider renewal are not
claimed as published Alpha5 acceptance results.

Separate development probes using the Alpha5 installation passed an actual
Codex 0.156.1 streamed tool/edit/test loop, credential rotation and detachment,
and a live OpenAI coding task with `gpt-6-sol` and its matching code-mode host.
They do not qualify newer Codex versions or an unreleased driver. See
[workload compatibility](workloads.md#codex-with-openai).

### Host coverage

| Host | Rootless/source checks | Installed release acceptance |
|---|---|---|
| Physical Apple silicon Mac, 26.7.2 (25G332) | Passed | Alpha12 exact tagged-bundle acceptance passed without rebooting. Historical Alpha8 narrow-policy and separate MCP results retain their scopes above. |
| Same physical Mac, 26.7.1 (25G241) | Passed | Historical Alpha7 and Alpha5 passed with the scopes above. |
| Hosted macOS 15 | Passed in CI | Not run on a SIP-enabled host. |
| Hosted macOS 14 and 26 | Nightly install/refusal checks | Not run on a SIP-enabled host. |

`ci/reviewed-application-sb.txt` records base-profile source review for specific
builds. Source review of a macOS profile is not installed acceptance of that
build. Intel Macs are unsupported. No independent security review has taken
place.

To qualify another bundle, record its source and artifact identities, host
qualification, OS build, exact harness hashes and selected scenarios. Keep
host-specific receipts and privileged logs outside the checkout. The
[development guide](development.md#installed-validation) provides the commands.
