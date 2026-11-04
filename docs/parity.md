<!-- rumdl-disable MD013 -->

# Native macOS feature parity

The reference is the Docker driver and Sandbox Protocol at `UPSTREAM_REVISION`. This backend continues to run native macOS processes under App Sandbox. The checkout implements the four previously prioritized areas: mediated networking and forwarding, executable workspaces, terminal controls, and filesystem/resource enforcement. Installing and qualifying the complete rebuilt candidate is required to use them.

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
| Filesystem policy | Deterministic per-generation entitlements, root-owned copied bundle, signature verification and measured execution-profile digest; qualified root-read/writable-workdir envelope required |
| Host resource paths | Explicit read-only/read-write source grants and container-relative links, with control-plane exclusions and symlink-safe publication |
| Native resource budgets | Inherited PID/file/CPU rlimits and a sampled workload RSS/CPU/process watchdog |
| Portable CPU/memory reservations and hard aggregate limits, GPU/CDI | Rejected; these guarantees cannot be supplied by the native watchdog |
| Linux images, syscalls, namespace and guest kernel | Platform differences; no Linux guest is introduced |

## Scope and external gaps

Compared with the matched Docker and microVM implementations:

| Area | Native App Sandbox | Docker | microVM |
|---|---|---|---|
| Workload platform | macOS arm64 executables | Linux containers; Docker Desktop supplies a Linux VM on macOS | Linux guest on libkrun |
| Kernel boundary | Shares the Mac kernel | Container boundary within its Linux kernel | Separate guest kernel |
| Images and retained storage | Native account container; explicit path grants/links | OCI images and container storage/volumes | Image filesystem plus retained writable `overlay.ext4` |
| OpenShell policy path | Native explicit HTTP(S) proxy; clients need immutable executable identities | Linux supervisor/proxy integration | Host supervisor/proxy over protected vsock; guest has no virtual NIC |
| Service scope | Explicit host-interface exposure; shared host ports | Container/runtime-specific networking | Guest/runtime-specific forwarding |
| Resource guarantees | Per-process rlimits and sampled account budgets; portable hard aggregate limits rejected | Runtime-specific controls and admission | VM allocation and runtime-specific controls/admission |
| Current coding-agent evidence here | Exact CLI versions only; latest Codex has a macOS preference failure | Not rerun in this milestone | Not rerun in this milestone |

This is an implementation comparison at compatible source
`39d52ab7804be50652f84e833fe311e1fe21ab54`, not a benchmark or a claim that all
three backends passed the same installed suite. See the matched
[VM driver guide](https://github.com/NVIDIA/OpenShell/blob/39d52ab7804be50652f84e833fe311e1fe21ab54/crates/openshell-driver-vm/README.md)
and [Docker driver guide](https://github.com/NVIDIA/OpenShell/blob/39d52ab7804be50652f84e833fe311e1fe21ab54/crates/openshell-driver-docker/README.md)
for their own configuration and limitations. Native lifecycle and CLI familiarity
do not establish Linux, networking, isolation or resource-guarantee parity.

- The root broker port spans every IPv4 interface. A per-launch bind probe from the dropped UID must prove the reservation before workload execution; rootless same-UID sockets deliberately fail that proof. Its resolver rejects non-loopback requests. Applications must support explicit HTTP(S) proxies. Arbitrary direct TCP, UDP, transparent DNS and Linux networking syscalls are not emulated. Direct networking remains denied even if a caller replaces its proxy environment.
- A dedicated account shares the host network namespace. Configured service ports are host resources, can conflict with host services, and may bind wildcard/host interfaces. Other host or network clients can reach these services; `allow_host_network_services: true` is required. Forwarding rejects a listener or accepted server socket belonging to another UID. This is not private guest loopback.
- Mutable workspace executables have no trusted content digest. Current proxy identity validation requires a digest for the leaf and every supplied ancestor before policy evaluation, including endpoint rules without binary restrictions. Network clients therefore need an immutable root-owned executable chain. Same-UID ancestors are resolved from kernel parent edges, rechecked for changes, and stop before the unsandboxed supervisor. Uploading an executable proves execution support, not network authorization.
- The watchdog excludes the unsandboxed supervisor and samples the other account processes every 100 ms, may overshoot budgets, and can miss work completed between samples. Startup and boundary-probe processes consume these account budgets, so configured budgets must cover their cost. It terminates the sandbox on an exceeded budget or unavailable live counters. Kernel PID limits include supervisor overhead; CPU rlimits are per process and round up to whole seconds. None of these are advertised as portable hard CPU/memory quotas or reservations.
- Filesystem grants and the broker envelope are fixed when root signs a generation. Network policy can reload within that envelope. Stop/update/start captures a fresh admitted policy for the next generation; same-generation retries cannot change its grants. The `appsandbox:offline` image continues to reject network policy.
- This checkout backports the shared OpenShell contracts for early port admission, backend filesystem prerequisites, generation-bound restart policy, startup failure status, typed configuration and explicit sampled budgets. Build the CLI and gateway from the same derived source. The [patch inventory](../patches/OpenShell/README.md) records the upstream proposals; these changes are not a claim that an upstream release contains them.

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

What each kind of check covers, and what it doesn't. Nothing below the first row proves the installed flows on another host.

| Check | Where it runs | What it shows | What it doesn't show |
|---|---|---|---|
| Rootless suite (`scripts/test.sh`) | Any Apple silicon Mac, and `macos-15` in CI on every push | Signed profiles against the live kernel, network bypass denials, socket ownership, safe publication, SFTP, environment, resource accounting, installer and manifest checks | Anything that needs the root helper, a qualified host or the gateway |
| Installed lifecycle (`scripts/e2e-lifecycle.sh`) | A Mac with SIP on and the helper installed | Create, exec, stop, start with the same UID, delete, account and process cleanup | Terminals, restart from Completed, policy revision and recovery, provider rewriting, service forwarding |
| Installed parity (`scripts/e2e-parity.py [--network]`) | The same host, with the matching patched CLI and gateway | Environment, terminals, transfers, SFTP, restart persistence, explicit HTTPS policy | Hosts other than the one it ran on |
| Installed release acceptance (`scripts/accept-installed-release.py`) | An already qualified Mac with the selected release installed | Exact artifact and running gateway identity, repeated lifecycle, same UID, cleanup, parity; optional compilation and sampled-budget controls | Installation or upgrade automation, hosts not exercised, independent security review |
| Nightly `macos-e2e` | GitHub-hosted `macos-14`, `15`, `26` | The helper installs, and qualification refuses a host without SIP | The lifecycle. Hosted runners lack SIP, so the lifecycle step never runs there. A green nightly is not lifecycle evidence |

Host coverage:

| macOS | Rootless suite | Nightly: qualification refuses a no-SIP host | Installed lifecycle |
|---|---|---|---|
| 26.7.1 (25G241), a physical Mac | Pass | Not applicable | Downloaded Alpha5 upgraded, installed and qualified; repeated lifecycle and parity with `--network --toolchain --budgets` pass |
| 26, hosted runner | Not run | Pass | Not run |
| 15, hosted runner | Pass (CI) | Pass | Not run on a SIP-enabled host; untested |
| 14, hosted runner | Not run | Pass | Not run on a SIP-enabled host; untested |

`ci/reviewed-application-sb.txt` records source review of base profiles (26: 25G241 and 25G83, 15: 24G830 and 24H232, 14: 23J631). That review is not a lifecycle run.

The exact tagged Alpha5 bundle passed installed acceptance on 2026-11-04 after
an upgrade from Alpha4 on that physical Mac. Driver source is
`7172c4ffe25ce48abde8ce7545e70ca502e24be2`; matched OpenShell source remains
`95351a9c153c66936d3d0877b90151e3bca1776d`. Its archive SHA-256 is
`9a9b486662332d8036a878b6e32b0f088a1c23e9693c753ca88b986913b3f023`;
its installation manifest SHA-256 is
`5849a9e333947d6d6c849fd87fa202a0c70be154734abe8ba194850b8b9caee9`.
All 50 bundle files, 19 installed artifacts, the running gateway and host
qualification passed verification. Two create/exec/stop/start/exec/delete
repetitions preserved their UIDs. Extended parity passed terminals, environment,
SFTP/SCP, restart persistence, HTTPS allow/deny and direct-network refusal,
generated programs, native C compilation and sampled CPU/RSS active/idle
controls. Test UIDs 62124..62133 had no accounts or processes after cleanup.
The existing sandbox and its account/data were retained, and mTLS access still
worked. The matched gateway's Completed stop behavior required the
[driver stop workaround](operations.md#restarts-and-reboots) before upgrade;
this is not a passing CLI stop-from-Completed result. The release includes a
[portable acceptance receipt](https://github.com/ai-openshell/driver-macos-appsandbox/releases/download/v0.1.0-alpha.5/installed-acceptance-v0.1.0-alpha.5.json).

The same Mac then passed [installed-release CI 41788804225](https://github.com/ai-openshell/driver-macos-appsandbox/actions/runs/41788804225)
from the immutable Alpha5 tag. That job downloaded and attested the published
bundle and repeated qualification, both lifecycle runs and the full extended
parity suite. Its receipt and logs are workflow artifacts. Test UIDs
62134..62143 were removed. The explicitly authorized ephemeral runner
unregistered after its one job; the repository runner inventory returned zero.
This adds CI integration on the existing host; coverage remains one physical Mac.

The Alpha4 binary bundle was installed on this Mac on 2026-11-03 and verified
and exercised again on 2026-11-04. Its archive SHA-256 is
`3be5dc3eb16685a9dedc2d77033ad0ae4f6b27d525d63555e02bac22f2062294`;
its installation manifest SHA-256 is
`527fe71a522178708370386bb63ccccd7fd8f202d84f7473d825831a84d0e932`.
Driver source is `c7957921c932c6254aa23e542b5962073e965ab1`, with matched
OpenShell source `95351a9c153c66936d3d0877b90151e3bca1776d`.
GitHub provenance, all 48 extracted release files, all 19 installed artifact
members and host qualification passed. The installed checks passed create,
exec, stop/start with the same dedicated UID, account/process cleanup,
terminals, environment, file transfer, SFTP, foreground and scratch shells,
and explicit HTTPS allow/deny behavior. The existing `demo` sandbox was
preserved. Host-specific receipts remain outside the checkout; the portable
acceptance harness records those identities and its exact test script hashes.

The expanded 2026-11-04 Alpha4 run also passed SCP round trips, generated
scripts, copied executables and native C compilation. Its sampled-budget
controls terminated an active CPU workload with a 12-second cumulative budget
and a 256 MiB allocation under a 128 MiB RSS budget, while the corresponding
idle controls remained Ready at the comparison point. Cleanup waited for the
helper to remove all test accounts and processes. This validates the sampled
termination scenarios only, not hard quotas or a later candidate's binaries.

Earlier source-built candidates on this Mac also exercised synthetic provider credential rewriting, admitted service forwarding and host path mappings. Those additional scenarios were not rerun for the Alpha4 or Alpha5 binary bundles. These results do not establish coverage on another host. Intel Macs are unsupported. No independent security review has been done; see [Before you rely on this](security-model.md#before-you-rely-on-this).

Unsupported portable CPU-rate and hard-memory requests were refused in earlier
installed checks. Use `--budgets` on the parity or acceptance script to repeat
the active/idle controls; this does not strengthen the sampling guarantees
described above.

Static filesystem narrowing is not qualified. Alpha4 could accept a policy
without the root-read envelope and then fail startup. Disabling
`include_workdir` also fails because preflight writes its positive-control file
at the container root. Alpha5 rejects both shapes
before allocating an account. Policy-aware probes and installed qualification
are still needed before admitting them; the guard is not a claim that narrower
policies work. Keep the documented example policies while evaluating Alpha5.

To validate a build, record the candidate manifest digest, the host qualification result, the macOS build and the logs of each row you ran. Keep host-specific receipts and privileged logs outside the source checkout.

Installed acceptance requires a qualified root helper and the matching driver, supervisor and runner. Run `python3 scripts/e2e-parity.py --network --cli /path/to/pinned/openshell` after installing and qualifying the complete candidate. It checks lifecycle, terminals, transfers and explicit HTTPS policy. Provider rewriting and admitted service forwarding require additional installed checks. Passing rootless probes is not evidence that these installed flows have passed; consult the validation receipt for their actual status.
