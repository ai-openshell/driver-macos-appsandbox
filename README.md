<!-- rumdl-disable MD013 -->

# OpenShell native macOS App Sandbox driver

This project implements an out-of-tree OpenShell `ComputeDriver`, a privileged account helper, and a native isolation backend composed with OpenShell's supervisor. It runs macOS executables through a signed App Sandbox runner without a Linux guest kernel.

**Native readiness remains unverified.** The supervisor requires measured platform-broker enforcement and authenticated helper cleanup evidence before confirmation. The implementation has passed focused Rust and C checks and independent source review. Separate diagnostics have qualified its Taskgated protocol and local debug-queue handling; the installed dedicated-account launch still needs verification. The complete create → Ready → exec → stop → start → delete lifecycle remains unverified. Use the current build for development and controlled diagnostics.

## Runtime design

The compute driver runs as the operator and serves OpenShell lifecycle RPCs over a private Unix socket. It persists launch intent and reconciles helper observations after cancellation or restart. Public observations omit provisioning credentials. A separate root helper authenticates the operator, assigns a dedicated noninteractive macOS account, and selects the installed executables and protected filesystem paths.

Each sandbox receives a separate UID and private account home. Its supervisor runs outside App Sandbox under that UID, while every workload command starts through the signed App Sandbox executable and its inheriting helper. The supervisor reuses OpenShell's authenticated gateway connection, policy loading and reload handling, exec relay, and OCSF logging. It checks the launch generation and session before attempting confirmation.

The helper owns the account lease and monitors its supervisor. Cleanup uses the dedicated UID because a descendant can escape a POSIX process group with `setsid`. The implementation checks real, effective, and saved credentials before a non-root UID-wide signal; it does not turn a stale PID observation into permission for root to signal that PID. Privileged launch, account cleanup, and failure recovery still need live validation under the installed service.

The native preflight collector compares signed and unrestricted control programs under the same dedicated UID. It measures container access, denial of external file access, inherited-FD closure, and direct IPv4/IPv6 TCP/UDP access against nonce-echo listeners. The strict collector adds Unix-socket and platform-broker probes, inherited-capability checks, and authenticated cleanup evidence. It verifies installed signatures and entitlements, and preserves raw probe results before rejecting ordinary probe failures. Missing programs, failed controls, or unresolved capabilities must fail setup or confirmation.

## Build

Use macOS with Apple Command Line Tools installed. The scripts require fish and uv. Install Rust 1.95.0 through rustup before running the build wrapper; the wrapper checks the selected compiler and never installs or updates it. A local OpenShell Git repository must contain release v0.1.3, commit `e1f3c82caa3ed3b65de22889ae7ef32a774878ef`.

Run from this repository in fish, replacing the source-repository placeholder:

```fish
set upstream /path/to/OpenShell
set build_target (pwd)/target
set installation (pwd)/build/installation-candidate

fish scripts/prepare-upstream.fish --local-repo "$upstream"
fish scripts/build-driver.fish --local-repo "$upstream" --target-dir "$build_target"
fish build-runner.fish \
    --runtime-dir "$build_target/debug" \
    --output-dir "$installation"

$installation/openshell-driver-appsandbox --help
$installation/appsandbox-helper --help
$installation/appsandbox-supervisor --help
```

`prepare-upstream.fish` reconstructs the pinned dependency snapshot, checks its archive digest, and applies the explicitly ordered patches in `patches/`. It verifies an existing snapshot instead of overwriting local changes. The patches add native backend composition and explicit offline-network policy handling to the pinned supervisor. Using this backend requires those maintained patches; the unchanged released supervisor cannot compose it.

`build-driver.fish` uses the reviewed `Cargo.lock`, runs Cargo outside the enclosing workspace, and keeps its target directory specific to this checkout. Pass `--check-only` for compilation checks or `--toolchain NAME` to select another installed toolchain that reports Rust 1.95.0. `build-runner.fish` compiles fresh native controls and assurance fixtures, then assembles them with the Rust executables into a new absolute output directory. It retains raw inputs in the sibling `<output-dir>.inputs` directory and signs the nested programs before the outer runner bundle. The output includes the operator driver and `artifacts-sha256.txt` covering bundle resources. Its ad hoc signatures support local development; Developer ID distribution and notarization remain separate work.

To assemble already-built inputs, call `scripts/assemble-installation.fish` with `--runtime-dir` for Rust executables, `--native-dir` for native C executables, `--assurance-dir` for signed assurance fixtures, and `--output-dir` for a new absolute directory. Pass `--signing-identity` when using a configured signing identity. Keep input provenance and signatures with the resulting candidate; assembly does not establish enforcement or native readiness.

## Installation and diagnostics

The installer requires the complete output from `build-runner.fish` or `scripts/assemble-installation.fish`, including the helper, supervisor, native controls, signed runner, and assurance assets. The operator runs `openshell-driver-appsandbox` separately. The credential directory must contain `ca.crt`, `client.crt`, and `client.key.fixture` for the helper's gateway mTLS connection. Despite its suffix, `client.key.fixture` contains the private client key and belongs outside the repository.

Before privileged installation, reserve Directory Services names `_osasb*` and UID/GID `62000..62999` exclusively for this helper. Administrators, MDM, and other root programs must not modify that namespace while the helper or retained leases exist. The helper's lock coordinates helper instances; it cannot lock out unrelated Directory Services administrators. Collisions fail without automatic repair. Manual quarantine recovery requires stopping the helper and every owned workload while preserving leases and retired IDs.

For a reviewed diagnostic installation, prepare credentials for the fixed local gateway configuration in `src/helper.rs`, then run:

```fish
set helper_credentials /path/to/helper-credentials
set operator_uid (id -u)
set expected_manifest_sha256 REVIEWED_CANDIDATE_MANIFEST_SHA256

sudo fish scripts/install-helper.fish \
    --artifacts-dir "$installation" \
    --expected-manifest-sha256 "$expected_manifest_sha256" \
    --credentials-dir "$helper_credentials" \
    --operator-uid "$operator_uid"

sudo /Library/PrivilegedHelperTools/com.nvidia.openshell.appsandbox/appsandbox-helper check-config
```

Take `expected_manifest_sha256` from the reviewed candidate evidence. Do not derive it from the current artifact directory at installation time. The installer checks the complete manifest against that expected hash, copies all listed files into the protected installation tree, and verifies the copies before configuring the helper.

Installation writes root-owned configuration and puts the unused plist directly at `/Library/Application Support/OpenShellAppSandbox/com.nvidia.openshell.appsandbox.plist.disabled`, outside launchd's boot scan. It creates no sandbox account and starts no service. It refuses an existing installation, an active plist, or unsafe system-parent permissions. `check-config` validates installed inputs; it does not prove that a sandbox can run.

Service startup requires a separate deployment procedure with a matching OpenShell gateway, gateway TLS/JWT configuration, and CLI registration. The local experiment runs the helper and operator services in dedicated tmux sessions and does not bootstrap the inactive plist. The gateway selects the external compute driver through `--compute-driver appsandbox --compute-driver-socket PATH`. The operator's driver uses `--bind-socket PATH`, `--helper-socket /private/var/lib/os-asb/run/control.sock`, and an operator-private `--state-dir`. Its `--resource-admission-config` argument is a JSON value and must match the gateway's admission configuration. A listening compute socket or a running supervisor is not evidence of sandbox readiness.

When the installed supervisor reaches preflight, it saves paired and raw probe JSON in its private generation runtime directory before requesting confirmation. Every required probe and cleanup check must pass for that generation. The helper verifies that the inherited `TASK_ACCESS_PORT` names the system Taskgated service, then passes a root-owned launch proof through the trusted launch stages. The collector binds its reported capability inventory to that proof and rejects unexpected external rights. The runner separately removes the pinned macOS tracing runtime's local debug send reference and requires the remaining receive queue to be empty and have no senders. These checks still need verification through the installed dedicated-account launch.

Strict native mode is experimental and pinned to the measured macOS build and runtime identities. It combines App Sandbox with deny rules supplied through Apple's private sandbox-profile interface. A macOS update requires requalification before changing those pins. No configuration option bypasses missing enforcement evidence.

## Admitted request profile

The native image selector is `appsandbox:offline`; it does not pull an OCI image. Creation requires an explicit command vector that runs detached without a terminal or an initial attachment wait. The helper assigns the workload identity and container directory.

The accepted policy document is:

```yaml
version: 1
filesystem_policy:
  include_workdir: true
  read_only:
    - /
  read_write:
    - /private
    - /dev
landlock:
  compatibility: best_effort
network_policies: {}
network_middlewares: {}
```

The signed profile denies pathname writes outside `/private` and `/dev` and denies filesystem mounting and unmounting. App Sandbox and normal file permissions still restrict access within the listed roots. The assigned container is under `/private`, so `include_workdir` adds no writable root. Admission requires exactly these path lists in the shown order; the backend does not translate arbitrary allowlists into profile rules. The former root-write request is rejected. Omitting `landlock` is also accepted; requiring Linux Landlock is rejected.

Path restrictions do not revoke an already-open file descriptor or make an inode immutable through another allowed hardlink name. The runner therefore removes inherited file descriptors and requires pipe-only standard streams before starting the workload. Ordinary-user probes verified the added pathname denial through real App Sandbox initialization, including symlink resolution and a consumed read-write sandbox extension. They also checked mount-policy denial, without creating a mount. The updated signed profile still requires installed dedicated-account qualification.

Current admission also rejects caller-supplied creation environments, workload identity overrides, custom platform namespaces, Linux user namespaces, custom agent sockets, and populated driver or platform configuration. Portable CPU or memory resource requests and limits, GPU requests, network rules or middleware, and provider credentials are unsupported. The process backend rejects PTYs and runtime helpers such as SFTP; the boundary rejects host loopback forwarding. Effective policy and provider state are checked again during supervisor startup and reload. Accepting this profile does not waive the missing confirmation evidence.

## Benefits and tradeoffs

The main benefit beyond possible performance changes is native macOS execution. A workload can use Darwin APIs, Mach-O binaries, and Apple toolchains that a Linux container or Linux MicroVM cannot execute directly, subject to App Sandbox permissions. macOS SDK and developer-tool workflows still need compatibility tests. GUI and device access remain unverified; the current adapter exposes no GPU allocation or general host-resource access.

There is no guest kernel to boot or patch and no Linux guest image to maintain. The operator still maintains macOS, the privileged helper, signed app assets, and the pinned OpenShell patch set. Dedicated UIDs also separate each sandbox's app container: launching several instances of the same app under one user would share that container.

App Sandbox shares the host's Darwin kernel and platform services. It does not provide a MicroVM's separate guest memory and kernel boundary. Its filesystem rules differ from Linux container policies, and delegated platform services complicate complete egress enforcement. The current measurements do not establish stronger isolation, better density, or broader compatibility than Docker or a MicroVM.

## Matched lifecycle benchmarks

`scripts/benchmark-lifecycle.py` measures create through Ready, an exec command, stop, restart, a second exec, and deletion through gateway disappearance. Every target uses one pinned OpenShell CLI binary and the same command vectors. Targets supply explicit gateway names and endpoints, isolated CLI state, policy hashes, and qualification evidence. The `plan` operation writes local command vectors and lists missing execution inputs without invoking OpenShell:

```fish
uv --no-cache run --no-project python scripts/benchmark-lifecycle.py plan \
    --config /path/to/benchmark-config.json \
    --output /path/to/new-plan-directory
```

Start from [benchmark-config.example.json](scripts/benchmark-config.example.json). Replace its paths and input pins, and add existing gateway names, endpoints, and listener ports to the protected lists. Protected ports reject every hostname representation; IP literals also use canonical address comparison, including expanded IPv6 and IPv4-mapped loopback. An unfilled example can generate a local plan, but execution rejects its missing pins.

After each runtime has passed its confinement and lifecycle controls, freeze its artifact and qualification hashes in the configuration. Use only dedicated benchmark gateways, exclude every other lifecycle writer for the entire run, and then set `exclusive_gateway_writers` to `true`. This is an operator attestation; the program cannot exclude other API clients. All local benchmark invocations must share `writer_lock_directory`. The runner holds a lock for each canonical gateway endpoint before making any CLI call, so cooperating instances cannot run against the same gateway concurrently. Keep the lock files in place after a run.

Use `run` with a new output directory for execution. It creates unique labelled sandboxes and checks the current name, object ID, and run label immediately before exec, stop, start, and delete. These checks reject an observed replacement. OpenShell v0.1.3 still sends name-based commands: another writer could replace an object after the check and cause the command to affect that replacement. The exclusive-writer requirement applies to every name-based command, including cleanup. An upstream mutation API with an expected immutable object ID would be needed for atomic rejection of a replacement. Protected gateway names, endpoints, and ports are rejected before any CLI invocation.

The benchmark program interleaves target order using a recorded random seed. It retains warmups, every command's exact arguments and raw output, operation errors, and complete per-cycle timings. Summaries exclude warmups and failed cycles and report median, nearest-rank p95, and median absolute deviation. Create/start/stop CLI timings include the release's built-in state wait; separately reported verified-state timings include a confirming get. Ownership checks before operations are retained as raw commands and excluded from operation timings. Delete can return before cleanup, so a separate metric includes paginated list calls until the object disappears. Gateway disappearance does not independently prove host-process or UID cleanup.

These are CLI and gateway lifecycle measurements. They include host scheduling and runtime behavior, and do not isolate guest-kernel overhead. The program reports no speedup ratio and collects no memory or process-CPU metric. Record hardware, power state, image preparation, runtime resource settings, and competing work with each run. CPU workloads need matching source and separately recorded toolchain/binary hashes; whole-runtime memory needs ownership-verified process accounting plus a separate system-memory measurement.

## Standalone benchmarks

The original fixed-workload diagnostics remain runnable independently of the privileged service. They verify signatures and synthetic denial controls before recording timing samples:

```fish
fish build.fish
set -lx UV_CACHE_DIR /private/tmp/uv-appsandbox
uv run --offline --no-project python3 driver.py \
    --output results/native-benchmark.json --repetitions 30
```

Run these from an ordinary terminal that permits App Sandbox initialization. An agent's enclosing sandbox can cause the main app to abort before `main`. The standalone diagnostic intentionally measures one app identity under the current user, including shared-container behavior and access through deliberately passed descriptors. It exercises fixed synthetic workloads and does not establish isolation for arbitrary commands or the dedicated-account runtime.

To compare an arithmetic workload with an existing OpenShell MicroVM, select its gateway using the normal CLI configuration. The sandbox must already provide `cc`, `sha256sum`, and a writable workspace:

```fish
fish build-cpu.fish
uv run --offline --no-project python3 compare_vm.py \
    --openshell (command -v openshell) \
    --sandbox benchmark-vm --remote-workdir /sandbox \
    --output results/cpu-comparison.json --repetitions 20
```

The comparison creates a unique remote directory, uploads and hashes the C source, compiles it with `-O2`, and checks its result. A completed run removes only those fixtures and the empty directory. An interruption can require inspecting and cleaning the recorded fixture path.

Internal arithmetic timings include compiler, power-state, and scheduling differences. Parent-observed MicroVM timings also include the CLI, gateway, and exec relay, while local paths launch directly. Neither ratio isolates virtualization overhead or measures a completed App Sandbox driver's speedup. Record compiler versions, host power mode, and background load with results. Startup, memory use, resource density, and the complete OpenShell lifecycle need matched runtime benchmarks after native confirmation passes.
