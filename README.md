<!-- rumdl-disable MD013 -->

# OpenShell App Sandbox driver for macOS

An out-of-tree [OpenShell](https://github.com/NVIDIA/OpenShell) compute driver that runs native macOS workloads in App Sandbox. Each sandbox runs under its own dedicated macOS account. You use it through the stock `openshell` CLI and `openshell-gateway`, built from the OpenShell commit in `UPSTREAM_REVISION`.

There's no VM and no Linux guest. Workloads are Mach-O processes on the host's Darwin kernel, so they can use Darwin APIs and Apple toolchains. App Sandbox shares that kernel and the platform services with the host, so it isn't a VM's kernel boundary.

> **Alpha.** Expect breaking changes. It needs a patched OpenShell CLI and gateway built from source (see [patches](patches/OpenShell/README.md)), a root helper and Full Disk Access. Only one macOS build has run the lifecycle live, and nothing has had an independent security review. Read [Before you rely on this](docs/security-model.md#before-you-rely-on-this) and [validation](docs/parity.md#validation) before you evaluate it.

## How it works

| Component | Runs as | What it does |
|---|---|---|
| Driver, `openshell-driver-appsandbox` | You, the operator, from a LaunchAgent | Serves the gateway over a private Unix socket. |
| Helper, `appsandbox-helper` | Root, as a LaunchDaemon | Creates a hidden account `_osasbNNNNN` with a UID in 62000..62999 for each sandbox, and starts the supervisor under it. |
| Supervisor, `appsandbox-supervisor` | The sandbox account | OpenShell's pinned supervisor with the tracked native listener patch, plus the App Sandbox isolation backend it drives over OpenShell's isolation backend protocol. Both run in this one process: the backend listens on a private TLS socket in the account's runtime directory, and the supervisor reaches it as a registered backend named `macos-appsandbox`. |
| Runner, `AppSandboxRunner.app` | The sandbox account, in App Sandbox | Starts every workload command. It's a signed App Sandbox app. |

## App Sandbox and Seatbelt

Seatbelt is macOS's underlying sandbox enforcement mechanism. App Sandbox configures that mechanism through a signed executable's entitlements and Apple's base `application.sb` profile. A direct Seatbelt launcher instead supplies a custom Sandbox Profile Language (SBPL) policy, for example through `sandbox-exec` or the `sandbox_init` family. Apple confirms that [App Sandbox uses the same underlying implementation](https://developer.apple.com/forums/thread/777509).

This driver already uses Seatbelt through App Sandbox. It also embeds custom SBPL in the private `com.apple.security.temporary-exception.sbpl` entitlement: see the [runner entitlements](strict-runner-entitlements.plist) and [per-generation policy compiler](src/profile.rs). Its account isolation, launch checks, proxy and cleanup are additional driver features.

| Area | This App Sandbox driver | Rootless Seatbelt native subset |
|---|---|---|
| Workload launch | A signed app bundle with per-generation entitlements. | A CLI launcher that applies a standalone SBPL profile before running workload code. |
| Policy baseline | Apple's `application.sb`, with this driver's custom rules. | A separately maintained deny-by-default profile with explicit grants. |
| Unix identity | A dedicated account per sandbox, adding filesystem permission separation. | The operator's UID, with sandbox rules enforcing workload restrictions. |
| Installation | A root helper, account provisioning and Full Disk Access for account deletion. | Confinement can run without root, account provisioning or a Full Disk Access grant. |
| Stop and delete | Whole-UID cleanup with verification that no processes remain. | Not provided; command exit does not prove descendants exited. Whole-UID cleanup cannot target the operator. |
| Account lifetime | At most 1,000 sandboxes per installation. | No dedicated-account allocation or corresponding lifetime limit. |

Both approaches run native processes on the host kernel and share its network stack. A standalone profile could be narrower or broader than this driver's policy; the rules and launch hygiene determine that. Dedicated accounts add a separate layer of protection and simplify cleanup, while the root helper adds privileged code to trust.

Apple documents [App Sandbox](https://developer.apple.com/documentation/security/app-sandbox), but deprecates `sandbox-exec` and `sandbox_init`; [custom SBPL is not a supported third-party API](https://developer.apple.com/forums/thread/777509). This driver's private SBPL entitlement also depends on implementation details, so App Sandbox does not remove its compatibility risk. Both designs need validation on each admitted macOS build. Developer ID signing and notarization of this driver's private entitlement remain [unvalidated](docs/development.md#releases).

### Rootless Seatbelt native subset

The sibling [openshell-driver-seatbelt](https://github.com/NVIDIA-dev/openshell-driver-seatbelt) repository provides a rootless native subset for standalone offline commands, private workspaces, explicit read-only grants and environment settings, inherited per-process CPU/file limits, and live qualification. Its [parity matrix](https://github.com/NVIDIA-dev/openshell-driver-seatbelt/blob/main/docs/parity.md) compares it with a pinned microVM reference. OpenShell gateway integration, verified detached-descendant cleanup, mediated networking and remote terminal/file workflows remain disabled. This repository retains the dedicated-account model.

The native suite checks offline confinement, child inheritance, descriptor cleanup and Mach entry points. Future gateway integration still needs complete launch evidence, protection of supervisor credentials and verified detached-descendant cleanup, using OpenShell's actual driver and isolation interfaces. Networking needs a separate design: this driver's authenticated proxy relies on dedicated UIDs and root-owned port reservations, which a driver sharing the operator UID cannot assume. Expose only capabilities that the backend has demonstrated, and keep this repository's [alpha limitations](docs/security-model.md#before-you-rely-on-this) in mind when comparing them.

### Where should it live?

The native subset lives in the separate sibling repository `openshell-driver-seatbelt`, with its own binary and validation. Its future backend registration, installation, state directories and capability declarations should also remain separate. This repository's lifecycle and launch evidence depend on a privileged helper, dedicated accounts and signed app bundles. A rootless driver needs a different launcher, credential boundary and cleanup strategy; keeping those implementations separate makes their guarantees and release requirements easier to review.

Share OpenShell's protocol contracts and move generic fixes upstream. Extract a small shared Rust crate only after both drivers demonstrate code with the same semantics; keep policy compilation, launch evidence, identity checks, network attribution and cleanup specific to each backend. Coordinate compatible OpenShell revisions while the tracked upstream patches remain necessary. Driver selection should be explicit, with no automatic switch to the rootless driver when App Sandbox setup or qualification fails.

## Status and support

| Area | Support |
|---|---|
| macOS | 26 on Apple silicon. Any macOS 26 build that passes [host qualification](docs/operations.md#host-qualification) is admitted, but only 26.7.1 (25G241) has run the lifecycle live with the pinned gateway. macOS 14 and 15 aren't admitted until they pass the lifecycle on a Mac with SIP on; see [CI](docs/development.md#ci). Intel Macs aren't supported. |
| Network | Explicit policy-enforcing HTTP(S)/CONNECT proxy, provider rewriting and admitted service forwarding; direct TCP/UDP/DNS remain denied. See [scope and validation](docs/parity.md). |
| Filesystem | Root-signed per-generation policies and explicit host path mappings; see [request admission](docs/request-profile.md). |
| Terminal | Main and exec PTYs, raw mode, job control and resize; TIOCSTI input injection remains denied. |
| Files and environment | Upload/download, container-rooted SFTP, and create-time environment variables; see [driver parity](docs/parity.md). |
| Workloads | No setuid programs. Generated binaries and scripts inherit App Sandbox; existing quarantine is preserved. The Command Line Tools are on `PATH`; see [running workloads](docs/workloads.md). |
| Fleet | An MDM can grant Full Disk Access with the profile each release attaches; see [Full Disk Access](docs/install.md#full-disk-access). |
| Accounts | At most 1,000 sandboxes over the life of an installation; see the [account lifetime limit](docs/operations.md#account-lifetime-limit). |

## Quick start

### Prerequisites

- An Apple silicon Mac on macOS 26 with SIP on and a sealed system volume.
- An administrator with `sudo` who can grant the helper [Full Disk Access](docs/install.md#full-disk-access) in System Settings, or an MDM privacy profile that grants it. Without it, no sandbox account can be deleted.
- Command Line Tools (`xcode-select --install`), uv, and Z3 for building the gateway (`brew install z3`).
- Rust 1.95.0 through rustup, as pinned in `rust-toolchain.toml`: `rustup toolchain install 1.95.0`. The build scripts never install a toolchain.
- A Git clone of OpenShell that contains the commit in `UPSTREAM_REVISION`.
- The `openshell` and `openshell-gateway` binaries built from the pinned commit and tracked patches, as in step 1, even when you install this driver from a release. No OpenShell release has the isolation backend protocol yet.
- The Directory Services names `_osasb*` and UIDs and GIDs 62000..62999, reserved for the helper. No administrator, MDM or other root program may change them while the helper or its leases exist. A collision fails without repair.

Qualification checks SIP, the sealed volume and Full Disk Access. Run every step as the operator from a checkout of this repository, unless it uses `sudo`.

### 1. Get an installation candidate

From source:

```bash
git clone https://github.com/NVIDIA/OpenShell ../OpenShell
./scripts/build-driver.sh --local-repo ../OpenShell --target-dir "$PWD/target" --release
./build-runner.sh --runtime-dir "$PWD/target/release" --output-dir "$PWD/build/candidate"
```

`build-runner.sh` prints the candidate's manifest SHA-256. Keep it for step 3.

From a release, download with `gh` or `curl`, because a browser quarantines the files. Then check the checksum and where the files came from:

```bash
gh release download v0.1.0 --repo NVIDIA-dev/openshell-driver-appsandbox
shasum -a 256 -c openshell-driver-appsandbox-v0.1.0-macos-arm64.tar.gz.sha256
gh attestation verify openshell-driver-appsandbox-v0.1.0-macos-arm64.tar.gz --repo NVIDIA-dev/openshell-driver-appsandbox
gh attestation verify helper-admin.sh --repo NVIDIA-dev/openshell-driver-appsandbox
tar -xzf openshell-driver-appsandbox-v0.1.0-macos-arm64.tar.gz
```

The extracted directory is the candidate. The release notes list its manifest SHA-256 and the `helper-admin.sh` SHA-256. Check out this repository at the same tag for the scripts and `deploy/` templates. [Installation details](docs/install.md#get-a-candidate) explains what the build and the checks do.

Either way, build the OpenShell CLI and gateway from the commit in `UPSTREAM_REVISION`. No OpenShell release has the isolation backend protocol yet, and the rolling `dev` build follows OpenShell's `main`, so neither matches the pinned commit. The release archive doesn't include them.

```bash
git clone https://github.com/NVIDIA/OpenShell ../OpenShell  # if you haven't already
./scripts/prepare-upstream.sh --local-repo ../OpenShell
Z3_SYS_Z3_HEADER="$(brew --prefix z3)/include/z3.h" Z3_LIBRARY_PATH_OVERRIDE="$(brew --prefix z3)/lib" \
    cargo +1.95.0 build --release --locked --manifest-path .upstream/OpenShell-native/Cargo.toml \
    --target-dir "$PWD/target/openshell" -p openshell-cli -p openshell-gateway
export PATH="$PWD/target/openshell/release:$PATH"
```

`prepare-upstream.sh` extracts the pinned commit into `.upstream/OpenShell` and checks its digest, or verifies the snapshot `build-driver.sh` already made. It also derives `.upstream/OpenShell-native` with the tracked patches; build the gateway and CLI from that tree. The gateway links Homebrew's `libz3`, so keep Z3 installed while it runs.

### 2. Prepare the operator configuration

```bash
./scripts/setup-operator.sh prepare
```

This creates the gateway TLS, the helper's client certificate, the gateway configuration and the LaunchAgent definitions under `~/Library/Application Support/OpenShellAppSandbox`. It registers the gateway `appsandbox` at `https://localhost:18780` with the CLI, then prints the step 3 commands with your paths filled in. See [installation details](docs/install.md#prepare) for its options.

### 3. Install the root helper

The administrator runs a root-owned copy of `scripts/helper-admin.sh` from a root-owned directory. Compare its SHA-256 with the release notes, or, for a source build, with the hash of the copy you reviewed.

```bash
stage=/private/var/root/openshell-appsandbox
sudo /usr/bin/install -d -o root -g wheel -m 0700 "$stage"
sudo /usr/bin/install -o root -g wheel -m 0500 scripts/helper-admin.sh "$stage/"
echo "HELPER_ADMIN_SHA256  $stage/helper-admin.sh" | sudo /usr/bin/shasum -a 256 -c
sudo /bin/sh "$stage/helper-admin.sh" install \
    --artifacts-dir CANDIDATE_DIR \
    --expected-manifest-sha256 MANIFEST_SHA256 \
    --credentials-dir "$HOME/Library/Application Support/OpenShellAppSandbox/helper-credentials" \
    --operator-uid "$(id -u)" \
    --gateway-endpoint https://localhost:18780 \
    --bootstrap
```

`install` verifies the candidate before it writes anything, and `--bootstrap` starts the LaunchDaemon.

Then grant Full Disk Access. In System Settings > Privacy & Security > Full Disk Access, add `/Library/PrivilegedHelperTools/com.nvidia.openshell.appsandbox/appsandbox-helper` and turn it on. Press Cmd-Shift-G in the file dialog to type the path. The grant names this exact build, so you grant it again after every [upgrade](docs/operations.md#upgrade).

### 4. Qualify the host and start the services

```bash
./scripts/setup-operator.sh start
```

This runs `appsandbox-helper qualify`, then loads the driver and gateway LaunchAgents. If qualification fails, it names the failed stage. Fix it and run `start` again.

### 5. Create a sandbox

```bash
openshell --gateway appsandbox sandbox create --name demo \
    --from appsandbox:offline --policy deploy/native-policy.yaml \
    --detach --no-tty --no-auto-providers \
    -- /bin/sleep 3600
openshell --gateway appsandbox sandbox exec demo --no-tty --no-login-shell -- /usr/bin/id
```

`id` reports a UID in 62000..62999. `sandbox stop`, `start` and `delete` work as usual.

Labels are optional. The `required_labels` table in `gateway.toml` admits external resources, such as the volumes that the Docker and Podman drivers attach, not sandboxes, and this driver attaches none. Keep it equal to the driver's `--resource-admission-config`, because the gateway refuses a driver whose admission policy differs.

## Documentation

- [Installation details](docs/install.md): what each quick start step does and checks.
- [Admitted request profile](docs/request-profile.md): the one request shape the driver accepts.
- [Running workloads](docs/workloads.md): files, toolchains, ports and other differences from a Linux sandbox.
- [Operations](docs/operations.md): logs, host qualification, restarts, policy revisions, upgrade, uninstall, the account limit and performance.
- [Security model](docs/security-model.md): who controls what, what each launch checks, and the accepted limitations.
- [Development](docs/development.md): tests, CI, admitting a macOS major, and releases.

Report vulnerabilities as described in [SECURITY.md](SECURITY.md), not in public issues. See [CONTRIBUTING.md](CONTRIBUTING.md) for commit and sign-off rules. Licensed under [Apache-2.0](LICENSE).
