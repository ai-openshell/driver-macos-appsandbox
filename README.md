<!-- rumdl-disable MD013 -->

# OpenShell App Sandbox driver for macOS

An out-of-tree [OpenShell](https://github.com/NVIDIA/OpenShell) compute driver that runs native macOS workloads in App Sandbox. Each sandbox runs under its own dedicated macOS account. Use it through the matched `openshell` CLI and `openshell-gateway` included in the release.

There's no VM and no Linux guest. Workloads are Mach-O processes on the host's Darwin kernel, so they can use Darwin APIs and Apple toolchains. App Sandbox shares that kernel and the platform services with the host, so it isn't a VM's kernel boundary.

> **Alpha.** Expect breaking changes. It uses a root helper and Full Disk Access. Keep its bundled OpenShell CLI and gateway together; rolling OpenShell builds are not interchangeable. Installed coverage is one physical Mac across the recorded OS builds, and nothing has had an independent product security review. Read [Before you rely on this](docs/security-model.md#before-you-rely-on-this) and [validation](docs/parity.md#validation) before you evaluate it.

Each create permanently consumes one of 1,000 dedicated account IDs, including
test runs and launches that fail after admission. Delete does not replenish
them. Read the [account capacity and reset limits](docs/operations.md#account-lifetime-limit)
before repeated evaluation. The [release readiness record](docs/release-readiness.md)
separates published-binary results from source-only changes and remaining limits.
Codex compatibility is version-specific; see [Codex with OpenAI](docs/workloads.md#codex-with-openai).
Alpha12 is the published and installed release. It removes supervisor file
reads from workload permissions while retaining admission of Alpha8 policies,
and verifies the booted root snapshot during update staging. Its exact artifact
identities and installed coverage are in [validation](docs/parity.md#published-alpha12).
Source builds and review artifacts are described in [Development](docs/development.md).
The [roadmap](docs/roadmap.md) records the remaining work.

## Quick start

Install the [prebuilt macOS release](https://github.com/ai-openshell/driver-macos-appsandbox/releases/tag/v0.1.0-alpha.12). It includes the matching OpenShell CLI and gateway, driver, helper, app bundles and Z3. You do not need to build OpenShell or apply patches.

For an agent-assisted installation, point your agent to [AGENTS.md](AGENTS.md) and the [OpenShell App Sandbox Agent Skill](.agents/skills/openshell-appsandbox/SKILL.md). Ask it to download and verify the release, install or upgrade this Mac, qualify the host and run a sandbox lifecycle check. You handle administrator authentication and the Full Disk Access grant locally.

Already installed? Follow [Upgrade](docs/operations.md#upgrade) to preserve your configuration and credentials. The steps below are for a new installation.

### Prerequisites

- An Apple silicon Mac with full SIP and Authenticated Root enabled, and a sealed read-only APFS root snapshot. The release manifest records the binaries’ minimum macOS requirement; host qualification checks whether this Mac can run the sandbox.
- An administrator with `sudo` who can grant the helper [Full Disk Access](docs/install.md#full-disk-access) in System Settings, or an MDM privacy profile that grants it. Without it, no sandbox account can be deleted.
- The GitHub CLI (`gh`), authenticated for this repository, to download and verify the release assets.
- The complete release bundle from step 1. It includes the matching OpenShell CLI, gateway and Z3 library; Rust, uv, Homebrew and a source checkout are not required.
- The Directory Services names `_osasb*` and UIDs and GIDs 62000..62999, reserved for the helper. No administrator, MDM or other root program may change them while the helper or its leases exist. A collision fails without repair.

Qualification checks full SIP, Authenticated Root, the mounted root snapshot and Full Disk Access. Run each step as the operator from the extracted release directory, unless it uses `sudo`. Keep that directory at a stable path while the gateway runs.

### 1. Download the complete release

Download with `gh` or `curl`, because a browser quarantines the files. Verify the archive checksum and build provenance before extracting it:

```bash
release=v0.1.0-alpha.12
release_name="openshell-driver-appsandbox-$release-macos-arm64"
release_dir="$HOME/Applications/OpenShellAppSandbox/$release"
mkdir -p "$release_dir"
cd "$release_dir"
gh release download "$release" --repo ai-openshell/driver-macos-appsandbox \
  --pattern '*.tar.gz' --pattern '*.tar.gz.sha256' \
  --pattern '*.manifest-sha256' --pattern 'helper-admin.sh*'
shasum -a 256 -c "$release_name.tar.gz.sha256"
gh attestation verify "$release_name.tar.gz" \
  --repo ai-openshell/driver-macos-appsandbox \
  --source-ref "refs/tags/$release" \
  --signer-workflow ai-openshell/driver-macos-appsandbox/.github/workflows/release.yml
gh attestation verify helper-admin.sh --repo ai-openshell/driver-macos-appsandbox \
  --source-ref "refs/tags/$release" \
  --signer-workflow ai-openshell/driver-macos-appsandbox/.github/workflows/release.yml
tar -xzf "$release_name.tar.gz"
cd "$release_name"
shasum -a 256 -c release-files-sha256.txt
export PATH="$PWD/bin:$PATH"
```

The bundle contains `bin/openshell`, `bin/openshell-gateway`, their Z3 library, setup scripts, deploy templates, the Agent Skill and the installed e2e checks. `source-manifest.json` records the minimum macOS deployment target measured from the compiled binaries. `installation/` contains the signed helper, driver, supervisor and runner. The release notes list the installation manifest SHA-256 and helper-admin SHA-256 for step 3. The binaries are ad hoc signed and are not notarized.

`source-manifest.json` identifies the driver commit, the pinned OpenShell source and every tracked patch. The [Alpha8 compatibility patches](https://github.com/ai-openshell/driver-macos-appsandbox/blob/v0.1.0-alpha.8/patches/OpenShell/README.md) contain all patches used by this driver. Alpha8's complete compatible OpenShell source is [a5809e00](https://github.com/NVIDIA/OpenShell/commit/a5809e004891d5dc2ef09d5d43e1dfcb0725adf9). Alpha12 selects [02c286ce](https://github.com/NVIDIA/OpenShell/commit/02c286ce55240a35b4f0ba389d8461abb3655ee6), whose selected binary source is identical and whose audit policy explicitly records the unmaintained-chrono exception. The [development patch inventory](https://github.com/ai-openshell/driver-macos-appsandbox/blob/v1alpha1/patches/OpenShell/README.md) describes the current source and upstream adoption work. Use this release's matched tools for installation. For optional source builds, see [Build from Source](docs/development.md#build-from-source).

### 2. Prepare the operator configuration

```bash
./scripts/setup-operator.sh prepare \
  --cli-bin "$PWD/bin/openshell" --gateway-bin "$PWD/bin/openshell-gateway"
```

This creates the gateway TLS, the helper's client certificate, the gateway configuration and the LaunchAgent definitions under `~/Library/Application Support/OpenShellAppSandbox`. It registers the gateway `appsandbox` at `https://localhost:18780` with the CLI, then prints the step 3 commands with your paths filled in. See [installation details](docs/install.md#prepare) for its options.

### 3. Install the root helper

The administrator runs a root-owned copy of `scripts/helper-admin.sh` from a root-owned directory. Compare its SHA-256 with the release notes, or, for a source build, with the hash of the copy you reviewed.

```bash
helper_admin_sha256=$(cat ../helper-admin.sh.sha256)
manifest_sha256=$(cat "../$release_name.manifest-sha256")
stage=/private/var/root/openshell-appsandbox
sudo /usr/bin/install -d -o root -g wheel -m 0700 "$stage"
sudo /usr/bin/install -o root -g wheel -m 0500 scripts/helper-admin.sh "$stage/"
printf '%s  %s\n' "$helper_admin_sha256" "$stage/helper-admin.sh" | sudo /usr/bin/shasum -a 256 -c
sudo /bin/sh "$stage/helper-admin.sh" install \
    --artifacts-dir "$PWD/installation" \
    --expected-manifest-sha256 "$manifest_sha256" \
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

`id` reports a UID in 62000..62999. Try the lifecycle and remove the example when finished:

```bash
openshell --gateway appsandbox sandbox stop demo
openshell --gateway appsandbox sandbox start demo
openshell --gateway appsandbox sandbox exec demo --no-tty --no-login-shell -- /usr/bin/id
openshell --gateway appsandbox sandbox delete demo
```

Labels are optional. The `required_labels` table in `gateway.toml` admits external resources, such as the volumes that the Docker and Podman drivers attach, not sandboxes, and this example attaches none. Keep it equal to the driver's `--resource-admission-config`, because the gateway refuses a driver whose admission policy differs.

## How it works

For a retained interactive coding agent, follow the [Pi example](examples/pi/README.md).
Its provider supplies one explicit REST method/path rule to the effective policy.
The [native C example](examples/native/README.md) shows compilation and execution
with the installed Command Line Tools.
The [MCP example](examples/mcp/README.md) uses system curl to demonstrate one
allowed and one denied tool call through the mediated proxy.

| Component | Runs as | What it does |
|---|---|---|
| Driver, `openshell-driver-appsandbox` | You, the operator, from a LaunchAgent | Serves the gateway over a private Unix socket. |
| Helper, `appsandbox-helper` | Root, as a LaunchDaemon | Creates a hidden account `_osasbNNNNN` with a UID in 62000..62999 for each sandbox, and starts the supervisor under it. |
| Supervisor, `appsandbox-supervisor` | The sandbox account | OpenShell's pinned supervisor with the tracked native listener patch, plus the App Sandbox isolation backend it drives over OpenShell's isolation backend protocol. Both run in this one process: the backend listens on a private TLS socket in the account's runtime directory, and the supervisor reaches it as a registered backend named `macos-appsandbox`. |
| Runner, `AppSandboxRunner.app` | The sandbox account, in App Sandbox | Starts every workload command. It's a signed App Sandbox app. |

## App Sandbox and Seatbelt

Seatbelt is macOS's underlying sandbox enforcement mechanism. App Sandbox configures that mechanism through a signed executable's entitlements and Apple's base `application.sb` profile. A direct Seatbelt launcher instead supplies a custom Sandbox Profile Language (SBPL) policy, for example through `sandbox-exec` or the `sandbox_init` family. Apple confirms that [App Sandbox uses the same underlying implementation](https://developer.apple.com/forums/thread/777509).

This driver already uses Seatbelt through App Sandbox. It also embeds custom SBPL in the private `com.apple.security.temporary-exception.sbpl` entitlement: see the [Alpha12 runner entitlements](https://github.com/ai-openshell/driver-macos-appsandbox/blob/v0.1.0-alpha.12/strict-runner-entitlements.plist) and [Alpha12 policy compiler](https://github.com/ai-openshell/driver-macos-appsandbox/blob/v0.1.0-alpha.12/src/profile.rs). Its account isolation, launch checks, proxy and cleanup are additional driver features.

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

The sibling [openshell-driver-seatbelt](https://github.com/NVIDIA-dev/openshell-driver-seatbelt) repository provides a rootless native subset for standalone offline commands, private workspaces, explicit read-only grants and environment settings, inherited per-process CPU/file limits, and live qualification. This comparison was checked at [8be0c3ab](https://github.com/NVIDIA-dev/openshell-driver-seatbelt/tree/8be0c3ab782ef1b96b49194cad74ad0f7c1f0c58) on November 13, 2026. Its [parity matrix](https://github.com/NVIDIA-dev/openshell-driver-seatbelt/blob/8be0c3ab782ef1b96b49194cad74ad0f7c1f0c58/docs/parity.md) compares it with a pinned microVM reference. OpenShell gateway integration, verified detached-descendant cleanup, mediated networking and remote terminal/file workflows remain disabled at that revision. This repository retains the dedicated-account model.

The native suite checks offline confinement, child inheritance, descriptor cleanup and Mach entry points. Future gateway integration still needs complete launch evidence, protection of supervisor credentials and verified detached-descendant cleanup, using OpenShell's actual driver and isolation interfaces. Networking needs a separate design: this driver's authenticated proxy relies on dedicated UIDs and root-owned port reservations, which a driver sharing the operator UID cannot assume. Expose only capabilities that the backend has demonstrated, and keep this repository's [alpha limitations](docs/security-model.md#before-you-rely-on-this) in mind when comparing them.

### Where should it live?

The native subset lives in the separate sibling repository `openshell-driver-seatbelt`, with its own binary and validation. Its future backend registration, installation, state directories and capability declarations should also remain separate. This repository's lifecycle and launch evidence depend on a privileged helper, dedicated accounts and signed app bundles. A rootless driver needs a different launcher, credential boundary and cleanup strategy; keeping those implementations separate makes their guarantees and release requirements easier to review.

Share OpenShell's protocol contracts and move generic fixes upstream. Extract a small shared Rust crate only after both drivers demonstrate code with the same semantics; keep policy compilation, launch evidence, identity checks, network attribution and cleanup specific to each backend. Coordinate compatible OpenShell revisions while the tracked upstream patches remain necessary. Driver selection should be explicit, with no automatic switch to the rootless driver when App Sandbox setup or qualification fails.

## Status and support

| Area | Support |
|---|---|
| macOS | Apple silicon Macs that meet the bundle's compiled minimum and pass [host qualification](docs/operations.md#host-qualification). There is no macOS-major allowlist. Alpha12 passed installed acceptance on 26.7.2 (25G332) without rebooting; historical Alpha8 results cover that build and Alpha7/Alpha5 cover 26.7.1 (25G241) on the same physical Mac. Other versions can attempt qualification. Intel Macs are not supported. |
| Network | Explicit policy-enforcing HTTP(S)/CONNECT proxy, provider rewriting and admitted service forwarding; direct TCP/UDP/DNS remain denied. See [scope and validation](docs/parity.md). |
| Filesystem | Root-signed per-generation policies and explicit host path mappings; see [request admission](docs/request-profile.md). |
| Terminal | Main and exec PTYs, raw mode, job control and resize; TIOCSTI input injection remains denied. |
| Files and environment | Upload/download, container-rooted SFTP, and create-time environment variables; see [driver parity](docs/parity.md). |
| Workloads | No setuid programs. Generated binaries and scripts inherit App Sandbox; existing quarantine is preserved. The Command Line Tools are on `PATH`; see [running workloads](docs/workloads.md). |
| Fleet | An MDM can grant Full Disk Access with the profile each release attaches; see [Full Disk Access](docs/install.md#full-disk-access). |
| Accounts | At most 1,000 sandboxes over the life of an installation; see the [account lifetime limit](docs/operations.md#account-lifetime-limit). |

## Documentation

- [Roadmap](docs/roadmap.md): released work, the next prerelease and deferred scope.
- [Release readiness](docs/release-readiness.md): exact Alpha12 installed evidence and historical release scope.
- [Installation details](docs/install.md): what each quick start step does and checks.
- [Admitted request profile](docs/request-profile.md): the one request shape the driver accepts.
- [Running workloads](docs/workloads.md): files, toolchains, ports and other differences from a Linux sandbox.
- [Operations](docs/operations.md): logs, host qualification, restarts, policy revisions, upgrade, uninstall, the account limit and performance.
- [Security model](docs/security-model.md): who controls what, what each launch checks, and the accepted limitations.
- [Development](docs/development.md): tests, CI, macOS compatibility, and releases.

Report vulnerabilities as described in [SECURITY.md](SECURITY.md), not in public issues. See [CONTRIBUTING.md](CONTRIBUTING.md) for commit and sign-off rules. Licensed under [Apache-2.0](LICENSE).
