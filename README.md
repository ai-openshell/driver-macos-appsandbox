<!-- rumdl-disable MD013 -->

# OpenShell App Sandbox driver for macOS

An out-of-tree [OpenShell](https://github.com/ai-openshell/openshell) compute driver for
macOS command-line workloads on Apple silicon. Each sandbox runs under a
dedicated macOS account, and a signed App Sandbox runner restricts workload access.
The release includes the driver, `openshell` CLI and `openshell-gateway` as a
matched set.

## Why use native macOS sandboxing?

An agent can use the Mac's installed Command Line Tools to compile a C program
against the macOS SDK, then run the resulting Mach-O binary under the same
sandbox policy. The driver uses the running macOS installation, so there's no
guest OS to provision or boot. See the [native C example](examples/native/README.md).

| If you need | Choose |
|---|---|
| macOS command-line tools and Darwin APIs in the host environment | This App Sandbox driver |
| Linux packages, OCI images or a local environment that matches Linux CI | Docker Desktop or Podman |
| Linux workloads with a separate guest kernel per sandbox | A microVM, such as OpenShell's VM driver |
| macOS workloads with a separate guest kernel | A macOS VM |

Native workloads share the Mac's kernel and network stack. Installation requires
a root helper with Full Disk Access. Use this alpha to evaluate your own workloads
on a Mac you administer. See the [backend comparison](docs/parity.md#choosing-a-backend)
and [security model](docs/security-model.md#before-you-rely-on-this).

**Alpha.** Expect breaking changes and keep the bundled CLI and gateway together.
Installed validation covers one physical Mac. Independent security review remains
on the [roadmap](docs/roadmap.md#later-work). See [release readiness](docs/release-readiness.md).

Each admitted create permanently uses one of 1,000 account IDs, even if the
launch fails. See the [account lifetime limit](docs/operations.md#account-lifetime-limit).

## Quick start

Install the newest [published macOS release](https://github.com/ai-openshell/driver-macos-appsandbox/releases). It includes the matching OpenShell CLI and gateway, driver, helper, app bundles and Z3. You do not need to build OpenShell or apply patches.

For an agent-assisted installation, point your agent to [AGENTS.md](AGENTS.md) and the [OpenShell App Sandbox Agent Skill](.agents/skills/openshell-appsandbox/SKILL.md). Ask it to download the release, install or upgrade this Mac, qualify the host and run a sandbox lifecycle check. You handle administrator authentication and the Full Disk Access grant locally.

Already installed? Follow [Upgrade](docs/operations.md#upgrade) to preserve your configuration and credentials. The steps below are for a new installation.

### Prerequisites

- An Apple silicon Mac with full SIP and Authenticated Root enabled, and a sealed read-only APFS root snapshot. The release manifest records the binaries’ minimum macOS requirement; host qualification checks whether this Mac can run the sandbox.
- An administrator with `sudo` who can grant the helper [Full Disk Access](docs/install.md#full-disk-access) in System Settings, or an MDM privacy profile that grants it. Without it, no sandbox account can be deleted.
- The complete release bundle from step 1. It includes the matching OpenShell CLI, gateway and Z3 library; Rust, uv, Homebrew and a source checkout are not required.
- The Directory Services names `_osasb*` and UIDs and GIDs 62000..62999, reserved for the helper. No administrator, MDM or other root program may change them while the helper or its leases exist. A collision fails without repair.

Qualification checks full SIP, Authenticated Root, the mounted root snapshot and Full Disk Access. Run each step as the operator from the extracted release directory, unless it uses `sudo`. Keep that directory at a stable path while the gateway runs.

### 1. Download the complete release

Download the newest release archive with `curl`, which avoids browser quarantine and needs no GitHub account, then extract it. To install a specific version, set `release` to its tag from the [releases page](https://github.com/ai-openshell/driver-macos-appsandbox/releases) in place of the lookup.

```bash
repo=ai-openshell/driver-macos-appsandbox
release=$(curl -fsSL "https://api.github.com/repos/$repo/releases?per_page=1" |
  grep -o '"tag_name": *"[^"]*"' | head -n 1 | cut -d '"' -f 4)
: "${release:?No published App Sandbox release found}"
release_name="openshell-driver-appsandbox-$release-macos-arm64"
mkdir -p "$HOME/Applications/OpenShellAppSandbox/$release"
cd "$HOME/Applications/OpenShellAppSandbox/$release"
curl -fLO "https://github.com/$repo/releases/download/$release/$release_name.tar.gz"
tar -xzf "$release_name.tar.gz"
cd "$release_name"
export PATH="$PWD/bin:$PATH"
```

Verifying the download is optional. If you want to, run these from the extracted directory before step 2. The two checksum commands catch a damaged or incomplete download. `gh attestation verify` needs the GitHub CLI (`gh`) signed in to GitHub, and confirms that this repository's release workflow built the archive from that tag.

```bash
(cd .. && curl -fsSL "https://github.com/$repo/releases/download/$release/$release_name.tar.gz.sha256" |
  shasum -a 256 -c)
shasum -a 256 -c --quiet release-files-sha256.txt
gh attestation verify "../$release_name.tar.gz" --repo "$repo" \
  --source-ref "refs/tags/$release" \
  --signer-workflow "$repo/.github/workflows/release.yml"
```

The bundle contains `bin/openshell`, `bin/openshell-gateway`, their Z3 library, setup scripts, deploy templates, the Agent Skill and the installed e2e checks. `source-manifest.json` records the minimum macOS deployment target measured from the compiled binaries. `installation/` contains the signed helper, driver, supervisor and runner. The binaries are ad hoc signed and are not notarized.

Use this release's matched tools for installation. `source-manifest.json` records the driver commit, the compatible OpenShell commit and every patch used in the bundle. For optional source builds, see [Build from Source](docs/development.md#build-from-source).

### 2. Prepare the operator configuration

```bash
./scripts/setup-operator.sh prepare \
  --cli-bin "$PWD/bin/openshell" --gateway-bin "$PWD/bin/openshell-gateway"
```

This creates the gateway TLS, the helper's client certificate, the gateway configuration and the LaunchAgent definitions under `~/Library/Application Support/OpenShellAppSandbox`. It registers the gateway `appsandbox` at `https://localhost:18780` with the CLI, then prints a template for the step 3 commands. See [installation details](docs/install.md#prepare) for its options.

### 3. Install the root helper

The administrator runs a root-owned copy of `scripts/helper-admin.sh` from a root-owned directory. `install` requires the SHA-256 of the installation manifest, and this command computes it from the bundle you extracted.

```bash
stage=/private/var/root/openshell-appsandbox
sudo /usr/bin/install -d -o root -g wheel -m 0700 "$stage"
sudo /usr/bin/install -o root -g wheel -m 0500 scripts/helper-admin.sh "$stage/"
sudo /bin/sh "$stage/helper-admin.sh" install \
    --artifacts-dir "$PWD/installation" \
    --expected-manifest-sha256 "$(shasum -a 256 installation/artifacts-sha256.txt | cut -c 1-64)" \
    --credentials-dir "$HOME/Library/Application Support/OpenShellAppSandbox/helper-credentials" \
    --operator-uid "$(id -u)" \
    --gateway-endpoint https://localhost:18780 \
    --bootstrap
```

`install` checks every candidate file against that manifest and verifies the signatures before it writes anything, and `--bootstrap` starts the LaunchDaemon. Because the hash comes from the same download, it ties the install to that bundle and is not an independent check. To pin the install to the published build, pass the installation manifest SHA-256 from the release notes instead.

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

A separate rootless Seatbelt prototype covers standalone offline commands with
private workspaces, explicit read-only grants and per-process limits. Gateway
integration, mediated networking and verified cleanup of detached descendants
would require separate work under the operator's UID.

## Status and support

| Area | Support |
|---|---|
| macOS | Apple silicon Macs that meet the bundle's compiled minimum and pass [host qualification](docs/operations.md#host-qualification). Alpha13 passed installed acceptance on macOS 26.7.3 (25G342). See [release readiness](docs/release-readiness.md) for previously tested builds. |
| Network | Explicit policy-enforcing HTTP(S)/CONNECT proxy, provider rewriting and admitted service forwarding; direct TCP/UDP/DNS remain denied. See [scope and validation](docs/parity.md). |
| Filesystem | Root-signed per-generation policies and explicit host path mappings; see [request admission](docs/request-profile.md). |
| Terminal | Main and exec PTYs, raw mode, job control and resize; TIOCSTI input injection remains denied. |
| Files and environment | Upload/download, container-rooted SFTP, and create-time environment variables; see [driver parity](docs/parity.md). |
| Workloads | Generated binaries and scripts inherit App Sandbox, and existing quarantine is preserved. See [workload limits](docs/workloads.md), [Apple toolchains](docs/workloads.md#apple-toolchains) and version-specific [Codex compatibility](docs/workloads.md#codex-with-openai). |
| Fleet | An MDM can grant Full Disk Access with the profile each release attaches; see [Full Disk Access](docs/install.md#full-disk-access). |
| Accounts | At most 1,000 sandboxes over the life of an installation; see the [account lifetime limit](docs/operations.md#account-lifetime-limit). |

## Documentation

- [Roadmap](docs/roadmap.md): released work, the next prerelease and deferred scope.
- [Release readiness](docs/release-readiness.md) records the installed checks for each tested release.
- [Installation details](docs/install.md): what each quick start step does and checks.
- [Admitted request profile](docs/request-profile.md): the one request shape the driver accepts.
- [Running workloads](docs/workloads.md): files, toolchains, ports and other differences from a Linux sandbox.
- [Backend comparison and validation](docs/parity.md): trade-offs, supported features and tested release scope.
- [Operations](docs/operations.md): logs, host qualification, restarts, policy revisions, upgrade, uninstall, the account limit and performance.
- [Security model](docs/security-model.md): who controls what, what each launch checks, and the accepted limitations.
- [Development](docs/development.md): tests, CI, macOS compatibility, and releases.

## Community

This repository follows the governance of the [OpenShell](https://github.com/ai-openshell/openshell) project, a CNCF Sandbox project: its [GOVERNANCE.md](https://github.com/ai-openshell/openshell/blob/main/GOVERNANCE.md), its [maintainers](https://github.com/ai-openshell/openshell/blob/main/MAINTAINERS.md) and the [CNCF Code of Conduct](https://github.com/cncf/foundation/blob/main/code-of-conduct.md).

- **Questions and discussion:** [OpenShell Discussions](https://github.com/ai-openshell/openshell/discussions), or `#openshell-dev` on [CNCF Slack](https://slack.cncf.io/).
- **Driver bugs and feature requests:** [issues in this repository](https://github.com/ai-openshell/driver-macos-appsandbox/issues), using the issue templates.
- **Security vulnerabilities:** follow [SECURITY.md](SECURITY.md). Do not open a public issue.
- **Contributing:** [CONTRIBUTING.md](CONTRIBUTING.md) covers the build, the tests, the commit format and the DCO sign-off.

## License

Licensed under [Apache-2.0](LICENSE).
