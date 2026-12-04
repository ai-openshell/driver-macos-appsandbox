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

`install.sh` installs the newest [published macOS release](https://github.com/ai-openshell/driver-macos-appsandbox/releases) on a Mac that doesn't have the driver yet. The release includes the matching OpenShell CLI and gateway, so you don't build OpenShell or apply patches. You need an Apple silicon Mac with SIP fully enabled, and an administrator who can use `sudo` and grant Full Disk Access; see the [prerequisites](docs/install.md#prerequisites).

Run it in Terminal as the operator, not as root:

```bash
curl -fsSLO https://raw.githubusercontent.com/ai-openshell/driver-macos-appsandbox/v1alpha1/scripts/install.sh
bash install.sh
```

The [script](scripts/install.sh) downloads the release into `~/Applications/OpenShellAppSandbox` and prepares your operator configuration. It asks for your administrator password to install the root helper, waits while you grant the helper [Full Disk Access](docs/install.md#full-disk-access), then qualifies the host and starts the services. Run `bash install.sh --dry-run` first to see every command it would run.

**With an agent:** point your agent to [AGENTS.md](AGENTS.md) and the [OpenShell App Sandbox Agent Skill](.agents/skills/openshell-appsandbox/SKILL.md). Ask it to install or upgrade this Mac, qualify the host and run a sandbox lifecycle check. It uses the same script, and you still enter the administrator password and grant Full Disk Access yourself.

Already installed? Follow [Upgrade](docs/operations.md#upgrade), which keeps your configuration and credentials. To run each step by hand or verify the download first, see [Installation details](docs/install.md).

### Create a sandbox

The installer ends by printing an `export PATH=...` line for this release's CLI. Run it, then:

```bash
policy="$HOME/Library/Application Support/OpenShellAppSandbox/native-policy.yaml"
openshell --gateway appsandbox sandbox create --name demo \
    --from appsandbox:offline --policy "$policy" \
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
- [Installation details](docs/install.md): prerequisites, what the installer does, and the same steps by hand.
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
