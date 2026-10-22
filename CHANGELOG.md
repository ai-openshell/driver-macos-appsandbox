<!-- rumdl-disable MD013 -->

# Changelog

This file records notable changes for each release. Release tags are `v<version>`, matching `version` in `Cargo.toml`. `UPSTREAM_REVISION` records the OpenShell commit each release builds against.

## 0.1.0 (unreleased)

The first public release. It builds against OpenShell `1d880c9acdf0bbd5b5cedeba26c9ee37bb0a5c97` from `main`, with tracked compatibility patches. It requires the `openshell` CLI and `openshell-gateway` built from the derived source. No OpenShell release has the isolation backend protocol yet.

### Added

- The `openshell-driver-appsandbox` compute driver, the root `appsandbox-helper` and `appsandbox-supervisor`, with the signed App Sandbox runner and the assurance probes. The supervisor runs OpenShell's pinned supervisor against the `macos-appsandbox` isolation backend, which it serves itself over OpenShell's `IsolationBackend` and `SandboxProtocol` services on a private TLS socket.
- Once-per-host qualification, rerun when the helper starts, when host inputs change or on `appsandbox-helper qualify`. Each launch checks a per-sandbox subset bound to the qualification record.
- Support for macOS 26 on Apple silicon. Only 26.7.1 (25G241) has run the lifecycle live: create, exec, terminal exec, stop, start, a restart from Completed, a policy revision and its recovery, and delete. The `unqualified-macos-majors` Cargo feature also admits macOS 14 and 15, for CI qualification only.
- `scripts/helper-admin.sh` to install, upgrade and uninstall the helper LaunchDaemon, and `scripts/setup-operator.sh` with the `deploy/` templates for the gateway and driver LaunchAgents.
- Build scripts that pin Rust 1.95.0 and the verified upstream snapshot, and `scripts/test.sh` for the tests that need no root.
- A CI workflow, a nightly macOS e2e workflow on macOS 14, 15 and 26, and a tag workflow that, like OpenShell's, uploads an ad hoc signed draft release with SHA-256 checksums and build provenance attestations. `scripts/sign-and-notarize.sh` prepares a Developer ID signed, notarized candidate for later use.
- Terminal exec sessions (`exec --tty`, auto-TTY exec, `ssh -t`): the supervisor allocates a fresh pseudo-terminal, the runner checks it in a new `exec-tty` mode, and cleanup also kills the terminal's session. The signed profile permits bounded termios and foreground-group ioctls; raw mode and job control work while TIOCSTI remains denied.

- `scripts/fda-profile.sh`, which prints an MDM privacy profile that grants a candidate's helper Full Disk Access, and a release asset with that profile. An ad hoc signed build still names one code hash, so deploy the profile for each upgrade.
- Create-time workload environment with template/spec/exec precedence and restart persistence; foreground creation, main-process terminals and a scratch-shell default.
- A bundled SFTP v3 server rooted in the app container, and a signed `realpath -e` compatibility tool for stock CLI downloads. Both are included in installation manifests and signing workflows.

- Root-signed per-generation filesystem and network profiles, executable workspace support, native path mappings, service forwarding with kernel server ownership, provider snapshots and native resource watchdogs.
- Reproducible OpenShell backports for proxy listeners, typed configuration, startup failure reporting, backend filesystem prerequisites, restart policy, port admission and sampled resource contracts.
- Historical profile identities remain readable as lease recovery evidence after an upgrade. They cannot authorize a new launch; account and generation records are preserved for cleanup and requalification.

### Known limitations

- Explicit proxies rather than transparent Linux networking; shared host loopback; sampled resource budgets rather than portable aggregate hard limits. SFTP does not traverse symlinks. New parity paths require an installed-candidate lifecycle check; see [driver parity](docs/parity.md).
- At most 1,000 sandboxes per installation, because dedicated UIDs are never reused.
- The helper needs Full Disk Access, granted by an administrator or an MDM profile, to delete sandbox accounts. Releases are ad hoc signed, so the grant names one build and must be repeated after every upgrade.
- A macOS point release that widens `application.sb` is caught by the CI review against `ci/reviewed-application-sb.txt`, not at runtime. A host that installs such a release qualifies again and runs workloads under the new base profile if the probes pass.

### Open questions

- Installed acceptance (`scripts/e2e-parity.py --network`) of the current candidate, including provider rewriting and service forwarding, has not run. The hosted nightly e2e does not run the lifecycle, because hosted runners lack SIP.
- The tracked OpenShell patches are not upstream, so the gateway and CLI must be built from the derived source; see [patches](patches/OpenShell/README.md).

- macOS 14 and 15 still need a passing lifecycle run on a Mac with SIP on. GitHub's hosted runners lack SIP, so the nightly e2e only checks that qualification refuses them.
- Notarization may reject the private `com.apple.security.temporary-exception.sbpl` entitlement in `strict-runner-entitlements.plist`, and the hardened runtime may change the native probe results. Both matter only for a Developer ID signed release.
