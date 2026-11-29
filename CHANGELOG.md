<!-- rumdl-disable MD013 -->

# Changelog

This file records changes for each release. Release tags are `v<version>`, matching `version` in `Cargo.toml`. `UPSTREAM_REVISION` records the pristine OpenShell base; each bundle's `source-manifest.json` records the exact compatible source and tracked patches. See the [roadmap](docs/roadmap.md) for priorities.

## 0.1.0-alpha.13 (2026-11-29)

- Update `url` to 2.5.9 and `form_urlencoded` to 1.2.3 in the driver and matched OpenShell build for RUSTSEC-2026-0592.
- Update `curve25519-dalek` to 5.1.0 in both lockfiles for RUSTSEC-2026-0620.
- Avoid consuming a helper scheduler slot when Inspect, Stop or Delete targets an unknown sandbox. Every provisioned UID remains single-use.
- Document how to promote an approved generated executable to a root-owned path and authorize it with an explicit proxy policy. [Networked generated tools](docs/workloads.md#networked-generated-tools)
- Add a fixed signing identifier for experimental Developer ID helper builds and a Full Disk Access profile that verifies the identifier and Apple team. Release bundles still use ad hoc signing. [Developer ID workflow](docs/development.md#releases)

## 0.1.0-alpha.12 (2026-11-17)

- Inspect the mounted APFS root snapshot through one descriptor instead of an ambiguous parent-volume `diskutil` field during update staging. Require root/snapshot/read-only flags, valid kernel sealing state and explicit authenticated-root protection; retain full SIP and FDA. The existing read-only host test passed without rebooting. Alpha11 remained unpublished after its earlier probe refused the host.
- Pin release builds to verified Z3 5.3.3 instead of floating Homebrew Z3. Alpha10 compiled successfully but its package gate rejected Homebrew 5.4.1; it remains unpublished. Keep the qualified 5.3 ABI gate.
- Add a runnable MCP example with an allowed `read_status` call, a proxy-denied `echo` call, and complete policy inspection. The recorded MCP exercise passed on the Alpha8 runtime.
- Record an explicit maintenance-only exception for unmaintained `chrono` (RUSTSEC-2026-0543) in the matched source policy. The compatible-source adjustment changes only audit policy; no dependency versions changed. Alpha9 remains unpublished after its audit refused this advisory.
- Remove the supervisor executable from runtime read prerequisites. Root-issued launch proof v2 binds its protected path; the runner checks the kernel-reported path without reading the file. Workload reads and execution of the supervisor are denied even under broad policies.
- Keep retained Alpha8 policies admissible without widening their legacy write envelope. Preserve launch authority, process identity, ancestry and self/inherit hash checks.
- Publish and install the exact tagged bundle on macOS 26.7.2 (25G332) without rebooting. Qualification, one lifecycle repetition, successful/failed-main terminal Stop/Start without replay, transfer/network parity and owned account/process cleanup passed. Retain Pi's original account, files and saved sessions without repeating a model task; keep older narrow-policy, MCP, Codex and supplemental results at their recorded scope. See [published Alpha12 validation](docs/parity.md#published-alpha12).

## 0.1.0-alpha.8 (2026-11-13)

- Add a retained interactive Pi example with an explicit REST method/path rule supplied by its provider, plus native C compilation.
- Add read-only operator status with service/tool identity and sandbox inventory. The updated helper reports recorded qualification and remaining account capacity without allocating an account or rerunning probes.
- Admit narrower filesystem read grants while retaining the writable-container launch proof and fixed runtime prerequisites; preserve dyld root-directory access and trusted-parent verification, with signed kernel coverage of inherited child execution and denied ordinary files.
- Backport OpenShell #5204's stopped-state watch revalidation and its regression tests to the matched source, retaining the existing asynchronous compatibility adaptation.
- Fix newly published DNS, extended-attribute and bundled SQLite advisories with Hickory 0.26.2, rustix 1.1.6 and SQLite 3.54.1. Retain SQLx 0.9.0 Rust source with a local SQLite binding manifest adjustment.
- Correct the published Alpha7 source references in the patch documentation.
- Publish and install the exact tagged bundle on macOS 26.7.2 (25G332). Qualification, one lifecycle repetition, successful/failed-main terminal Stop/Start, transfer/network parity and cleanup passed. The separate narrow-policy check passed on that same bundle; see [published Alpha8 validation](docs/parity.md#published-alpha8).

## 0.1.0-alpha.7 (2026-11-04)

- Backport OpenShell's terminal-workload Stop fix: Completed and failed-main workloads require confirmed compute cleanup before reporting Stopped; a fresh Start remains explicit.
- Declare helper-owned compute lifetime so a gateway restart does not request a stop/replay sweep of independently running native workloads. Keep launch-generation and credential replay checks intact.
- Add opt-in installed checks for terminal Stop/Start, gateway and driver restarts, resumable helper/reboot recovery, and host-path/service forwarding with restoration of normal configuration.
- Add actual Codex Responses streaming and tool/edit/test acceptance, temporary OpenAI providers, credential rotation/revocation checks and credential-safe receipts.
- Clarify published-release evidence, development-only features, immutable network-client requirements and macOS workload differences throughout the documentation.
- Validate the Alpha7 runtime on macOS 26.7.1 (25G241), including terminal Stop/Start, service/helper restart and actual reboot recovery, opted-in host resources, Codex 0.156.1 mock/live tool loops and cleanup. Keep exact tagged-bundle acceptance and binary-equivalence evidence with the release assets.

## 0.1.0-alpha.5 (2026-11-04)

- Reject filesystem policies without the qualified root-read and writable-workdir envelope before allocating a dedicated account, rather than letting them fail launch confirmation.
- Grow socket-owner FD inventories within a fixed maximum; full, malformed, unavailable and ambiguous inventories still refuse attribution. This supports processes above the former 16,384-descriptor scan limit.
- Add installed-release acceptance with exact binary identity checks, unique repeated lifecycles, receipts and actual account/process cleanup while retaining existing workloads.
- Extend installed parity with SCP, generated programs, optional native compilation and sampled CPU/RSS active/idle controls.
- Add an opt-in self-hosted acceptance workflow for attested published bundles, and record the macOS 15 24H232 base-profile source review.
- Qualify the exact tagged Alpha5 bundle after an Alpha4 upgrade on macOS 26.7.1 (25G241), with two lifecycle repetitions, extended parity and actual test account/process cleanup. Record the retained Completed runtime's driver-stop workaround and remaining release requirements in [release readiness](docs/release-readiness.md).

## Initial alpha implementation

The following summarizes the initial implementation carried by the alpha series.
Its validation notes retain that original scope; current coverage is in the
[parity record](docs/parity.md#validation), with priorities in the roadmap.
The pristine OpenShell base is `1d880c9acdf0bbd5b5cedeba26c9ee37bb0a5c97`,
with tracked compatibility patches. Users install the complete matched bundle;
source builds use that release's derived source.

### Added

- The `openshell-driver-appsandbox` compute driver, the root `appsandbox-helper` and `appsandbox-supervisor`, with the signed App Sandbox runner and the assurance probes. The supervisor runs OpenShell's pinned supervisor against the `macos-appsandbox` isolation backend, which it serves itself over OpenShell's `IsolationBackend` and `SandboxProtocol` services on a private TLS socket.
- Once-per-host qualification, rerun when the helper starts, when host inputs change or on `appsandbox-helper qualify`. Each launch checks a per-sandbox subset bound to the qualification record.
- Support for Apple silicon hosts that meet the bundle's compiled minimum and pass qualification, without a macOS-major allowlist. Only 26.7.1 (25G241) has run the lifecycle live. Alpha5's compiled minimum is macOS 15.0; source/host checks on macOS 14 are not binary support claims.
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
- Alpha5 and earlier matched gateways can leave a Completed sandbox's idle supervisor running when the CLI stops it. Preserving that finished workload during upgrade required the driver's exact stop RPC; see [operations](docs/operations.md#restarts-and-reboots).
- The helper needs Full Disk Access, granted by an administrator or an MDM profile, to delete sandbox accounts. Releases are ad hoc signed, so the grant names one build and must be repeated after every upgrade.
- A macOS point release that widens `application.sb` is caught by the CI review against `ci/reviewed-application-sb.txt`, not at runtime. A host that installs such a release qualifies again and runs workloads under the new base profile if the probes pass.

### Open questions

- Alpha7 installed validation covers one qualified Mac, including provider rewriting, admitted service forwarding and host mappings under explicit opt-in configuration. Long-lived provider renewal remains unqualified. Hosted nightly e2e does not run the lifecycle because hosted runners lack SIP.
- Released bundles still depend on tracked OpenShell compatibility patches, so their gateway and CLI use the exact derived source; see [compatibility patches](https://github.com/ai-openshell/driver-macos-appsandbox/blob/v1alpha1/patches/OpenShell/README.md).
- Other macOS builds still need passing installed lifecycle runs on SIP-enabled Macs. GitHub's hosted runners lack SIP, so nightly e2e only checks qualification refusal there.
- Notarization may reject the private `com.apple.security.temporary-exception.sbpl` entitlement in the [runner entitlements](https://github.com/ai-openshell/driver-macos-appsandbox/blob/v1alpha1/strict-runner-entitlements.plist), and the hardened runtime may change the native probe results. Both matter only for a Developer ID signed release.
