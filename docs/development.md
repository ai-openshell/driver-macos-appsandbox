<!-- rumdl-disable MD013 -->

# Development

Run these commands from a driver source checkout. Binary bundles contain the
installation tools and user guides; build scripts and implementation files live
in the [source repository](https://github.com/ai-openshell/driver-macos-appsandbox).

Run the checks that need no root, installed helper or network:

```bash
./scripts/test.sh --local-repo ../OpenShell
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
```

`test.sh` runs the Rust tests, the C and Objective-C source tests, the installer tests and the Python tests. The Rust integration suite signs disposable App Sandbox bundles and exercises live kernel network/filesystem rules, generated executables and peer attribution. The Python probes exercise terminal controls and quarantine behavior without root.

Set `RUST_TEST_THREADS=1` to serialize Rust tests on a busy Mac and record that
setting with the results. CI runs the normal parallel suite on its clean host.

`prepare-upstream.sh` verifies the pristine `.upstream/OpenShell` snapshot, then applies `patches/OpenShell` to `.upstream/OpenShell-native`. Both inventories are checked; unexpected edits are never overwritten. The [patch inventory](https://github.com/ai-openshell/driver-macos-appsandbox/blob/v1alpha1/patches/OpenShell/README.md) records the upstream sources and removal condition. `patches/OpenShell/patchset.json` pins each patch and the patched tree by digest, and `tests/test_openshell_patchset.py` compares it with the files. Patching runs outside parent repository discovery so Git cannot silently skip a nested staging tree.

A `cargo` command without `--locked`, such as an editor's background check, resolves against whatever `.upstream` holds. If that snapshot belongs to an earlier `UPSTREAM_REVISION`, the command rewrites `Cargo.lock` and reports type errors in code that is correct. Restore `Cargo.lock`, run `prepare-upstream.sh` again and never commit a lockfile change you didn't make on purpose.

See [CONTRIBUTING.md](../CONTRIBUTING.md) for commit and sign-off rules.

## Installed validation

Use a complete verified bundle already installed on a qualified Mac. These
checks do not compile or install the product. Give each run a new evidence
directory outside the checkout. Preserve existing credentials, leases and user
workloads, and record the exact bundle and harness hashes with every result.

```bash
python3 scripts/accept-installed-release.py --bundle "$bundle" \
  --output-dir "$evidence/lifecycle" --repeat 1 --network --terminal
```

The acceptance harness verifies installed/running binary identity, qualifies the
host, runs unique create/exec/stop/start/exec/delete cases and extended parity,
and verifies account/process cleanup. It never restarts services. Toolchain
and sampled-budget controls require Command Line Tools. The development
`--terminal` option adds successful and failed-main Stop/Start cases; historical
Alpha5 has a known Stop-from-Completed limitation and does not pass that case.
Select toolchain, sampled-budget or other supplemental scenarios when the
change needs them. The [roadmap](roadmap.md) keeps recurring Pi acceptance,
credential-renewal qualification and additional physical Macs deferred.

`e2e-lifecycle.sh` is a smaller lifecycle check that requires an empty gateway.
`e2e-parity.py` checks terminals, environment, transfer, SFTP/SCP and restart
persistence; select `--network`, `--toolchain` and `--budgets` for their separate
scenarios. The acceptance harness already invokes parity. Each create consumes
one non-reusable UID, including failed launches; plan test and benchmark runs
within [the account limit](operations.md#account-lifetime-limit).

### Coding agents and host resources

The development `e2e-codex.py` harness runs an actual Codex CLI with a streamed
Responses tool/edit/test loop. Mock mode checks credential rewriting, rotation
and detachment; live mode uses OpenAI. See
[Codex with OpenAI](workloads.md#codex-with-openai) for the immutable tool path,
explicit fixture interface, exact-version compatibility and credential rules.
A text-only response is not a passing tool-loop result.

For host mappings and service forwarding, use:

```bash
python3 scripts/e2e-host-resources.py --bundle "$bundle" \
  --output-dir "$evidence/host-resources" --allow-host-attachments
```

This explicit opt-in requires existing sandboxes to be Stopped. It temporarily
uses separate, matching operator service definitions and a gateway configuration;
normal configuration files stay unchanged. It checks read-only and writable
sources across restart, admitted/unadmitted forwards and replacement-listener
UID refusal. It restores normal services after owned account/process cleanup
and records the original configuration hashes. If cleanup is unresolved, keep
the matching test configuration until its resources are removed; the receipt
identifies the recovery action. Production defaults remain restrictive.

### Service and reboot recovery

`e2e-recovery.py gateway` and `driver` restart the selected operator LaunchAgent.
They require existing sandboxes to be Stopped and verify that the test main
process, account and data survive. The development driver declares that the root
helper owns compute independently of the gateway. That declaration is separate
from release acceptance of the restart scenario.

`helper-prepare` and `reboot-prepare` leave one uniquely named test sandbox and a
durable checkpoint. The operator performs the printed local action, then runs
`resume --checkpoint PATH` with the same bundle and a new output directory.
Resume verifies an actual helper PID or boot-session change, requalification,
Stopped process absence, retained account/data, explicit fresh Start and cleanup.
Preparation reports `pending_local_action`; it is not a passing recovery result.
The script never restarts the root helper or reboots automatically.

`scripts/benchmark-lifecycle.py` provides comparative timing runs using
`scripts/benchmark-config.example.json`. Keep benchmark results bound to the
exact release and host; every warmup and measured create consumes a UID.

## CI

`ci.yml` runs on pushes to `main` and `v1alpha1` and on pull requests. Its `macos-15` job runs formatting, Clippy, `test.sh` and a release build with ad hoc signing. A second job checks that source files carry the SPDX license header and that a pull request doesn't remove a copyright notice.

`installed-release.yml` is a separate installed-binary acceptance workflow.
It downloads and attests a published bundle and requires that exact helper and
gateway to already be running on a SIP-enabled self-hosted Apple silicon Mac
with the label `openshell-appsandbox-qualified`. It runs installed acceptance with networking, toolchain, sampled-budget and
terminal checks. Its optional Codex mock step requires the administered tool
path and fixture-interface repository variables. The job uploads test output
and receipts; live OpenAI credentials are not required by this workflow. There is no PR trigger or automatic installation/uninstallation.
Manual dispatch requires an administered matching runner; scheduled runs stay
disabled until the repository variable
`INSTALLED_E2E_ENABLED` is `true`. Set `INSTALLED_E2E_RELEASE` to the installed
release tag when enabling the schedule. A queued or skipped job is not evidence.

The [runner investigation](ci-runners.md) records direct SIP measurements for
the available larger macOS runners and the requirements for an installed-test
host. `macos-runner-probe.yml` repeats those read-only protection facts on a
selected hosted Apple silicon label.

`macos-e2e.yml` runs nightly and on demand, on `macos-14`, `macos-15` and `macos-26`, which is allowed to fail. A green run is not lifecycle evidence: on hosted runners it only shows that the helper installs and that qualification refuses the host for lacking SIP. A red run at the qualification step with `System Integrity Protection is not fully enabled` means the workflow predates that handling; it is not a driver failure. All jobs use the same runtime admission rules as the release. Each job installs the helper with `sudo`, then checks System Integrity Protection. GitHub's hosted runners don't have it fully enabled, and qualification has no override, so there the job only checks that qualification refuses the host at that precondition. On a host with SIP on, such as a self-hosted Mac, it qualifies the host, runs the lifecycle twice and warns about creates and starts above 15 s. Last, it uninstalls and uploads the logs and the qualification record. Run the lifecycle on a physical Mac with `scripts/e2e-lifecycle.sh` until such a runner exists.

## macOS compatibility and profile review

The strict deny rules layer onto Apple's base profile, `/System/Library/Sandbox/Profiles/application.sb`. A grant that Apple adds there, that the deny rules don't cover and that the probes don't exercise, would widen every sandbox without failing qualification. At runtime a host is admitted on its probe results alone (see accepted limitation 2 in the [security model](security-model.md)), so `ci/reviewed-application-sb.txt` is how a person gets to read each new Apple profile. The e2e job runs on any profile, uploads it with the evidence, and then fails its last step if the host's major version and profile hash aren't listed. To add one, take `application.sb` from that job's evidence artifact and diff it against the reviewed profile for new grants. Then add its `major build sha256` line with a short note of what differs, keeping the file sorted. GitHub's hosted images move to new builds every few weeks, so expect this step to fail after an image update until the new profile is reviewed.

Releases have no macOS-major allowlist. A compatible Apple silicon host can attempt qualification, which requires full SIP, Authenticated Root enabled, a sealed read-only APFS root snapshot, Full Disk Access and all required sandbox probes. The [kernel mount and seal checks](security-model.md#native-assurance) query the mounted root through one descriptor. Changing the OS build or measured profile invalidates the qualification record. The release manifest records the maximum deployment target measured across the packaged Mach-O files; this compiled minimum is separate from the versions tested live. The CI runner matrix and reviewed profile list describe test coverage, not runtime admission.

## Build from Source

Release users do not need a compiler or source checkout. For development, install Command Line Tools, uv and Rust 1.95.0 through rustup. Use the official Apple silicon Z3 5.3.3 archive pinned by URL and SHA-256 in the [Release workflow](https://github.com/ai-openshell/driver-macos-appsandbox/blob/v1alpha1/.github/workflows/release.yml). Its Z3 preparation step verifies the archive and stages the dylib with an absolute install name. Set `z3` to that prepared archive directory below. Keep its headers and library together; a current Homebrew Z3 may use a newer ABI. Use a dedicated build directory with enough free space.

```bash
git clone https://github.com/ai-openshell/openshell ../OpenShell
./scripts/build-driver.sh --local-repo ../OpenShell --target-dir "$PWD/target" --release
./build-runner.sh --runtime-dir "$PWD/target/release" --output-dir "$PWD/build/candidate"
PATH="$z3/bin:$PATH" Z3_NO_PKG_CONFIG=1 \
  Z3_SYS_Z3_HEADER="$z3/include/z3.h" Z3_LIBRARY_PATH_OVERRIDE="$z3/lib" \
  cargo +1.95.0 build --release --locked --manifest-path .upstream/OpenShell-native/Cargo.toml \
  --target-dir "$PWD/target/openshell" -p openshell-cli -p openshell-gateway
```

Preparation extracts `UPSTREAM_REVISION` into `.upstream/OpenShell`, verifies its source inventory and derives `.upstream/OpenShell-native` with every tracked patch. Both the driver and OpenShell tools must use that exact derived source. The source-built gateway links the prepared Z3 library. Binary release packaging copies and relocates that library and includes the archive's license. `Z3_NO_PKG_CONFIG=1` prevents an ambient installation from taking precedence over the pinned library path.

## Releases

The current published release is `v0.1.0-alpha.12`. A tag must equal `v` plus the driver version
in Cargo.toml and Cargo.lock. The release workflow rejects a mismatched tag or
non-arm64 build host before building. See [release readiness](release-readiness.md)
for exact installed evidence and historical release scope.

Alpha12 includes the supervisor path-authentication and root-snapshot
qualification changes. Its exact tagged bundle passed verification and
installed acceptance without rebooting. Selected OpenShell binary source and
eight patches remain unchanged from Alpha8. The policy-only compatible-source
commit `02c286ce` documents the maintenance advisory below, and the release
toolchain pins Z3 5.3.3. See the [published record](parity.md#published-alpha12)
and [roadmap](roadmap.md).

A manual `Release` workflow run builds a review artifact without creating a tag or GitHub release. It builds the driver/runtime and matched OpenShell CLI/gateway from the same verified pinned-plus-patches source, checks that the published compatibility snapshot has exactly that source inventory, bundles Z3 and its license, and records the source and lockfile identities. The privileged installation manifest remains unchanged inside `installation/`; tools, libraries, setup scripts, deploy templates and licenses live beside it.

Packaging checks every Mach-O architecture, ad hoc signature and dynamic dependency, and records the bundle’s compiled minimum macOS version. It reads the actual bundled Z3 version, requires the qualified 5.3 ABI and records that version in `source-manifest.json`. The extracted archive is checked again, relocated and smoked with a system-only PATH using CLI/gateway version output, driver help and gateway certificate generation. This is packaging verification, not installed sandbox lifecycle qualification.

CI audits both the driver and matched OpenShell lockfiles with the policy from the exact compatible source commit. The configured policy includes an existing RSA advisory exception where no patched release is available and an existing unmaintained PEM dependency exception. Alpha12 adds an explicit
exception for the informational unmaintained-chrono advisory RUSTSEC-2026-0543.
The retained workspace, SQLx and Kubernetes consumers need a coordinated API
migration; no patched chrono version exists. Vulnerability checks remain enabled. Record the audit result for the exact candidate lockfiles. See the [machine ledger](https://github.com/ai-openshell/driver-macos-appsandbox/blob/v1alpha1/patches/OpenShell/upstream-status.json) for the exact scope and exceptions.

GitHub artifact attestation remains mandatory. [Private repositories require GitHub Enterprise Cloud](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations) for this feature; an entitlement failure fails the workflow. The review archive is still uploaded for inspection, but no draft release is created on an attestation failure. Do not replace provenance verification with an unannounced fallback.

A matching tag runs the same build and creates a draft prerelease with the complete tarball, checksum, installation-manifest digest, helper-admin script/digest and build-specific FDA profile. Verify the uploaded assets and attestations before publishing that draft. The release is ad hoc signed and not notarized; administrator installation, Full Disk Access and host qualification remain required.

`scripts/sign-and-notarize.sh` tests Developer ID signing on a copy of the
`build-runner.sh` installation candidate. It requires a valid Developer ID
Application identity in the keychain search list and App Store Connect notary
credentials. It signs with the hardened runtime and a secure timestamp, writes
a new installation manifest, then submits a ZIP to Apple. Bare Mach-O files
use online ticket lookup. [Apple notarization workflow](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow)

The signed helper uses `com.nvidia.openshell.appsandbox.helper`. Use its Apple
Developer Team ID to generate the [experimental MDM profile](install.md#full-disk-access).
The script covers the installation directory. The release workflow still builds
the full matched bundle with ad hoc signatures. Before adopting Developer ID
signing for a release, confirm that Apple accepts the runner's private SBPL
entitlement and run installed qualification with the hardened runtime. Check
Full Disk Access separately across an upgrade between two signed builds.
