<!-- rumdl-disable MD013 -->

# Development

Run the checks that need no root, installed helper or network:

```bash
./scripts/test.sh --local-repo ../OpenShell
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
```

`test.sh` runs the Rust tests, the C and Objective-C source tests, the installer tests and the Python tests. The Rust integration suite signs disposable App Sandbox bundles and exercises live kernel network/filesystem rules, generated executables and peer attribution. The Python probes exercise terminal controls and quarantine behavior without root.

Set `RUST_TEST_THREADS=1` to serialize Rust tests on a busy Mac and record that
setting with the results. CI runs the normal parallel suite on its clean host.

`prepare-upstream.sh` verifies the pristine `.upstream/OpenShell` snapshot, then applies `patches/OpenShell` to `.upstream/OpenShell-native`. Both inventories are checked; unexpected edits are never overwritten. The [patch inventory](../patches/OpenShell/README.md) records the upstream sources and removal condition. Patching runs outside parent repository discovery so Git cannot silently skip a nested staging tree.

`scripts/e2e-lifecycle.sh` runs create, exec, stop, start, exec and delete against an installed helper, and checks the dedicated UID and cleanup.

For a gateway with existing sandboxes, use
`python3 scripts/accept-installed-release.py --bundle /path/to/verified/bundle --output-dir NEW_DIR --network`.
It verifies the selected bundle, installed artifacts and running gateway;
qualifies the host; runs two unique lifecycle sandboxes; and runs installed
parity. It deletes only its own test resources and waits for account/process
cleanup. It never installs or restarts services. The receipt records binary,
source, host and test-script identities, including failed steps. Add
`--toolchain --budgets` to check native compilation and sampled CPU/RSS
active/idle controls; those options require Command Line Tools. Each lifecycle
repeat uses one UID; parity uses three, or four with `--network`, plus four
with `--budgets`. These UIDs are never reused.

After installing a rebuilt candidate on a qualified Mac, run `python3 scripts/e2e-parity.py --cli /path/to/pinned/openshell`. It checks create-time environment, main and exec terminals, upload/download, SFTP, restart persistence, a foreground command and a persistent default scratch shell. Add `--network` to also check allowed/denied HTTPS endpoints and direct-network refusal against the native proxy; that run creates four sandboxes. The baseline run creates three uniquely named sandboxes and requests their deletion on success or failure; each create consumes a dedicated account ID. See [driver parity](parity.md) for remaining feature gaps and qualification status.

`scripts/benchmark-lifecycle.py` compares lifecycle timings across gateways; start from `scripts/benchmark-config.example.json`. Every create in a run, warmups included, uses one of the 1,000 accounts.

See [CONTRIBUTING.md](../CONTRIBUTING.md) for commit and sign-off rules.

## CI

`ci.yml` runs on pushes to `main` and `v1alpha1` and on pull requests, on `macos-15`. It runs formatting, Clippy, `test.sh` and a release build with ad hoc signing.

`installed-release.yml` is a separate installed-binary acceptance workflow.
It downloads and attests a published bundle and requires that exact helper and
gateway to already be running on a SIP-enabled self-hosted Apple silicon Mac
with the label `openshell-appsandbox-qualified`. It runs the acceptance harness
with networking, toolchain and budget checks and uploads only test output and
the receipt. There is no PR trigger or automatic installation/uninstallation.
No such runner is currently registered. Manual dispatch is available after
one is administered; scheduled runs stay disabled until the repository variable
`INSTALLED_E2E_ENABLED` is `true`. Set `INSTALLED_E2E_RELEASE` to the installed
release tag when enabling the schedule. A queued or skipped job is not evidence.

The [runner investigation](ci-runners.md) records direct SIP measurements for
the available larger macOS runners and the requirements for an installed-test
host. `macos-runner-probe.yml` repeats those read-only protection facts on a
selected hosted Apple silicon label.

`macos-e2e.yml` runs nightly and on demand, on `macos-14`, `macos-15` and `macos-26`, which is allowed to fail. A green run is not lifecycle evidence: on hosted runners it only shows that the helper installs and that qualification refuses the host for lacking SIP. A red run at the qualification step with `System Integrity Protection is not fully enabled` means the workflow predates that handling; it is not a driver failure. All jobs use the same runtime admission rules as the release. Each job installs the helper with `sudo`, then checks System Integrity Protection. GitHub's hosted runners don't have it fully enabled, and qualification has no override, so there the job only checks that qualification refuses the host at that precondition. On a host with SIP on, such as a self-hosted Mac, it qualifies the host, runs the lifecycle twice and warns about creates and starts above 15 s. Last, it uninstalls and uploads the logs and the qualification record. Run the lifecycle on a physical Mac with `scripts/e2e-lifecycle.sh` until such a runner exists.

## macOS compatibility and profile review

The strict deny rules layer onto Apple's base profile, `/System/Library/Sandbox/Profiles/application.sb`. A grant that Apple adds there, that the deny rules don't cover and that the probes don't exercise, would widen every sandbox without failing qualification. At runtime a host is admitted on its probe results alone (see accepted limitation 2 in the [security model](security-model.md)), so `ci/reviewed-application-sb.txt` is how a person gets to read each new Apple profile. The e2e job runs on any profile, uploads it with the evidence, and then fails its last step if the host's major version and profile hash aren't listed. To add one, take `application.sb` from that job's evidence artifact and diff it against the reviewed profile for new grants. Then add its `major build sha256` line with a short note of what differs, keeping the file sorted. GitHub's hosted images move to new builds every few weeks, so expect this step to fail after an image update until the new profile is reviewed.

Releases have no macOS-major allowlist. A compatible Apple silicon host can attempt qualification, which still requires SIP, a sealed system volume, Full Disk Access and all required sandbox probes. Changing the OS build or measured profile invalidates the qualification record. The release manifest records the maximum deployment target measured across the packaged Mach-O files; this compiled minimum is separate from the versions tested live. The CI runner matrix and reviewed profile list describe test coverage, not runtime admission.

## Build from Source

Release users do not need a compiler or source checkout. For development, install Command Line Tools, uv, Z3 5.3.x (`brew install z3`) and Rust 1.95.0 through rustup. Check `z3 --version` before building the matched OpenShell tools: their committed bindings require the qualified Z3 5.3 ABI. Use a dedicated build directory with enough free space.

```bash
git clone https://github.com/NVIDIA/OpenShell ../OpenShell
./scripts/build-driver.sh --local-repo ../OpenShell --target-dir "$PWD/target" --release
./build-runner.sh --runtime-dir "$PWD/target/release" --output-dir "$PWD/build/candidate"
Z3_SYS_Z3_HEADER="$(brew --prefix z3)/include/z3.h" Z3_LIBRARY_PATH_OVERRIDE="$(brew --prefix z3)/lib" \
  cargo +1.95.0 build --release --locked --manifest-path .upstream/OpenShell-native/Cargo.toml \
  --target-dir "$PWD/target/openshell" -p openshell-cli -p openshell-gateway
```

Preparation extracts `UPSTREAM_REVISION` into `.upstream/OpenShell`, verifies its source inventory and derives `.upstream/OpenShell-native` with every tracked patch. Both the driver and OpenShell tools must use that exact derived source. The source-built gateway uses the installed Homebrew Z3 library. Binary release packaging copies and relocates that library instead.

## Releases

The development release target is `v0.1.0-alpha.6`. Alpha5 remains the published
installation until Alpha6 passes installed qualification. A tag must equal `v` plus the driver version
in Cargo.toml and Cargo.lock. The release workflow rejects a mismatched tag or
non-arm64 build host before building. See [release readiness](release-readiness.md)
for completed evidence and remaining external gates.

A manual `Release` workflow run builds a review artifact without creating a tag or GitHub release. It builds the driver/runtime and matched OpenShell CLI/gateway from the same verified pinned-plus-patches source, checks that the published compatibility snapshot has exactly that source inventory, bundles Z3 and its license, and records the source and lockfile identities. The privileged installation manifest remains unchanged inside `installation/`; tools, libraries, setup scripts, deploy templates and licenses live beside it.

Packaging checks every Mach-O architecture, ad hoc signature and dynamic dependency, and records the bundle’s compiled minimum macOS version. It reads the actual bundled Z3 version, requires the qualified 5.3 ABI and records that version in `source-manifest.json`. The extracted archive is checked again, relocated and smoked with a system-only PATH using CLI/gateway version output, driver help and gateway certificate generation. This is packaging verification, not installed sandbox lifecycle qualification.

CI audits both the driver and matched OpenShell lockfiles with the policy from the exact compatible source commit. The Alpha.3 source passed that configured audit with the existing RSA advisory exception where no patched release is available and the existing unmaintained PEM dependency exception. See the [machine ledger](../patches/OpenShell/upstream-status.json) for the exact scope and exceptions.

GitHub artifact attestation remains mandatory. [Private repositories require GitHub Enterprise Cloud](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations) for this feature; an entitlement failure fails the workflow. The review archive is still uploaded for inspection, but no draft release is created on an attestation failure. Do not replace provenance verification with an unannounced fallback.

A matching tag runs the same build and creates a draft prerelease with the complete tarball, checksum, installation-manifest digest, helper-admin script/digest and build-specific FDA profile. Verify the uploaded assets and attestations before publishing that draft. The release is ad hoc signed and not notarized; administrator installation, Full Disk Access and host qualification remain required.

`scripts/sign-and-notarize.sh` is the separate Developer ID path. No release uses it yet. Before adopting it, validate that notarization accepts the private SBPL entitlement and that the hardened runtime preserves the qualification results.
