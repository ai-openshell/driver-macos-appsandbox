<!-- rumdl-disable MD013 -->

# Development

Run the checks that need no root, installed helper or network:

```bash
./scripts/test.sh --local-repo ../OpenShell
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
```

`test.sh` runs the Rust tests, the C and Objective-C source tests, the installer tests and the Python tests. The Rust integration suite signs disposable App Sandbox bundles and exercises live kernel network/filesystem rules, generated executables and peer attribution. The Python probes exercise terminal controls and quarantine behavior without root.

`prepare-upstream.sh` verifies the pristine `.upstream/OpenShell` snapshot, then applies `patches/OpenShell` to `.upstream/OpenShell-native`. Both inventories are checked; unexpected edits are never overwritten. The [patch inventory](../patches/OpenShell/README.md) records the upstream sources and removal condition. Patching runs outside parent repository discovery so Git cannot silently skip a nested staging tree.

`scripts/e2e-lifecycle.sh` runs create, exec, stop, start, exec and delete against an installed helper, and checks the dedicated UID and cleanup.

After installing a rebuilt candidate on a qualified Mac, run `python3 scripts/e2e-parity.py --cli /path/to/pinned/openshell`. It checks create-time environment, main and exec terminals, upload/download, SFTP, restart persistence, a foreground command and a persistent default scratch shell. Add `--network` to also check allowed/denied HTTPS endpoints and direct-network refusal against the native proxy; that run creates four sandboxes. The baseline run creates three uniquely named sandboxes and requests their deletion on success or failure; each create consumes a dedicated account ID. See [driver parity](parity.md) for remaining feature gaps and qualification status.

`scripts/benchmark-lifecycle.py` compares lifecycle timings across gateways; start from `scripts/benchmark-config.example.json`. Every create in a run, warmups included, uses one of the 1,000 accounts.

See [CONTRIBUTING.md](../CONTRIBUTING.md) for commit and sign-off rules.

## CI

`ci.yml` runs on pushes to `main` and `v1alpha1` and on pull requests, on `macos-15`. It runs formatting, Clippy, `test.sh` and a release build with ad hoc signing.

`macos-e2e.yml` runs nightly and on demand, on `macos-14`, `macos-15` and `macos-26`, which is allowed to fail. A green run is not lifecycle evidence: on hosted runners it only shows that the helper installs and that qualification refuses the host for lacking SIP. A red run at the qualification step with `System Integrity Protection is not fully enabled` means the workflow predates that handling; it is not a driver failure. The 14 and 15 jobs build with the `unqualified-macos-majors` Cargo feature, which also admits those majors. Each job installs the helper with `sudo`, then checks System Integrity Protection. GitHub's hosted runners don't have it fully enabled, and qualification has no override, so there the job only checks that qualification refuses the host at that precondition. On a host with SIP on, such as a self-hosted Mac, it qualifies the host, runs the lifecycle twice and warns about creates and starts above 15 s. Last, it uninstalls and uploads the logs and the qualification record. Run the lifecycle on a physical Mac with `scripts/e2e-lifecycle.sh` until such a runner exists.

## Admitting a macOS major

The strict deny rules layer onto Apple's base profile, `/System/Library/Sandbox/Profiles/application.sb`. A grant that Apple adds there, that the deny rules don't cover and that the probes don't exercise, would widen every sandbox without failing qualification. At runtime a host is admitted on its probe results alone (see accepted limitation 2 in the [security model](security-model.md)), so `ci/reviewed-application-sb.txt` is how a person gets to read each new Apple profile. The e2e job runs on any profile, uploads it with the evidence, and then fails its last step if the host's major version and profile hash aren't listed. To add one, take `application.sb` from that job's evidence artifact and diff it against the reviewed profile for new grants. Then add its `major build sha256` line with a short note of what differs, keeping the file sorted. GitHub's hosted images move to new builds every few weeks, so expect this step to fail after an image update until the new profile is reviewed.

A release admits only the majors in `SUPPORTED_MACOS_MAJORS` in `src/descriptor.rs`, now 26. A major joins that list only after a recorded passing lifecycle run on a Mac with SIP on and a reviewed line for it in `ci/reviewed-application-sb.txt`. Until then it stays behind the `unqualified-macos-majors` feature, which only the e2e workflow enables.

## Releases

Pushing a tag `v<version>` that matches `Cargo.toml` runs `release.yml`. Like OpenShell's release workflow, it publishes ad hoc signed macOS binaries with SHA-256 checksums and GitHub build provenance attestations, and needs no signing secrets.

The workflow builds the candidate as `build-runner.sh` does and attests the tarball and `helper-admin.sh`. It uploads a draft release with the tarball and its SHA-256, the manifest SHA-256, and `helper-admin.sh` with its SHA-256. The release notes list both SHA-256 values.

`scripts/sign-and-notarize.sh` signs a candidate with a Developer ID, the hardened runtime and a secure timestamp, and notarizes it. No release uses it yet. A Developer ID signature would let a Full Disk Access grant survive upgrades. Before a release uses it, check that notarization accepts the private `com.apple.security.temporary-exception.sbpl` entitlement in `strict-runner-entitlements.plist`, and that the hardened runtime leaves the probe results unchanged.
