<!-- rumdl-disable MD013 -->

# OpenShell App Sandbox driver for macOS

An out-of-tree [OpenShell](https://github.com/NVIDIA/OpenShell) compute driver that runs native macOS workloads in App Sandbox. Each sandbox runs under its own dedicated macOS account. You use it through the stock `openshell` CLI and `openshell-gateway` from OpenShell v0.1.3.

There is no VM and no Linux guest. Workloads are Mach-O processes on the host's Darwin kernel, so they can use Darwin APIs and Apple toolchains. App Sandbox shares that kernel and the platform services, so it is not a VM's kernel boundary.

## How it works

- **Driver** (`openshell-driver-appsandbox`): runs as you, the operator, from a LaunchAgent. The gateway reaches it over a private Unix socket.
- **Helper** (`appsandbox-helper`): a root LaunchDaemon. For each sandbox it creates a hidden account `_osasbNNNNN` with a UID in 62000..62999 and starts the supervisor under that account.
- **Supervisor** (`appsandbox-supervisor`): OpenShell's v0.1.3 supervisor with the two patches in `patches/`. They let an out-of-tree isolation backend compose with the supervisor and add an explicit network-disabled mode. The patches are being proposed upstream; until they land, the driver needs this patched build.
- **Runner** (`AppSandboxRunner.app`): every workload command starts through this signed App Sandbox app.

## Status and support

- **macOS:** 26 on Apple silicon. The driver admits any build of macOS 26 that passes [host qualification](#host-qualification). Only 26.7.1 (25G241) has run the lifecycle live so far. macOS 14 and 15 are not admitted until CI qualifies them; see [CI](#ci). Intel Macs are not supported.
- **Network:** offline only. Workload networking is disabled.
- **Filesystem:** one fixed profile; see [Admitted request profile](#admitted-request-profile).
- **Terminal:** no PTY and no SFTP.
- **Accounts:** at most 1,000 sandboxes over the life of an installation; see [Account lifetime limit](#account-lifetime-limit).

### Account lifetime limit

Every create takes a new UID from 62000..62999, and the helper never reuses one, even after delete, so one sandbox's leftover files cannot pass to the next. Failed creates also use a UID, and the host-qualification account holds one. Account homes stay on disk after delete. Once all 1,000 are used, every create fails with `all 1000 dedicated accounts ... are leased or retired`. To reset the range, delete every sandbox, [uninstall](#uninstall) with `--remove-state`, and install again. The new installation reuses the UIDs. The reset removes the accounts' homes, but macOS keeps each account's folder under `/private/var/folders` and does not let root delete or reassign it, so a sandbox with a reused UID owns its predecessor's folder there; only App Sandbox keeps it out.

## Quick start

### Prerequisites

- An Apple silicon Mac on macOS 26 with SIP on and a sealed system volume. Qualification checks both.
- An administrator who can grant the helper Full Disk Access in System Settings, or an MDM privacy profile that grants it. Directory Services refuses to delete a user record for a process without it, so every sandbox account would remain. Qualification checks it.
- Command Line Tools (`xcode-select --install`), fish and uv.
- Rust 1.95.0 through rustup, as pinned in `rust-toolchain.toml`: `rustup toolchain install 1.95.0`. The build scripts never install a toolchain.
- For a source build, a Git clone of OpenShell that contains v0.1.3 (commit `e1f3c82`, see `UPSTREAM_REVISION`).
- The OpenShell v0.1.3 `openshell` and `openshell-gateway` binaries on `PATH`, from the `openshell-aarch64-apple-darwin.tar.gz` and `openshell-gateway-aarch64-apple-darwin.tar.gz` release assets.
- An administrator with `sudo`. Reserve the Directory Services names `_osasb*` and UIDs and GIDs 62000..62999 for the helper. No administrator, MDM or other root program may change them while the helper or its leases exist. A collision fails without repair.

Run every step from a checkout of this repository, as the operator, unless it uses `sudo`.

### 1. Get an installation candidate

**From source:**

```fish
git clone --branch v0.1.3 https://github.com/NVIDIA/OpenShell ../OpenShell
fish scripts/build-driver.fish --local-repo ../OpenShell --target-dir (pwd)/target --release
fish build-runner.fish --runtime-dir (pwd)/target/release --output-dir (pwd)/build/candidate
```

`build-driver.fish` first runs `prepare-upstream.fish`. That script extracts the pinned commit into `.upstream/OpenShell`, checks its snapshot digest, and applies `patches/` in a fixed order. It never fetches, and it refuses to overwrite a snapshot that differs. `build-runner.fish` compiles the runner and assurance probes, signs everything ad hoc, and prints the candidate's manifest SHA-256. Keep that value for step 3.

**From a release:** download the release tarball, its `.sha256` file and `helper-admin.sh` with `gh` or `curl`, as you do the OpenShell binaries. A browser marks downloads as quarantined. Releases are ad hoc signed, like OpenShell's macOS binaries, so check where they came from instead. The release notes list the manifest SHA-256 and the `helper-admin.sh` SHA-256.

```fish
gh release download v0.1.0 --repo NVIDIA-dev/openshell-driver-appsandbox
shasum -a 256 -c openshell-driver-appsandbox-v0.1.0-macos-arm64.tar.gz.sha256
gh attestation verify openshell-driver-appsandbox-v0.1.0-macos-arm64.tar.gz --repo NVIDIA-dev/openshell-driver-appsandbox
gh attestation verify helper-admin.sh --repo NVIDIA-dev/openshell-driver-appsandbox
tar -xzf openshell-driver-appsandbox-v0.1.0-macos-arm64.tar.gz
```

`gh attestation verify` proves that this repository's release workflow built the file from a tagged commit. The extracted directory is the candidate. Check out this repository at the same tag for the scripts and `deploy/` templates.

### 2. Prepare the operator configuration

```fish
fish scripts/setup-operator.fish prepare
```

This generates gateway TLS with `openshell-gateway generate-certs`. It issues the helper its own supervisor client certificate, separate from your CLI certificate. It writes `gateway.toml`, `native-policy.yaml` and two LaunchAgent definitions under `~/Library/Application Support/OpenShellAppSandbox`. It also registers the gateway `appsandbox` at `https://localhost:18780` with the CLI. Options: `--port`, `--gateway-bin`, `--cli-bin`, and `--tls-dir` to reuse existing `generate-certs` output. It refuses if the state directory already exists. It ends by printing the step 3 commands with your paths filled in.

### 3. Install the root helper

The administrator runs a root-owned copy of `scripts/helper-admin.sh` from a root-owned directory; the script refuses to run otherwise. Compare its SHA-256 with the release notes, or, for a source build, with the hash of the copy you reviewed.

```fish
set stage /private/var/root/openshell-appsandbox
sudo /usr/bin/install -d -o root -g wheel -m 0700 $stage
sudo /usr/bin/install -o root -g wheel -m 0500 scripts/helper-admin.sh $stage/
echo "HELPER_ADMIN_SHA256  $stage/helper-admin.sh" | sudo /usr/bin/shasum -a 256 -c
sudo /bin/sh $stage/helper-admin.sh install \
    --artifacts-dir CANDIDATE_DIR \
    --expected-manifest-sha256 MANIFEST_SHA256 \
    --credentials-dir "$HOME/Library/Application Support/OpenShellAppSandbox/helper-credentials" \
    --operator-uid (id -u) \
    --gateway-endpoint https://localhost:18780 \
    --bootstrap
```

Before writing anything, `install` checks the candidate against the manifest SHA-256 and verifies its signatures. It then copies the candidate to `/Library/PrivilegedHelperTools/com.nvidia.openshell.appsandbox` and writes the root configuration. `--bootstrap` also starts the LaunchDaemon. `install` refuses an existing installation.

Then grant Full Disk Access: in System Settings > Privacy & Security > Full Disk Access, add `/Library/PrivilegedHelperTools/com.nvidia.openshell.appsandbox/appsandbox-helper` (press Cmd-Shift-G in the file dialog to type the path) and turn it on. Fleets can grant it with an MDM privacy preferences profile instead. An ad hoc signed build's code requirement is its exact code hash, so a grant, or a profile, names one build: grant it again after every upgrade.

### 4. Qualify the host and start the services

```fish
fish scripts/setup-operator.fish start
```

This runs `appsandbox-helper qualify` and then loads the driver and gateway LaunchAgents. If qualification fails, it names the failed stage; fix it and run `start` again.

### 5. Create a sandbox

```fish
openshell --gateway appsandbox sandbox create --name demo \
    --from appsandbox:offline --policy deploy/native-policy.yaml \
    --detach --no-tty --no-auto-providers \
    --label openshell.ai/sandbox-attachable=true \
    --label openshell.ai/sandbox-attachable-workspace=default \
    -- /bin/sleep 3600
openshell --gateway appsandbox sandbox exec demo --no-tty --no-login-shell -- /usr/bin/id
```

`id` reports a UID in 62000..62999. The two labels are required by the resource admission settings in `gateway.toml`. `sandbox stop`, `start` and `delete` work as usual.

## Admitted request profile

The driver admits one request shape:

- The image is `appsandbox:offline`. No OCI image is pulled.
- An explicit command runs detached, without a TTY.
- The policy is exactly `deploy/native-policy.yaml`. Writes are allowed only under `/private` and `/dev`, mounts are denied, and there is no network. App Sandbox and file permissions restrict access further. Omitting `landlock` is accepted; requiring Linux Landlock is rejected.

The driver rejects caller-supplied environment variables, workload identity overrides, driver or platform configuration, CPU, memory and GPU requests, network policies and middleware, provider credentials, PTYs, SFTP and host loopback forwarding.

## Operations

### Logs and state

| What | Where |
|---|---|
| Helper log | `/Library/Application Support/OpenShellAppSandbox/state/helper.log` |
| Qualification record (root, mode 0600) | `/Library/Application Support/OpenShellAppSandbox/state/qualification.json` |
| Driver and gateway logs | `~/Library/Logs/OpenShellAppSandbox/driver.log` and `gateway.log` |
| Operator state, gateway TLS and driver records | `~/Library/Application Support/OpenShellAppSandbox` |

When a service starts, its log moves to `.1` if it exceeds 10 MiB. The helper logs one `launch step` line with `elapsed_ms` for each step of a launch.

### Host qualification

The helper runs the full assurance suite once per host in a reserved account, `host-qualification`, and writes the record. The suite covers signatures, Unix socket, Mach and LaunchServices trials, and a root cleanup rehearsal. The helper qualifies at these events:

- when it starts, including after a reboot or an upgrade;
- when a create finds that the OS build, boot session, helper configuration or sandbox profile differs from the record;
- when the operator runs `/Library/PrivilegedHelperTools/com.nvidia.openshell.appsandbox/appsandbox-helper qualify`, which waits for the result and prints it.

Creates wait up to 180 s for a running qualification. A run that fails at any stage other than `inputs` or `preconditions` is retried twice, after 30 s and then 60 s, because process churn or launchd timing can cause it. A run also waits up to 10 minutes for the operator's launchd domain, which exists only once the operator has logged in. After the last attempt fails, every create fails and names the failed stage; fix the cause and run `qualify`. Qualification requires SIP, a sealed system volume, Full Disk Access for the helper, the helper running as the LaunchDaemon, and a supported macOS major on arm64. There is no override.

### Restarts and reboots

Supervisors exit with the helper. A helper restart, an upgrade or a reboot stops every sandbox, and each one comes back as Stopped. Recover it with `openshell --gateway appsandbox sandbox start NAME`.

A delete that fails stays in Deleting, and gateway v0.1.3 does not ask the driver again. After a failure that needs an operator change, the driver stops retrying and logs the error every poll, because the failed attempt may have changed the host. Fix the cause, then restart the driver with `launchctl kickstart -k gui/(id -u)/com.nvidia.openshell.appsandbox.driver`; it retries the delete once.

A supervisor that exits before it attaches to the gateway is reported as Error with reason `SupervisorExited`, so the CLI fails at once instead of waiting for its timeout. Gateway v0.1.3 refuses to start a sandbox in Error, so delete and recreate it.

The driver and gateway are LaunchAgents, so after a reboot they start when the operator logs in. If that login comes more than about 30 minutes after boot, the helper's boot-time qualification has already failed; run `qualify` after logging in.

### Upgrade

1. Stop every sandbox. `upgrade` refuses while supervisors run.
2. Install the new `helper-admin.sh` into the stage directory and check its hash, as in [step 3](#3-install-the-root-helper).
3. Run the upgrade:

   ```fish
   sudo /bin/sh $stage/helper-admin.sh upgrade \
       --artifacts-dir NEW_CANDIDATE_DIR \
       --expected-manifest-sha256 NEW_MANIFEST_SHA256 \
       --operator-uid (id -u) \
       --gateway-endpoint https://localhost:18780
   ```

   It archives the previous tree to `/Library/PrivilegedHelperTools/.com.nvidia.openshell.appsandbox-archive-<time>` and the previous `helper.json`. It then installs and configures the new candidate and restarts the LaunchDaemon, which qualifies again.
4. For an ad-hoc signed build, grant the new helper Full Disk Access as in [step 3](#3-install-the-root-helper): remove the old entry, add the helper again, then run `appsandbox-helper qualify`.
5. Restart the driver so it runs the new binary: `launchctl kickstart -k gui/(id -u)/com.nvidia.openshell.appsandbox.driver`.
6. Start the sandboxes again.

A driver must not be older than its helper. This release writes helper leases and driver records in format v2. A binary that finds a newer format than it reads refuses to start and names the file.

### Uninstall

1. Delete every sandbox. `uninstall` refuses while leases are not retired or supervisors run. `--force` overrides that and leaves any accounts and their processes for manual recovery.
2. Stop the services and remove their definitions:

   ```fish
   launchctl bootout gui/(id -u)/com.nvidia.openshell.appsandbox.gateway
   launchctl bootout gui/(id -u)/com.nvidia.openshell.appsandbox.driver
   rm ~/Library/LaunchAgents/com.nvidia.openshell.appsandbox.{gateway,driver}.plist
   ```

3. Run `sudo /bin/sh $stage/helper-admin.sh uninstall`. It removes the helper and its LaunchDaemon. It keeps the configuration, leases, credentials and account homes, and a new install refuses while they exist. Add `--remove-state` to retire the host-qualification account and delete them too. It needs the installed helper, so to remove state after a plain `uninstall`, reinstall with `upgrade` first. `--remove-state` refuses while any account in UID 62000..62999 still exists.
4. On the operator side, remove `~/Library/Application Support/OpenShellAppSandbox` and run `openshell gateway remove appsandbox`.

## Security model

- **The operator account controls every sandbox.** The root helper listens on `/private/var/lib/os-asb/run/control.sock` and authenticates callers only by UID. Any process running as the operator UID can create, start, stop and delete all sandboxes.
- **Per-sandbox accounts.** Each sandbox gets a hidden account with login disabled. Its supervisor runs as that UID outside App Sandbox. Every workload command runs inside the signed App Sandbox runner with no bootstrap port, so the workload cannot look up any XPC service. Stop and delete clean up by UID and verify that no process remains.
- **Native assurance.** The full suite runs once per host at [qualification](#host-qualification). A sandbox becomes Ready only after its own launch evidence passes and binds to that record. Each launch checks:
  - the launch proof;
  - the hashes of the runner, inherit helper, supervisor and preflight control;
  - a probe pair that compares an unsandboxed control with the sandboxed runner for file, network and container access and inherited file descriptors;
  - the capability inventory: a null bootstrap port, a single authenticated taskgated right, exactly one clock and one semaphore kernel right, and denied process control;
  - a watcher challenge that proves the helper watches this supervisor;
  - the live OS build and boot session against the record.
- **LaunchServices: unreachable, not measured.** A dedicated account has no GUI domain, so launchd refuses the unsandboxed control with error 125, and the sandbox's LaunchServices rule is not measured. The claim rests on the mandatory null bootstrap port. If a future macOS lets the account launch apps, qualification measures the rule and records `measured_denied`.
- **Gateway credential.** Each supervisor gets a copy of the helper's client certificate and key, which are deleted after the sandbox stops. Without OIDC on the gateway, any CA-signed client certificate authenticates as a full user, so code that escapes into a supervisor account gets user access to the gateway. `--gateway-endpoint` may name a remote host; `configure` and the helper log a warning when it is not loopback, because every supervisor authenticates to that host with this certificate.
- **Root install.** `helper-admin.sh` runs under `/bin/sh` from a root-owned copy. It installs only a candidate that matches the reviewed manifest SHA-256.

### Accepted limitations

The project owner reviewed and accepted these limitations on 2026-10-14. A change that weakens any of their conditions needs a new review.

- **Mach rights are classified by ownership.** The capability inventory accepts a right the workload's own task created and owns. A RECEIVE-only name must have no senders; a RECEIVE and SEND name may have senders. Acceptance rests on three conditions:
  1. The launch chain passes no right to the workload except through special slots that are cleared or required empty. This is measured on 26.7.1 only; slots 7 and 8 are unreadable there.
  2. The bootstrap port is null for every probe child and workload, and the only external SEND right is the authenticated taskgated right. Both validators enforce this.
  3. The inventory is not proof that no outside task can send to a RECEIVE and SEND name. The kernel cannot count outside senders, so this is an inference from conditions 1 and 2.
- **The base App Sandbox profile is accepted at runtime on probe results.** Qualification measures `application.sb` and every create compares it with the record, but a host whose profile differs from the reviewed one still qualifies if the probes pass. CI compares the hash with `ci/reviewed-application-sb.txt`, which lists only 26.7.1 (25G241).
- **LaunchServices is unreachable, not measured,** as described above. The null bootstrap port is mandatory for this reason.
- **The inventory admits exactly one clock and one semaphore kernel right**, as measured on 26.7.1.
- **The helper has Full Disk Access.** Directory Services requires it to delete sandbox accounts. TCC then no longer limits what the root helper can read.
- **A UID reset leaves old temporary folders.** After `uninstall --remove-state`, a sandbox with a reused UID owns its predecessor's `/private/var/folders` entry, which root cannot delete or reassign; see [Account lifetime limit](#account-lifetime-limit). App Sandbox denies the sandbox access to it, as checked live on 26.7.1.

Report vulnerabilities as described in [SECURITY.md](SECURITY.md), not in public issues.

## Performance

Measured on macOS 26.7.1 on Apple silicon: a release build hashes the installed artifact set (42.1 MB) in 0.15 s, against 1.6 s for a debug build. The helper hashes it once per create, and the cleanup rehearsal runs only at qualification.

Lifecycle on a release build, 5 runs on macOS 26.7.1 on Apple silicon: create 4.1–5.4 s, exec 0.15–0.19 s, stop 1.2–1.4 s, start 2.6–3.0 s and delete 3.0–3.2 s. Host qualification takes 24–29 s, and about 80 s the first time after an install. To measure your Mac, run `fish scripts/e2e-lifecycle.fish --output-dir NEW_DIR --budget-create-seconds 15` and read the `launch step` lines in the helper log.

## Development

Run the checks that need no root, installed helper or network:

```fish
fish scripts/test.fish --local-repo ../OpenShell
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
```

`test.fish` runs the Rust tests, the C and Objective-C source tests, the installer tests and the Python tests. `scripts/e2e-lifecycle.fish` runs create, exec, stop, start, exec and delete against an installed helper and checks the dedicated UID and cleanup. `scripts/benchmark-lifecycle.py` compares lifecycle timings across gateways; start from `scripts/benchmark-config.example.json`. Every create in a run, warmups included, uses one of the 1,000 accounts.

### CI

- `ci.yml` runs on pushes to `main` and on pull requests, on `macos-15`. It runs formatting, Clippy, `test.fish` and a release build with ad hoc signing.
- `macos-e2e.yml` runs nightly and on demand, on `macos-14`, `macos-15` and `macos-26` (allowed to fail). The 14 and 15 jobs build with the `unqualified-macos-majors` Cargo feature, which also admits those majors. It installs the helper with `sudo`, qualifies the host, runs the lifecycle twice, warns about creates and starts above 15 s, uninstalls, and uploads the logs and the qualification record.

The strict deny rules layer onto Apple's base profile, `/System/Library/Sandbox/Profiles/application.sb`. The e2e job fails on a host whose major version and profile hash are not in `ci/reviewed-application-sb.txt`. To add one, take `application.sb` from the failing job's evidence artifact and diff it against the reviewed profile for new grants. Then add its `major build sha256` line, keeping the file sorted.

A release admits only the majors in `SUPPORTED_MACOS_MAJORS` in `src/descriptor.rs`, now 26. A major moves into that default list only after both a recorded passing e2e run on it and a reviewed line for it in `ci/reviewed-application-sb.txt`. Until then it stays behind the `unqualified-macos-majors` feature, which only the e2e workflow enables.

### Releases

Pushing a tag `v<version>` that matches `Cargo.toml` runs `release.yml`. Like OpenShell's release workflow, it publishes ad hoc signed macOS binaries with SHA-256 checksums and GitHub build provenance attestations, and needs no signing secrets. It builds the candidate as `build-runner.fish` does, attests the tarball and `helper-admin.sh`, and uploads a draft release with the tarball, its SHA-256, the manifest SHA-256, and `helper-admin.sh` with its SHA-256. The notes list both SHA-256 values.

`scripts/sign-and-notarize.fish` signs a candidate with a Developer ID, the hardened runtime and a secure timestamp, and notarizes it. No release uses it yet. A Developer ID signature would let a Full Disk Access grant survive upgrades. Before a release uses it, check that notarization accepts the private `com.apple.security.temporary-exception.sbpl` entitlement in `strict-runner-entitlements.plist` and that the hardened runtime leaves the probe results unchanged.

See [CONTRIBUTING.md](CONTRIBUTING.md) for commit and sign-off rules. Licensed under [Apache-2.0](LICENSE).
