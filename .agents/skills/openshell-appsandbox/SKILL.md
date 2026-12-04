---
name: openshell-appsandbox
description: Install, upgrade and use the released OpenShell App Sandbox driver and matched OpenShell tools on an Apple silicon Mac, and verify the installed sandbox lifecycle.
---

<!-- rumdl-disable MD013 -->

# OpenShell App Sandbox

Use the published binary bundle for installation. Read the
[quick start](../../../README.md#quick-start),
[installation details](../../../docs/install.md) and, for an existing setup,
[upgrade instructions](../../../docs/operations.md#upgrade).
Use the release named by that guide; prereleases may not appear in GitHub's
`latest` endpoint. No Rust, uv, Homebrew or OpenShell source build is needed.

The installer selects the newest published release. Read [release readiness](../../../docs/release-readiness.md) for the exact scope of its installed qualification and acceptance. Consult the [roadmap](../../../docs/roadmap.md) and follow its deferred scope when selecting further validation.

## Choose the installation path

Check the host architecture and macOS version, the installed helper at
`/Library/PrivilegedHelperTools/com.nvidia.openshell.appsandbox`, the operator
state at `~/Library/Application Support/OpenShellAppSandbox`, the existing
LaunchAgents and the `appsandbox` gateway registration. Hosts need Apple
silicon, full SIP and Authenticated Root enabled, and a sealed read-only APFS
root snapshot. Read the
bundle’s compiled minimum macOS requirement from `source-manifest.json`; there
is no macOS-major allowlist. Other versions may attempt qualification. Record
the OS build and failed check when reporting a compatibility problem.

For a new setup, run the installer as described below. For an existing setup, inspect its sandboxes and use the upgrade procedure. Retain credentials, data and leases. If another workload must stop before an upgrade and the user's request does not cover interrupting it, explain which workload needs attention and wait.

## Download and install

For a new setup, run [`scripts/install.sh`](../../../scripts/install.sh) as the logged-in user, never as root. Fetch it from the default branch of `ai-openshell/driver-macos-appsandbox`, or use the copy inside an extracted bundle, which installs that bundle. Run it with `--dry-run` first and read the commands it prints. The script downloads the newest release with `curl`, which needs no GitHub sign-in, checks the archive against its published `.sha256` file, prepares the operator configuration, installs the root helper and starts the services. Pass `--release TAG` for a specific release. Pass `--verify-provenance` when the user asks for GitHub provenance verification; it runs `gh attestation verify` and needs a signed-in GitHub CLI.

The installer needs a person twice: for the administrator password and for the Full Disk Access grant. In a session without a terminal it goes as far as it can, prints the commands that remain and exits with status 3. Give the user those commands to run in Terminal, wait until they are done, then continue from the printed `setup-operator.sh start` command. An exit status of 1 is a failure; report the message and do not delete state to make a second attempt succeed.

Use `bin/openshell` and `bin/openshell-gateway` from the extracted bundle. Keep its bundled Z3 library beside them. Use explicit paths while setting up; a CLI elsewhere on PATH can speak a different protocol. The source manifest identifies the exact paired OpenShell revision.

The installer refuses an existing installation. For an upgrade, follow Operations: run the operator steps as the logged-in user, compute the installation manifest hash from the new bundle as that procedure shows, and use the documented root-owned staging and `upgrade` command. A root helper upgrade also needs the matching downloaded CLI and gateway: update the operator's gateway LaunchAgent path and restart both services as described in Operations.

The user's request to install authorizes the necessary installation steps.
When the Mac requires administrator authentication, let the user authenticate
locally; never ask for a password in chat. Full Disk Access is a separate System
Settings or MDM step for the exact helper build. Wait for that grant when needed,
then run qualification again. Preserve SIP, qualification gates and retained
account records.

## Use and verify

For read-only diagnostics, use `scripts/setup-operator.sh status` from a bundle
that includes it. It reads services and sandbox inventory without requalifying
or restarting them. The updated helper exposes qualification/account capacity;
older helpers report those fields as unavailable. For interactive Pi and
explicit REST path rules, follow [the Pi example](../../../examples/pi/README.md).
Use the provider's generated inference rule without a duplicate sandbox grant.
Inspect `policy get --full` because either policy layer can grant access. Keep
overlapping rules aligned. Leave a sandbox running when the
user wants to inspect or use it.

After qualification and service startup, run the bundled CLI against the
`appsandbox` gateway. Follow the README's create and exec example, then stop,
start and delete the test sandbox. Use a unique name of at most 19 bytes.
Delete only resources created for this task. Check that the workload uses a
dedicated UID in 62000..62999 and that its account and processes disappear after
deletion; API acceptance alone does not prove cleanup.

The bundle and this repository include the existing
[lifecycle script](../../../scripts/e2e-lifecycle.sh) for those steps and
[parity script](../../../scripts/e2e-parity.py) for terminals, environment,
file transfer and restart. Run them with the downloaded CLI on PATH against a
qualified installation. The lifecycle script requires an empty gateway; inspect
existing workloads before using it. These scripts do not build the product.

The development checkout supplies the expanded acceptance harness:
`scripts/accept-installed-release.py` with `--bundle /path/to/verified/bundle`,
`--output-dir NEW_DIR` and `--network`.
It verifies that exact installed helper and running gateway, repeats lifecycle
checks with unique names, checks account/process cleanup, and runs parity while
preserving existing sandboxes. It never installs or restarts services. Its
receipt identifies the release binaries and test script hashes separately.
Optional `--toolchain --budgets` checks require Command Line Tools and consume
four additional account IDs for sampled-budget active/idle controls.
The development `--terminal` option checks CLI stop from Completed and failed
main without replay, followed by fresh Start with retained account/data. The
historical Alpha5 gateway has a known Completed-stop limitation; do not report
that scenario as passed on Alpha5.

For Codex/OpenAI, follow [workload compatibility](../../../docs/workloads.md#codex-with-openai).
Use an administrator-owned Codex executable for network authorization and run
`scripts/e2e-codex.py` mock and live modes separately. The current Codex macOS
managed-preference failure is not evidence of an installation failure. Do not
copy the host auth file or refresh token into a sandbox or bypass managed policy.
Use [installed validation](../../../docs/development.md#installed-validation) for
optional service restart and durable helper/reboot checkpoints. Prepared
actions remain
pending until their actual resume checks pass.

Report the release and source identities, qualification result, actual checks
run, cleanup result and any remaining local action. Keep private keys and
credentials out of logs. A successful download or packaging check is not an
installed lifecycle result. The binaries are ad hoc signed and not notarized;
the alpha limitations in the README still apply.
