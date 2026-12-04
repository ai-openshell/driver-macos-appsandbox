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

The quick start selects published Alpha12. Its exact bundle passed installed
qualification and acceptance on the recorded Mac without rebooting, including
the supervisor read-grant removal and root-snapshot correction. Read
[release readiness](../../../docs/release-readiness.md) for the exact scope.
Consult the [roadmap](../../../docs/roadmap.md) and follow its deferred scope
when selecting further validation.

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

For a new setup, follow the quick start. For an existing setup, inspect its
sandboxes and use the upgrade procedure. Retain credentials, data and leases.
If another workload must stop before an upgrade and the user's request does
not cover interrupting it, explain which workload needs attention and wait.

## Download and install

Download the release archive from `ai-openshell/driver-macos-appsandbox` into a new, stable directory with the README's quick start commands. The download uses `curl` and needs no GitHub sign-in. Check the archive against its published `.sha256` file before you run anything from it. Provenance verification with `gh attestation verify` is optional because it needs a signed-in GitHub CLI. Run it when the user asks for it, and bind it to the chosen release tag and this repository's release workflow.

Use `bin/openshell` and `bin/openshell-gateway` from that extracted bundle.
Keep its bundled Z3 library beside them. Use explicit paths while setting up;
a CLI elsewhere on PATH can speak a different protocol. The source manifest
identifies the exact paired OpenShell revision.

Run operator setup as the logged-in user. Compute the installation manifest
hash from the extracted bundle as the README shows, then follow the documented
root-owned staging and helper installation commands. A root helper upgrade
also needs the matching downloaded CLI and gateway: update the operator's
gateway LaunchAgent path and restart both services as described in Operations.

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
