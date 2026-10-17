<!-- rumdl-disable MD013 -->

# Operations

The commands here use `$stage` as set in [quick start step 3](../README.md#3-install-the-root-helper).

## Logs and state

| What | Where |
|---|---|
| Helper log | `/Library/Application Support/OpenShellAppSandbox/state/helper.log` |
| Qualification record (root, mode 0600) | `/Library/Application Support/OpenShellAppSandbox/state/qualification.json` |
| Driver and gateway logs | `~/Library/Logs/OpenShellAppSandbox/driver.log` and `gateway.log` |
| Operator state, gateway TLS and driver records | `~/Library/Application Support/OpenShellAppSandbox` |

When a service starts, its log moves to `.1` if it's over 10 MiB. The helper logs one `launch step` line with `elapsed_ms` for each step of a launch.

## Host qualification

The helper runs the full assurance suite once per host in a reserved account, `host-qualification`, and writes the record. The suite covers signatures, Unix socket, Mach and LaunchServices trials, and a root cleanup rehearsal. Qualification requires SIP, a sealed system volume, Full Disk Access for the helper, the helper running as the LaunchDaemon, and a supported macOS major on arm64. There's no override.

The helper qualifies:

- when it starts, including after a reboot or an upgrade;
- when a create finds that the OS build, boot session, helper configuration or sandbox profile differs from the record;
- when the operator runs `/Library/PrivilegedHelperTools/com.nvidia.openshell.appsandbox/appsandbox-helper qualify`, which waits for the result and prints it.

Creates wait up to 180 s for a running qualification. A run that fails at any stage except `inputs` or `preconditions` is retried twice, after 30 s and then 60 s, because process churn or launchd timing can cause those failures. A run also waits up to 10 minutes for the operator's launchd domain, which exists only once the operator has logged in. If the last attempt fails, every create fails and names the failed stage. Fix the cause and run `qualify`.

## Restarts and reboots

Supervisors exit with the helper. A helper restart, an upgrade or a reboot stops every sandbox, and each one comes back as Stopped. Start it again with `openshell --gateway appsandbox sandbox start NAME`.

When a sandbox's command exits, the sandbox is Completed, but its supervisor keeps running so the sandbox stays reachable. `sandbox start` on a Completed sandbox stops that supervisor and launches a new one with the credentials the gateway issued for the start. Earlier driver builds kept the old supervisor, which the gateway then rejected, and the sandbox stayed in Starting.

A failed delete stays in Deleting, and gateway v0.1.3 doesn't ask the driver again. When the failure needs an operator change, the driver stops retrying and logs the error every poll, because the failed attempt may have changed the host. Fix the cause, then restart the driver with `launchctl kickstart -k gui/$(id -u)/com.nvidia.openshell.appsandbox.driver`. It retries the delete once.

A supervisor that exits before it attaches to the gateway is reported as Error with reason `SupervisorExited`, so the CLI fails at once instead of waiting for its timeout. Gateway v0.1.3 won't start a sandbox in Error, so delete and recreate it.

The driver and gateway are LaunchAgents, so after a reboot they start when the operator logs in. If that's more than about 30 minutes after boot, the helper's boot-time qualification has already failed. Run `qualify` after logging in.

## Upgrade

1. Stop every sandbox. `upgrade` refuses while supervisors run.
2. Install the new `helper-admin.sh` into the stage directory and check its hash, as in [quick start step 3](../README.md#3-install-the-root-helper).
3. Run the upgrade:

   ```bash
   sudo /bin/sh "$stage/helper-admin.sh" upgrade \
       --artifacts-dir NEW_CANDIDATE_DIR \
       --expected-manifest-sha256 NEW_MANIFEST_SHA256 \
       --operator-uid "$(id -u)" \
       --gateway-endpoint https://localhost:18780
   ```

   It archives the previous tree to `/Library/PrivilegedHelperTools/.com.nvidia.openshell.appsandbox-archive-<time>`, along with the previous `helper.json`. It then installs and configures the new candidate and restarts the LaunchDaemon, which qualifies again.
4. For an ad hoc signed build, [grant Full Disk Access](install.md#full-disk-access) to the new helper: remove the old entry, add the helper again, then run `appsandbox-helper qualify`.
5. Restart the driver so it runs the new binary: `launchctl kickstart -k gui/$(id -u)/com.nvidia.openshell.appsandbox.driver`.
6. Start the sandboxes again.

`upgrade` and `uninstall` stop the LaunchDaemon, then wait up to 20 s for every installed `appsandbox-helper` process to exit. A helper stopped during qualification can leave the cleanup rehearsal's canary running as the host-qualification account, and the canary ignores SIGTERM by design. If such canaries are the only processes left, the script kills them with SIGKILL and prints each one. Otherwise it lists the remaining processes with their PIDs, UIDs and commands and stops before changing anything, with the helper service stopped. End those processes and run the command again, or restart the installed helper with `sudo launchctl bootstrap system /Library/LaunchDaemons/com.nvidia.openshell.appsandbox.plist`. To avoid interrupting a qualification, run `appsandbox-helper qualify` before upgrading a helper that has just started; it waits for the running qualification.

A driver must not be older than its helper. This release writes helper leases and driver records in format v2. A binary that finds a newer format than it reads refuses to start and names the file.

## Uninstall

1. Delete every sandbox. `uninstall` refuses while leases aren't retired or supervisors run. `--force` overrides that and leaves any accounts and their processes for manual recovery.
2. Stop the services and remove their definitions:

   ```bash
   launchctl bootout gui/$(id -u)/com.nvidia.openshell.appsandbox.gateway
   launchctl bootout gui/$(id -u)/com.nvidia.openshell.appsandbox.driver
   rm ~/Library/LaunchAgents/com.nvidia.openshell.appsandbox.{gateway,driver}.plist
   ```

3. Run `sudo /bin/sh "$stage/helper-admin.sh" uninstall`. It removes the helper and its LaunchDaemon, and keeps the configuration, leases, credentials and account homes. A new install refuses while those exist.

   Add `--remove-state` to retire the host-qualification account and delete them too. It refuses while any account in UID 62000..62999 still exists. It needs the installed helper, so to remove state after a plain `uninstall`, reinstall with `upgrade` first.
4. On the operator side, remove `~/Library/Application Support/OpenShellAppSandbox` and run `openshell gateway remove appsandbox`.

## Account lifetime limit

Every create takes a new UID from 62000..62999. The helper never reuses one, even after delete, so one sandbox's leftover files can't pass to the next. Failed creates also use a UID, and the host-qualification account holds one. Account homes stay on disk after delete.

Once all 1,000 are used, every create fails with `all 1000 dedicated accounts ... are leased or retired`. To reset the range, delete every sandbox, [uninstall](#uninstall) with `--remove-state`, and install again. The new installation reuses the UIDs.

The reset removes the accounts' homes, but macOS keeps each account's folder under `/private/var/folders` and won't let root delete or reassign it. So a sandbox with a reused UID owns its predecessor's folder there, and only App Sandbox keeps it out.

## Performance

These numbers are from macOS 26.7.1 on Apple silicon. A release build hashes the installed artifact set (42.1 MB) in 0.15 s, against 1.6 s for a debug build. The helper hashes it once per create, and the cleanup rehearsal runs only at qualification.

Lifecycle timings on a release build over 5 runs:

| Step | Time |
|---|---|
| create | 4.1 to 5.4 s |
| exec | 0.15 to 0.19 s |
| stop | 1.2 to 1.4 s |
| start | 2.6 to 3.0 s |
| delete | 3.0 to 3.2 s |
| host qualification | 24 to 29 s, about 80 s the first time after an install |

To measure your Mac, run `./scripts/e2e-lifecycle.sh --output-dir NEW_DIR --budget-create-seconds 15` and read the `launch step` lines in the helper log.
