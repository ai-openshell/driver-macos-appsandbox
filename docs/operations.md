<!-- rumdl-disable MD013 -->

# Operations

The commands here use `$stage` as set in [Install the helper](install.md#install-the-helper).

## Logs and state

| What | Where |
|---|---|
| Helper log | `/Library/Application Support/OpenShellAppSandbox/state/helper.log` |
| Qualification record (root, mode 0600) | `/Library/Application Support/OpenShellAppSandbox/state/qualification.json` |
| Driver and gateway logs | `~/Library/Logs/OpenShellAppSandbox/driver.log` and `gateway.log` |
| Operator state, gateway TLS and driver records | `~/Library/Application Support/OpenShellAppSandbox` |

When a service starts, its log moves to `.1` if it's over 10 MiB. Each component logs timed steps with `elapsed_ms`; see [Performance](#performance).

## Operator status

Alpha8 includes `scripts/setup-operator.sh status`, which
reads the running driver/gateway paths, compares the helper manifest with the
matched CLI bundle, and lists sandboxes. It does not restart services or run
qualification. With the updated helper, it also reports the last qualification
result and remaining dedicated-account capacity. Older helpers report those
fields as unavailable. A recorded pass does not replace launch-time host checks.
Use `--cli-bin /path/to/bundle/bin/openshell` to select the matched CLI explicitly.

## Gateway connection failures

For a transport error or connection refusal, inspect the selected gateway and
operator services before changing sandbox policy. From the verified bundle:

```bash
./scripts/setup-operator.sh status --cli-bin "$PWD/bin/openshell"
./bin/openshell gateway list
./bin/openshell --gateway appsandbox status
```

`gateway list` reads saved endpoints without a live connection. A TCP refusal
happens before TLS authentication and policy evaluation; it can occur during
an upgrade while the gateway is stopped. Check the actual registered endpoint
and the gateway log. Keep `--gateway appsandbox` explicit when another gateway
is the CLI default. The CLI still reports a terse transport chain;
[improved gateway context](roadmap.md#next-work-in-order) is planned.

## Host qualification

The helper runs the full assurance suite once per host in a reserved account, `host-qualification`, and writes the record. The suite covers signatures, Unix socket, Mach and LaunchServices trials, and a root cleanup rehearsal. Qualification requires full SIP and Authenticated Root enabled, a sealed read-only APFS root snapshot, Full Disk Access for the helper, the helper running as the LaunchDaemon, and an Apple silicon Mac whose required probes pass. The [mount and seal checks](security-model.md#native-assurance) query the mounted root through one descriptor. There's no override.

The helper qualifies:

- when it starts, including after a reboot or an upgrade;
- when a create finds that the OS build, boot session, helper configuration or sandbox profile differs from the record;
- when the operator runs `/Library/PrivilegedHelperTools/com.nvidia.openshell.appsandbox/appsandbox-helper qualify`, which waits for the result and prints it.

Creates wait up to 180 s for a running qualification. A run that fails at any stage except `inputs` or `preconditions` is retried twice, after 30 s and then 60 s, because process churn or launchd timing can cause those failures. A run also waits up to 10 minutes for the operator's launchd domain, which exists only once the operator has logged in. If the last attempt fails, every create fails and names the failed stage. Fix the cause and run `qualify`.

## Restarts and reboots

Before planned service changes, inspect and stop the affected workloads while
retaining their accounts and data. Alpha7 declares helper-owned compute
lifetime and passed gateway/driver restart checks without replaying the running
main. Historical Alpha5 does not claim validated service-restart recovery.
See [release validation](parity.md#validation) and the
[recovery checks](development.md#installed-validation).

Supervisors are designed to exit with the helper. After a helper restart,
upgrade or reboot, the intended recovery state is Stopped, retaining the account
and data for an explicit Start. Alpha7 passed helper restart and actual reboot
recovery on the recorded host; this does not qualify other builds or hosts.
Inspect `sandbox list` and the affected sandbox's
status, verify the account has no remaining processes, and qualify the host
before starting it again with `openshell --gateway appsandbox sandbox start NAME`.
Report a recovery failure rather than assuming every stored phase is current.

When a sandbox's command exits, the sandbox is Completed. Its supervisor keeps running, but the gateway refuses `exec` until the sandbox is Ready again. `sandbox start` on a Completed sandbox starts a new runtime generation without stopping the sandbox first; the driver stops the old supervisor and launches a new one with the credentials the gateway issued for the start, and the command runs again.

Delete returns once the sandbox's processes are gone, and the driver removes the account in the background. The CLI then prints that deletion was accepted and cleanup is pending, and the sandbox stays in Deleting until cleanup finishes. If the helper can't stop the sandbox first, for example because an earlier delete already removed its account, Delete runs the helper's whole delete before it returns, which recovers that case.

A background cleanup that fails stays in Deleting with its name and UID reserved. The driver logs the error, retries it on its poll after 2 s, then 4 s, 8 s and so on up to every 5 minutes, and stops once a retry succeeds. Meanwhile the driver reports a `CleanupFailed` condition, with the error and the next retry, on the sandbox, and sends a `CleanupFailed` warning event each time an attempt fails. The gateway keeps a Deleting sandbox's stored status, so `openshell sandbox get` still shows only Deleting; read the error in the driver log:

```bash
grep 'background sandbox cleanup failed' ~/Library/Logs/OpenShellAppSandbox/driver.log | tail -5
```

A delete that fails while the request waits for it (a failed stop, or a delete retried after a driver restart) stays in Deleting too, and the gateway doesn't ask the driver again. When that failure needs an operator change, the driver stops retrying and logs the error every poll, because the failed attempt may have changed the host. Fix the cause, then restart the driver with `launchctl kickstart -k gui/$(id -u)/com.nvidia.openshell.appsandbox.driver`. It retries the delete once.

A supervisor that exits before it attaches to the gateway is reported as Error with reason `SupervisorExited`, so the CLI fails at once instead of waiting for its timeout. To retry, stop the sandbox, then start it.

The driver and gateway are LaunchAgents, so after a reboot they start when the operator logs in. If that's more than about 30 minutes after boot, the helper's boot-time qualification has already failed. Run `qualify` after logging in.

The historical Alpha5 gateway treats `stop` on a Completed sandbox as
already settled. It can leave that sandbox's idle supervisor running while the
CLI waits for Stopped and times out. Do not start a finished workload merely to stop it: that runs its
command again. An operator can stop the exact retained runtime with the compute
driver's `StopSandbox` RPC, then verify its UID has no processes before upgrading.
That preserves its account and data; the gateway can still display Completed.
The installer continues to refuse any remaining supervisors. This workaround
does not establish successful CLI stop-from-Completed behavior on Alpha5.
Alpha7 includes the fix and passed CLI Stop from Completed and failed main,
followed by explicit Start with retained account/data.

## Policy revisions

Root signs each generation's filesystem grants and optional broker transport from admitted compute inputs. OpenShell can reload network endpoint/provider rules within an existing broker envelope. It cannot enable networking in a generation created without that envelope.

Stop the sandbox, apply its new filesystem policy, then start it. The patched gateway captures the current admitted policy for that runtime generation; retries retain that policy. The driver validates it before changing the retained resource or invoking the helper. Network rules can reload within a running generation's signed envelope. Changes that need a new envelope require stop/update/start. Startup failures are reported to the gateway with a bounded stage and failure category; detailed root diagnostics remain in the helper log.

The compatibility offline policy remains `deploy/native-policy.yaml`. Native policy and driver options are described in [request admission](request-profile.md). New policy/signing behavior requires installing the entire rebuilt candidate and requalifying it.

## Upgrade

Before you start, on a managed fleet, deploy the new build's [Full Disk Access profile](install.md#full-disk-access) so step 4 needs no manual grant.

Download the new complete bundle as in [Get the published bundle](install.md#get-the-published-bundle), then work from its extracted directory. `install.sh` is for a new installation and refuses an existing one. Keep the previous bundle until the upgrade and qualification succeed.

1. Stop every sandbox using the currently installed CLI. `upgrade` refuses while supervisors run. Keep the sandboxes and their stored data; there is no need to delete them.
2. Stop the operator services before replacing their tools:

   ```bash
   operator_uid=$(id -u)
   launchctl bootout "gui/$operator_uid/com.nvidia.openshell.appsandbox.gateway"
   launchctl bootout "gui/$operator_uid/com.nvidia.openshell.appsandbox.driver"
   ```

3. Stage the new `helper-admin.sh` with the first three commands in [Install the helper](install.md#install-the-helper). Run `upgrade` in place of that step's `install` command:

   ```bash
   sudo /bin/sh "$stage/helper-admin.sh" upgrade \
       --artifacts-dir "$PWD/installation" \
       --expected-manifest-sha256 "$(shasum -a 256 installation/artifacts-sha256.txt | cut -c 1-64)" \
       --operator-uid "$operator_uid" \
       --gateway-endpoint https://localhost:18780
   ```

   It archives the previous installed tree and `helper.json`, installs the new candidate and restarts the helper. Configuration, credentials, leases and sandbox data remain.

   If `upgrade` fails after it stopped the helper, the helper stays stopped and its LaunchDaemon definition is gone, so nothing starts at the next boot. The previous tree is kept as `/Library/PrivilegedHelperTools/.com.nvidia.openshell.appsandbox-archive-<time>`. Fix the cause and run `upgrade` again, with the new bundle or with the previous one to go back.
4. Ensure the new helper has [Full Disk Access](install.md#full-disk-access), then wait for qualification:

   ```bash
   /Library/PrivilegedHelperTools/com.nvidia.openshell.appsandbox/appsandbox-helper qualify
   ```

5. Point the gateway LaunchAgent to the matching `bin/openshell-gateway` in the new extracted bundle. For the LaunchAgents generated by `setup-operator.sh`, the following updates that executable path in both saved definitions:

   ```bash
   for gateway_agent in \
       "$HOME/Library/LaunchAgents/com.nvidia.openshell.appsandbox.gateway.plist" \
       "$HOME/Library/Application Support/OpenShellAppSandbox/launchd/com.nvidia.openshell.appsandbox.gateway.plist"; do
       /usr/libexec/PlistBuddy -c "Set :ProgramArguments:5 $PWD/bin/openshell-gateway" "$gateway_agent"
   done
   ```

   Preserve any custom LaunchAgent settings. If you wrote a different service definition, update its gateway executable path instead. Keep the new extracted bundle at that path.
6. Start both services and select the new bundled CLI:

   ```bash
   launchctl bootstrap "gui/$operator_uid" "$HOME/Library/LaunchAgents/com.nvidia.openshell.appsandbox.driver.plist"
   launchctl bootstrap "gui/$operator_uid" "$HOME/Library/LaunchAgents/com.nvidia.openshell.appsandbox.gateway.plist"
   export PATH="$PWD/bin:$PATH"
   openshell --gateway appsandbox status
   ```

7. Start the sandboxes again. Check a test sandbox with the README's create, exec, stop, start and delete example before relying on the upgrade.

`upgrade` and `uninstall` stop the LaunchDaemon, then wait up to 20 s for every installed `appsandbox-helper` process to exit. A helper stopped during qualification can leave the cleanup rehearsal's canary running as the host-qualification account, and the canary ignores SIGTERM by design. If such canaries are the only processes left, the script kills them with SIGKILL and prints each one. Otherwise it lists the remaining processes with their PIDs, UIDs and commands and stops before changing anything, with the helper service stopped. End those processes and run the command again, or restart the installed helper with `sudo launchctl bootstrap system /Library/LaunchDaemons/com.nvidia.openshell.appsandbox.plist`. To avoid interrupting a qualification, run `appsandbox-helper qualify` before upgrading a helper that has just started; it waits for the running qualification.

A driver must not be older than its helper. This release writes helper leases and driver records in format v2. A binary that finds a newer format than it reads refuses to start and names the file.

The Alpha12 changes the separate internal launch proof to v2. Upgrade
the complete matching helper/runtime together; this proof version is distinct
from persisted record formats. Old Alpha8 supervisor read entries remain
admissible but cannot override the new generated denial. The published Alpha8
bundle still uses the earlier behavior; see [request admission](request-profile.md).

The helper reads the previous native profile identity in retained leases only as recovery evidence. It preserves account IDs, generations and the original descriptor; it never treats that identity as the current signed profile. Recovery cleans the old generation and a subsequent launch requires a newly qualified current profile. Do not remove retained leases to work around an upgrade error: they reserve UIDs and record cleanup authority.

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

Every create takes a new UID from 62000..62999. The helper never reuses one, even after delete, so one sandbox's leftover files can't pass to the next. A create that the driver rejects at validation, such as one with `--cpu`, doesn't use a UID. A create that passes validation uses one even if its launch fails, and the host-qualification account holds one. Account homes stay on disk after delete. Plan for the accounts that test, benchmark and probe runs use: each create in them takes one.

Once all 1,000 are used, every create fails with `all 1000 dedicated accounts ... are leased or retired`. To reset the range, delete every sandbox, [uninstall](#uninstall) with `--remove-state`, and install again. The new installation reuses the UIDs.

The reset removes the accounts' homes, but macOS keeps each account's folder under `/private/var/folders` and won't let root delete or reassign it. So a sandbox with a reused UID owns its predecessor's folder there, and only App Sandbox keeps it out.

## Performance

Measure the exact installed release on the target Mac. The acceptance receipt
records step durations and binary identities; results from older builds are not
current performance guarantees. The driver serializes each sandbox's operations,
while account creation, verification, removal and UID allocation share a
host-wide Directory Services lock.

For comparative runs, use `scripts/benchmark-lifecycle.py` with
`scripts/benchmark-config.example.json`. Every create, including a warmup,
permanently consumes an account ID.

### Step timings

Each component logs one line per timed step, with `step` and `elapsed_ms` fields:

| Line | Log | Steps |
|---|---|---|
| `launch step` | helper (root) | `wait for host qualification`, `provision account`, `verify account` (or `verify account (skipped: verified by provision)` on create), `inspect UID processes`, `persist generation`, `verify installed programs`, `authenticate taskgated`, `prepare generation`, `launchctl bootstrap`, `launch-child and supervisor exec` |
| `cleanup step` | helper (root) | `verify stopped account`, `persist quarantine`, `end launcher`, `launchctl bootout`, `kill worker`, `UID process proof`, `clean account`, `persist stopped`, then for delete `delete: recover completed removal`, `delete: stop`, `delete: remove directory account`, `delete: persist retired`, `delete: remove runtime`; recovery adds `recovery: revoke user domain` and `recovery: await user domain absent` |
| `manager step` | driver | per operation (`create`, `start`, `stop`, `delete`, `reconcile`): `state lock wait`, `sandbox lock wait`, `helper provision`/`start`/`stop`/`delete` (with `ok`), and `total` |
| `confirm step` | supervisor (`openshell logs NAME`) | `check host and launch inputs`, `hash executed artifacts`, `hash supervisor`, `probe pair`, `capability inventory`, `watcher challenge`, `collect launch evidence`, `validate launch evidence` |

`hash executed artifacts` finishes before `probe pair` starts. The confirm steps `hash supervisor` and `watcher challenge` run at the same time as `probe pair` and `capability inventory`, so `collect launch evidence` is less than the sum of the steps.

```bash
sudo grep -E 'launch step|cleanup step' "/Library/Application Support/OpenShellAppSandbox/state/helper.log" | tail -80
grep 'manager step' ~/Library/Logs/OpenShellAppSandbox/driver.log | tail -40
```

To measure your Mac, run `./scripts/e2e-lifecycle.sh --output-dir NEW_DIR --budget-create-seconds 15` and read these lines.
