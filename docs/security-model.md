<!-- rumdl-disable MD013 -->

# Security model

Report vulnerabilities as described in [SECURITY.md](../SECURITY.md), not in public issues.

## The operator account controls every sandbox

The root helper listens on `/private/var/lib/os-asb/run/control.sock` and authenticates callers only by UID. Any process running as the operator UID can create, start, stop and delete all sandboxes.

## Per-sandbox accounts

Each sandbox gets a hidden account with login disabled. Its supervisor runs as that UID outside App Sandbox. Every workload command runs inside the signed App Sandbox runner with no bootstrap port, so the workload can't look up any XPC service. Stop and delete clean up by UID and verify that no process remains.

Delete returns once the helper's Stop has killed, or proven absent, every process of the UID. For a running sandbox that means `launchctl bootout` of its user domain, a fresh fenced cleanup worker and an empty, complete UID process inventory. For a sandbox that is already stopped and has no live launcher, Stop verifies the account and takes the empty inventory, with no bootout or worker, as Delete always did. If that Stop fails, for example because an earlier delete already removed the account, Delete runs the helper's whole Delete before it returns, as it did before this change; that path first recovers a completed removal.

Removing the directory account and retiring the lease finish after that, in the background. Until they finish, the sandbox stays listed with `deleting` set, its name stays taken and its UID stays leased. A failed background cleanup stays in Deleting and is retried with backoff (2 s, doubling to at most 5 min). The sandbox reports it as a `CleanupFailed` condition, and the driver sends one `CleanupFailed` warning event per failure. A restarted driver forgets the backoff and makes its usual single attempt.

The helper runs different sandboxes' operations at the same time. Directory Services work is the exception: account creation, verification, removal and UID allocation take one host-wide lock, a mutex plus `flock` on the root-only `state/directory.lock` that the daemon and its root workers share. `dscl` reads and writes one attribute at a time, so without the lock one sandbox's verification could see another's records half-written and fail with DataLoss.

## The isolation backend socket

The supervisor process also serves the App Sandbox isolation backend, which OpenShell's unmodified supervisor code drives over OpenShell's `IsolationBackend` and `SandboxProtocol` services. It listens on `backend.sock` in the sandbox's runtime directory, which only the sandbox account can enter. Connections use TLS 1.3 with a certificate generated for this launch alone. Every call must carry the gateway-signed Sandbox Protocol bearer for this sandbox, generation and credential epoch, checked against the gateway keys in the protected launch document. The workload runs as the same UID but never receives that bearer, and App Sandbox denies it Unix socket connections.

The backend refuses an attach whose policy differs from the fixed profile, provider credentials, environment or files, port forwarding, a timeout or interactive main process, and suspend or resume. It starts no workload before Attach, Confirm and StartAgent; Confirm collects and validates the launch evidence below. The confirmation it returns binds the generation, session, workload identity, resource claims (runner and policy digests, container path) and a digest of the launch descriptor.

## Native assurance

The full suite runs once per host at [qualification](operations.md#host-qualification). A sandbox becomes Ready only after its own launch evidence passes and binds to that record. Each launch checks:

- the launch proof;
- the hashes of the runner, inherit helper, supervisor and preflight control;
- a probe pair that compares an unsandboxed control with the sandboxed runner for file, network and container access and inherited file descriptors;
- the runner's standard I/O: supervisor pipes, or for a terminal exec a fresh pseudo-terminal that is the controlling terminal of the runner's own session;
- the capability inventory: a null bootstrap port, a single authenticated taskgated right, exactly one clock and one semaphore kernel right, and denied process control;
- a watcher challenge that proves the helper watches this supervisor;
- the live OS build and boot session against the record.

## Terminal sessions

An exec that requests a terminal gets a fresh pseudo-terminal. The supervisor allocates it outside App Sandbox, keeps the master, and starts the runner as the leader of a new session with the slave as its controlling terminal on fds 0-2. The runner is told to expect a terminal by an explicit `exec-tty` verb and refuses to start unless its stdio is exactly that: one read-write character device that is the controlling terminal of the session it leads, with its group in the foreground. Its fixed helper checks the same terminal from inside that session. A terminal controls at most one session, so the runner can't be handed the operator's, the gateway's or another exec's terminal. Each exec gets its own pty, never reused, and one sandbox may hold at most 16 at a time.

Inside App Sandbox the workload can read and write the terminal, read its attributes and window size, and receive the signals the line discipline sends (^C, ^\\, SIGWINCH). App Sandbox denies changing terminal attributes, the foreground process group and TIOCSTI on the slave, so raw mode, job control and input injection don't work; the supervisor disables the suspend characters for that reason. Resizing goes through the master in the supervisor.

Stopping an exec kills its process group and then every other live process in its session, including ones that left the group. Processes that create a new session are left to whole-UID cleanup at sandbox stop, as before. Source tests cover these terminal properties; they haven't yet been checked live in App Sandbox or added to qualification.

## Shortcuts that keep the checks

These skip repeated work without weakening a check. Each one is reviewed against the guarantee it touches.

- **Artifact hashing in the helper.** Before each launch, the helper checks the installed programs against the SHA-256 digests pinned in its root-owned configuration, and `codesign` checks the two app bundles. It remembers each result for the life of the helper process. The key is the file's device, inode, size, `mtime`, `ctime`, owner, group, mode and link count, read with `fstat` on the descriptor it would hash. For a bundle, the key is the `lstat` of every member. Any difference, or a new pinned digest, means a full re-hash, and every helper start hashes everything again. Changing a file's bytes changes its `ctime`, which only root can set back, through the clock or raw disk writes. The files and every directory above them are root-owned, and root is outside this model. The supervisor still hashes the runner, inherit helper, supervisor and preflight control itself at every launch.
- **Account verification on create.** `account::create` ends with the full `account::verify`. The launch that follows in the same fenced lease operation doesn't run it a second time. Start and restart always verify.
- **Domain removal.** While waiting for a booted-out user domain to disappear, the helper polls one `launchctl print system` snapshot with backoff. It counts the domain as absent only when the full proof agrees: an observer signature check, two snapshots and the observer check again. That's the same proof as before.
- **Per-launch evidence.** The supervisor hashes the programs a launch executes (runner, inherit helper and preflight control, about 0.2 MB) before the probe pair runs any of them, as before. It then hashes its own running executable and runs the helper's watcher challenge at the same time as the probe pair and capability inventory. The probe pair and the inventory still run in their old order. Each part produces the same evidence under the same nonce, and validation is unchanged.
- **Cleanup proof.** After the cleanup worker, the helper rechecks the UID's process inventory with backoff from 5 ms to 50 ms instead of every 50 ms. Its 5 s budget counts only the sleeps between inspections, as the former 100 polls of 50 ms did, so a slow inspection on a loaded host doesn't shorten the tolerance. The same complete, empty inventory decides.

## LaunchServices

A dedicated account has no GUI domain, so launchd refuses the unsandboxed control with error 125. That makes LaunchServices unreachable, and the sandbox's LaunchServices rule goes unmeasured. The claim rests on the mandatory null bootstrap port. If a future macOS lets the account launch apps, qualification measures the rule and records `measured_denied`.

## Gateway credential

Each supervisor gets a copy of the helper's client certificate and key, which are deleted after the sandbox stops. Without OIDC on the gateway, any CA-signed client certificate authenticates as a full user, so code that escapes into a supervisor account gets user access to the gateway.

`--gateway-endpoint` may name a remote host. `configure` and the helper log a warning when it isn't loopback, because every supervisor authenticates to that host with this certificate.

## Root install

`helper-admin.sh` runs under `/bin/sh` from a root-owned copy. It installs only a candidate that matches the reviewed manifest SHA-256.

## Accepted limitations

The project owner reviewed and accepted these limitations on 2026-10-14. A change that weakens any of their conditions needs a new review.

1. Mach rights are classified by ownership. The capability inventory accepts a right that the workload's own task created and owns. A RECEIVE-only name must have no senders; a RECEIVE and SEND name may have senders. Acceptance rests on three conditions:
   1. The launch chain passes no right to the workload except through special slots that are cleared or required empty. This is measured on 26.7.1 only; slots 7 and 8 are unreadable there.
   2. The bootstrap port is null for every probe child and workload, and the only external SEND right is the authenticated taskgated right. Both validators enforce this.
   3. The inventory doesn't prove that no outside task can send to a RECEIVE and SEND name. The kernel can't count outside senders, so this is an inference from conditions 1 and 2.
2. The base App Sandbox profile is accepted at runtime on probe results. Qualification measures `application.sb` and every create compares it with the record, but a host whose profile differs from the reviewed one still qualifies if the probes pass. CI compares the hash with `ci/reviewed-application-sb.txt`, which lists the reviewed builds 26 (25G241, 25G83), 15 (24G830) and 14 (23J631).
3. LaunchServices is unreachable and its rule is unmeasured, as described [above](#launchservices). That's why the null bootstrap port is mandatory.
4. The inventory admits exactly one clock and one semaphore kernel right, as measured on 26.7.1.
5. The helper has Full Disk Access. Directory Services requires it to delete sandbox accounts. TCC then no longer limits what the root helper can read.
6. A UID reset leaves old temporary folders. After `uninstall --remove-state`, a sandbox with a reused UID owns its predecessor's `/private/var/folders` entry, which root can't delete or reassign; see the [account lifetime limit](operations.md#account-lifetime-limit). App Sandbox denies the sandbox access to it, as checked live on 26.7.1.
