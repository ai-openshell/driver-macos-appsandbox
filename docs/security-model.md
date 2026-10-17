<!-- rumdl-disable MD013 -->

# Security model

Report vulnerabilities as described in [SECURITY.md](../SECURITY.md), not in public issues.

## The operator account controls every sandbox

The root helper listens on `/private/var/lib/os-asb/run/control.sock` and authenticates callers only by UID. Any process running as the operator UID can create, start, stop and delete all sandboxes.

## Per-sandbox accounts

Each sandbox gets a hidden account with login disabled. Its supervisor runs as that UID outside App Sandbox. Every workload command runs inside the signed App Sandbox runner with no bootstrap port, so the workload can't look up any XPC service. Stop and delete clean up by UID and verify that no process remains.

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
2. The base App Sandbox profile is accepted at runtime on probe results. Qualification measures `application.sb` and every create compares it with the record, but a host whose profile differs from the reviewed one still qualifies if the probes pass. CI compares the hash with `ci/reviewed-application-sb.txt`, which lists only 26.7.1 (25G241).
3. LaunchServices is unreachable and its rule is unmeasured, as described [above](#launchservices). That's why the null bootstrap port is mandatory.
4. The inventory admits exactly one clock and one semaphore kernel right, as measured on 26.7.1.
5. The helper has Full Disk Access. Directory Services requires it to delete sandbox accounts. TCC then no longer limits what the root helper can read.
6. A UID reset leaves old temporary folders. After `uninstall --remove-state`, a sandbox with a reused UID owns its predecessor's `/private/var/folders` entry, which root can't delete or reassign; see the [account lifetime limit](operations.md#account-lifetime-limit). App Sandbox denies the sandbox access to it, as checked live on 26.7.1.
