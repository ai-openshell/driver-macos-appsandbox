<!-- rumdl-disable MD013 -->

# Security model

Report vulnerabilities as described in [SECURITY.md](../SECURITY.md), not in public issues.

## Before you rely on this

This is alpha software and has had no independent security review. Everything below was written and reviewed by the project's own authors, and the accepted limitations at the end were accepted by the project owner, not by an outside party. Decide with these facts in hand:

- **It shares the host kernel.** App Sandbox and a dedicated account restrict a workload; they are not a VM boundary. A macOS kernel or sandbox vulnerability reaches the host, and Apple's base profile (`application.sb`) can widen with a point release. Qualification then runs on probe results, and only CI compares the profile with a reviewed hash (accepted limitation 2).
- **Workloads share the host network stack.** Loopback is the host's loopback. Opted-in service ports can conflict with host services and be reached by other local and network clients. Outbound traffic goes through an explicit proxy that applications must honor; the signed profile denies direct sockets, but this is not Linux network namespace isolation.
- **Resource limits are sampled.** The watchdog samples every 100 ms and can overshoot. There is no hard memory or CPU quota, and the driver rejects portable CPU, memory and GPU requests rather than pretending to enforce them.
- **The root helper is a large trusted component.** It runs as root, holds Full Disk Access, and trusts any process running as the operator UID. Anything that runs as that user controls every sandbox. Don't run it on a Mac that holds data you can't afford to expose to that user.
- **Gateway access follows from escape.** Code that escapes into a supervisor account holds a gateway client certificate (see [Gateway credential](#gateway-credential)).
- **Validation is narrow.** Installed coverage is one physical Mac: Alpha12 and historical Alpha8 on 26.7.2 (25G332), and older releases on 26.7.1 (25G241). The exact features and source identities are recorded in [driver parity](parity.md#validation). Treat other hosts as untested.

Suitable today: evaluating the design, running your own agents on a Mac you administer, and hardening work with the authors. Not suitable: hosting untrusted third-party code, multi-tenant use, or machines with regulated data, until an independent review and wider validation exist.

## The operator account controls every sandbox

The root helper listens on `/private/var/lib/os-asb/run/control.sock` and authenticates callers only by UID. Any process running as the operator UID can create, start, stop and delete all sandboxes.

## Per-sandbox accounts

Each sandbox gets a hidden account with login disabled. Its supervisor runs as that UID outside App Sandbox. Every workload command runs inside the signed App Sandbox runner with no bootstrap port, so the workload can't look up any XPC service. Stop and delete clean up by UID and verify that no process remains.

Delete returns once the helper's Stop has killed, or proven absent, every process of the UID. For a running sandbox that means `launchctl bootout` of its user domain, a fresh fenced cleanup worker and an empty, complete UID process inventory. For a sandbox that is already stopped and has no live launcher, Stop verifies the account and takes the empty inventory, with no bootout or worker, as Delete always did. If that Stop fails, for example because an earlier delete already removed the account, Delete runs the helper's whole Delete before it returns, as it did before this change; that path first recovers a completed removal.

Removing the directory account and retiring the lease finish after that, in the background. Until they finish, the sandbox stays listed with `deleting` set, its name stays taken and its UID stays leased. A failed background cleanup stays in Deleting and is retried with backoff (2 s, doubling to at most 5 min). The sandbox reports it as a `CleanupFailed` condition, and the driver sends one `CleanupFailed` warning event per failure. A restarted driver forgets the backoff and makes its usual single attempt.

The helper runs different sandboxes' operations at the same time. Directory Services work is the exception: account creation, verification, removal and UID allocation take one host-wide lock, a mutex plus `flock` on the root-only `state/directory.lock` that the daemon and its root workers share. `dscl` reads and writes one attribute at a time, so without the lock one sandbox's verification could see another's records half-written and fail with DataLoss.

## The isolation backend socket

The supervisor process also serves the App Sandbox isolation backend, which OpenShell's pinned supervisor code with the tracked native listener patch drives over OpenShell's `IsolationBackend` and `SandboxProtocol` services. It listens on `backend.sock` in the sandbox's runtime directory, which only the sandbox account can enter. Connections use TLS 1.3 with a certificate generated for this launch alone. Every call must carry the gateway-signed Sandbox Protocol bearer for this sandbox, generation and credential epoch, checked against the gateway keys in the protected launch document. The workload runs as the same UID but never receives that bearer, and App Sandbox denies it Unix socket connections.

The backend refuses an attach whose filesystem policy differs from the root-signed execution grants, unadmitted forwarding, an agent timeout, and suspend or resume. Provider placeholders and files are accepted only inside an admitted mediated-network envelope. It starts no workload before Attach, Confirm and StartAgent; Confirm collects and validates the launch evidence below. The confirmation it returns binds the generation, session, workload identity, resource claims (runner and policy digests, container path) and a digest of the launch descriptor.

## Native assurance

Host qualification requires full System Integrity Protection, Authenticated Root
enabled and Full Disk Access for the helper. It opens `/` once and queries that
descriptor for an APFS root mount with the root-filesystem, snapshot and
read-only flags. The complete kernel capability response must include a valid,
set sealing-state bit; Authenticated Root supplies the sealed-boot policy.
Incomplete responses or failed queries refuse qualification.

The full suite runs once per host at [qualification](operations.md#host-qualification). A sandbox becomes Ready only after its own launch evidence passes and binds to that record. Each launch checks:

- the launch proof;
- the hashes of the runner, inherit helper, supervisor and preflight control;
- a probe pair that compares an unsandboxed control with the sandboxed runner for file, network and container access and inherited file descriptors;
- the runner's standard I/O: supervisor pipes, or for a terminal exec a fresh pseudo-terminal that is the controlling terminal of the runner's own session;
- the capability inventory: a null bootstrap port, a single authenticated taskgated right, exactly one clock and one semaphore kernel right, and denied process control;
- a watcher challenge that proves the helper watches this supervisor;
- the live OS build and boot session against the record.

The following launch-proof v2 behavior ships in Alpha12, whose exact bundle
passed host qualification and selected installed acceptance.
Alpha8 reads the supervisor executable during runner authentication; see
[release scope](parity.md#published-alpha12).

The root helper verifies the supervisor executable against its pinned SHA-256
before launch. Launch proof v2 seals the digest of that executable's canonical,
root-owned path, whose ancestors cannot be changed by the workload. The runner
compares the raw kernel-reported executable path with this binding, alongside
the existing proof-file authority, PID, birth time, credentials, ancestry and
self/inherit executable hashes. It never opens the supervisor executable.
Executing another program in the same parent process changes the observed path
and fails the check. The supervisor still hashes its own executable during
confirmation. Workload reads and execution of the supervisor file are explicitly
denied, including under broad filesystem grants. As with installed-binary
verification, this relies on root remaining outside the threat model.

## Terminal sessions

A main process or exec that requests a terminal gets a fresh pseudo-terminal. The supervisor allocates it outside App Sandbox, keeps the master, and starts the runner as the leader of a new session with the slave as its controlling terminal on fds 0-2. The runner is told to expect a terminal by an explicit `exec-tty` verb and refuses to start unless its stdio is exactly that: one read-write character device that is the controlling terminal of the session it leads, with its group in the foreground. Its fixed helper checks the same terminal from inside that session. A terminal controls at most one session, so the runner can't be handed the operator's, the gateway's or another exec's terminal. Each process gets its own pty, never reused, and one sandbox may hold at most 16 at a time.

Inside App Sandbox the workload can read/write its terminal, change termios, read line discipline and window size, and select the foreground process group. The allowlist enumerates only the Darwin ioctls needed for these controls. TIOCSTI is explicitly denied, including on other devices. Suspend characters are retained for shell job control. Resizing also works through the supervisor's master descriptor.

Stopping an exec kills its process group and then every other live process in its session, including ones that left the group. Processes that create a new session are left to whole-UID cleanup at sandbox stop, as before. Source tests and disposable signed App Sandbox probes cover these controls. Installed coverage for these controls is recorded in [validation](parity.md#validation).

## Workload compatibility tools

Create-time environment maps travel in the protected helper launch document and are validated independently by the manager, root helper and executor. They never enter the supervisor's process environment. The helper's idempotency digest covers the merged environment, terminal selection and foreground attachment flag, so changing these inputs cannot replay an existing generation.

The signed bundle includes `realpath` and `appsandbox-sftp`, both with empty optional entitlements. The bundle signature and closed installation manifest cover their bytes. The authenticated inheritance trampoline prepends only its own bundle directory to the workload PATH after validating the fixed baseline and closing launch-proof descriptors.

SFTP is launched through the same executor and signed runner as other workload commands. It receives pipe stdio, no supervisor credential, and an app-container directory descriptor. Each path component is opened with `O_NOFOLLOW`; directory components also require `O_DIRECTORY`. The server never traverses a symlink, and no filesystem request runs in the unsandboxed supervisor. Standard rename uses `NOREPLACE`, permissions mask out setuid/setgid/sticky bits, and special-file opens fail without blocking. The protocol limits each session to 256 handles and packets to 256 KiB.

## Per-generation policy and network transport

The root helper copies only its verified immutable runner template into a root-owned generation directory, generates deterministic bounded entitlements and signs the copied bundle. It hashes the resulting runner and execution forms into the authenticated descriptor and launch proof. The inherited helper and bundled workload tools retain their sealed signatures. Policy input never becomes executable SBPL syntax: paths are validated and encoded as string literals. Signed grants always exclude supervisor state and other account homes, deny modification of installed code, and deny mount syscalls.

The helper reserves the broker port on all IPv4 interfaces and retains a copy until account cleanup. SBPL localhost also matches host-interface addresses; a loopback-only reservation would permit another user to bind the same allowed port elsewhere. Before starting any workload, the permanently dropped supervisor probes wildcard and every current IPv4 interface with all combinations of `SO_REUSEADDR`/`SO_REUSEPORT`. Every bind must return `EADDRINUSE`; a same-UID rootless listener fails this check. This measures the root socket's cross-UID reservation rather than assuming wildcard exclusivity. Apple's [XNU bind implementation](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/netinet/in_pcb.c) distinguishes socket-owner UIDs; the live controls remain authoritative. The peer resolver accepts only loopback clients and loopback local addresses, and rejects the unsandboxed supervisor as a workload principal. The supervisor receives the authenticated descriptor and listener, makes it CLOEXEC before threads start, and uses OpenShell's existing policy/TLS proxy. Every direct proxy request requires a per-generation authorization value and a kernel-resolved client socket tuple, dedicated UID, PID birth and executable path. Same-UID parent edges and executable ancestors are inspected and rechecked, stopping before the unsandboxed supervisor. Ambiguous or unavailable evidence denies the request. Proxy identity validation requires a digest for the executable and every supplied ancestor before policy evaluation. Mutable executable files have no trusted digest and are refused, including for endpoint rules without binary filters. The socket and broker credentials are never passed as inherited workload descriptors; only the intentional proxy URL is published.

The signed network envelope denies outbound traffic other than the assigned, fully reserved IPv4 broker port, UDP/direct DNS, Unix sockets and unadmitted service ports. The workload's proxy environment cannot widen those kernel permissions. Service ports require explicit host-network opt-in: macOS localhost rules allow wildcard binding and connections addressed to host interfaces. They do not create a private guest network. Forwarding separately authenticates its protocol caller and verifies the actual connected server socket belongs to the dedicated account, preventing a different host user's listener from receiving forwarded traffic.

Provider snapshots contain prepared workload values; real broker-side credential state remains in the supervisor. Public CA/provider files use no-follow directory descriptors, fresh publication namespaces and atomic renames. Per-process rlimits and the sampled account watchdog are described with their enforcement limits in [the parity matrix](parity.md); portable hard aggregate resource capabilities remain false.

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

`helper-admin.sh` runs under `/bin/sh` from a root-owned copy. It installs only a candidate that matches the manifest SHA-256 passed to it. `install.sh` and the manual steps compute that value from the downloaded bundle, so by default the check ties the install to that download and is not an independent review. An administrator who needs one passes the installation manifest SHA-256 from the release notes and compares the staged `helper-admin.sh` with its published hash.

## Accepted limitations

The project owner reviewed and accepted these limitations on 2026-10-14. A change that weakens any of their conditions needs a new review.

1. Mach rights are classified by ownership. The capability inventory accepts a right that the workload's own task created and owns. A RECEIVE-only name must have no senders; a RECEIVE and SEND name may have senders. Acceptance rests on three conditions:
   1. The launch chain passes no right to the workload except through special slots that are cleared or required empty. This is measured on macOS 26.7.1 (25G241) only; slots 7 and 8 are unreadable there.
   2. The bootstrap port is null for every probe child and workload, and the only external SEND right is the authenticated taskgated right. Both validators enforce this.
   3. The inventory doesn't prove that no outside task can send to a RECEIVE and SEND name. The kernel can't count outside senders, so this is an inference from conditions 1 and 2.
2. The base App Sandbox profile is accepted at runtime on probe results. Qualification measures `application.sb` and every create compares it with the record, but a host whose profile differs from the reviewed one still qualifies if the probes pass. CI compares the hash with `ci/reviewed-application-sb.txt`, which lists the reviewed builds 26 (25G241, 25G83), 15 (24G830, 24H232) and 14 (23J631).
3. LaunchServices is unreachable and its rule is unmeasured, as described [above](#launchservices). That's why the null bootstrap port is mandatory.
4. The inventory admits exactly one clock and one semaphore kernel right, as measured on 26.7.1.
5. The helper has Full Disk Access. Directory Services requires it to delete sandbox accounts. TCC then no longer limits what the root helper can read.
6. A UID reset leaves old temporary folders. After `uninstall --remove-state`, a sandbox with a reused UID owns its predecessor's `/private/var/folders` entry, which root can't delete or reassign; see the [account lifetime limit](operations.md#account-lifetime-limit). App Sandbox denies the sandbox access to it, as checked live on 26.7.1.
