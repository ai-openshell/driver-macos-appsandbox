<!-- rumdl-disable MD013 -->

# Running workloads

A workload is a native macOS process in App Sandbox, so some things work differently from a Linux OpenShell sandbox. The base profile was qualified on macOS 26.7.1 (25G241). The parity additions described below also require installing the rebuilt candidate; see [validation status](parity.md#validation).

## Commands

- `exec --tty`, automatic TTY selection and `ssh -t` use a controlling PTY. The new signed profile admits raw termios, line discipline reads, foreground process groups and window size controls. TIOCSTI input injection remains denied; see [terminal sessions](security-model.md#terminal-sessions).
- Commands run under `/bin/sh -c`, and a login-shell request doesn't add `-l`, because App Sandbox denies reading `/etc/profile`. `~/.profile` isn't sourced; source it in the command if you keep one.
- `exec --workdir DIR` becomes `cd DIR && ...` in the shell. The driver confines only the starting directory to the app container, so any directory App Sandbox lets the account enter works, including `/tmp`. App Sandbox, not the working directory, is the boundary.
- `sandbox connect` uses the terminal selected at create. Use `create --tty` for a terminal and resizing, or `--no-tty` for separate stdout/stderr pipes. Foreground create is accepted. An omitted command starts `/bin/sh`.
- App Sandbox refuses to run setuid programs, so `ps` fails with `Operation not permitted`.

## Files

- `HOME` is the account's app container, `.../Library/Containers/com.nvidia.openshell.appsandbox.runner/Data`. The workload can write there.
- Writes to `/tmp` and `/private/tmp` are denied. Use `$TMPDIR`, which points into the container.
- The operator's home isn't readable. Some system files, such as `/etc/hosts`, are readable; others, such as `/etc/profile`, aren't.
- Upload and download use the stock CLI. The signed bundle supplies `realpath -e -- PATH`, which resolves existing paths and symlinks for the CLI's workspace escape check.
- SFTP runs a bundled server inside the same App Sandbox through the signed runner. `/` is the app container, and file and directory handles are rooted there. Parent traversal and symlink traversal are rejected, including directory symlinks; listing, creating and reading symlinks is supported. Handles and packet sizes are bounded. Modern `scp` can use this SFTP subsystem. Editor remotes may still require networking, executable downloads or raw terminals, subject to the native network and toolchain limits below.

## Generated executables

The signed profile prevents newly created workspace files from acquiring quarantine. A compiled Mach-O executable, a copied binary or a `#!` script can execute and inherits the complete sandbox. Existing quarantine attributes are preserved; uploaded files that already carry quarantine are not silently dequarantined. SFTP never grants a path outside its container root.

## Apple toolchains

The developer shims in `/usr/bin` (`clang`, `git`, `python3`, `swift`) run `xcrun`, which fails with `xcrun: error: cannot be used within an App Sandbox.` When the Command Line Tools are installed and pass the helper's ownership check, `PATH` puts `/Library/Developer/CommandLineTools/usr/bin` first and `SDKROOT` names their SDK, so plain `clang`, `git`, `python3`, `swift` and `make` run:

```bash
openshell --gateway appsandbox sandbox exec demo -- clang -c hello.c -o hello.o
```

If the tools are missing or fail the check, `PATH` is `/usr/bin:/bin:/usr/sbin:/sbin` and these commands fail as above; the helper log names the path that failed. See [workload environment](request-profile.md#workload-environment). Newly linked programs run under the same inherited App Sandbox.

## Network and ports

`appsandbox:native` with initial network rules publishes authenticated HTTP(S)/CONNECT proxy variables and a public CA bundle. OpenShell policy, TLS inspection and credential rewriting apply in the supervisor. Prepared provider placeholders and provider files are published safely for new commands. Applications must honor an explicit proxy; direct TCP, UDP and DNS remain denied.

Native service ports require `allow_host_network_services: true` in the gated driver configuration. These ports share host interfaces and can be reached by host clients; they are not guest-private loopback. The backend forwards only to an admitted port whose actual server socket belongs to this sandbox. The gateway currently cannot pre-admit the port or scope itself; see the [upstream contract limitations](parity.md#scope-and-external-gaps).

An offline-created generation has no broker envelope. A later network policy cannot manufacture that kernel permission. Filesystem revisions likewise must match the grants signed at create; see [policy revisions](operations.md#policy-revisions).

Native path mappings and explicit resource watchdog budgets are documented in [request admission](request-profile.md). Portable hard CPU/memory limits and GPU/CDI remain unsupported.

## Accounts

Every create that passes the driver's validation uses one of the 1,000 dedicated accounts, even if the launch fails later. Test, benchmark and probe runs use one per create too. See the [account lifetime limit](operations.md#account-lifetime-limit).
