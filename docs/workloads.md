<!-- rumdl-disable MD013 -->

# Running workloads

A workload is a native macOS process in App Sandbox, so some things work differently from a Linux OpenShell sandbox. These results are from macOS 26.7.1 (25G241) with the OpenShell v0.1.3 CLI and gateway.

## Commands

- `exec --tty`, the automatic TTY when stdin is a terminal, and `ssh -t` get a canonical-mode terminal: line editing, ^C, ^D and window size work. App Sandbox denies changing terminal attributes, so raw mode, job control and full-screen programs don't. `stty` fails even to print the settings, because App Sandbox also denies reading the line discipline (`TIOCGETD`); `tput cols` and `tput lines` work. See [terminal sessions](security-model.md#terminal-sessions).
- Commands run under `/bin/sh -c`, and a login-shell request doesn't add `-l`, because App Sandbox denies reading `/etc/profile`. `~/.profile` isn't sourced; source it in the command if you keep one.
- `exec --workdir DIR` becomes `cd DIR && ...` in the shell. The driver confines only the starting directory to the app container, so any directory App Sandbox lets the account enter works, including `/tmp`. App Sandbox, not the working directory, is the boundary.
- `sandbox connect` attaches to the main process's stdin and stdout through pipes. There's no terminal, so line editing, full-screen programs and window resizing don't work.
- App Sandbox refuses to run setuid programs, so `ps` fails with `Operation not permitted`.

## Files

- `HOME` is the account's app container, `.../Library/Containers/com.nvidia.openshell.appsandbox.runner/Data`. The workload can write there.
- Writes to `/tmp` and `/private/tmp` are denied. Use `$TMPDIR`, which points into the container.
- The operator's home isn't readable. Some system files, such as `/etc/hosts`, are readable; others, such as `/etc/profile`, aren't.
- `sandbox upload` works. `sandbox download` fails with the v0.1.3 CLI, because it runs GNU `realpath -e`, which macOS `realpath` doesn't support.
- `scp`, `sftp` and editor remotes need SFTP, which isn't supported.

## Files the workload writes can't be executed

App Sandbox quarantines every file the workload creates, including files written by `sandbox upload`, and refuses to execute them. A binary compiled in the sandbox, a copied system binary and a `#!` script all fail with `Operation not permitted` (exit 126). The workload can't remove the `com.apple.quarantine` attribute.

Run scripts through their interpreter instead, for example `sh build.sh` or `python3 tool.py`. Every program you run directly must come from the system or the Command Line Tools.

## Apple toolchains

The developer shims in `/usr/bin` (`clang`, `git`, `python3`, `swift`) run `xcrun`, which fails with `xcrun: error: cannot be used within an App Sandbox.` When the Command Line Tools are installed and pass the helper's ownership check, `PATH` puts `/Library/Developer/CommandLineTools/usr/bin` first and `SDKROOT` names their SDK, so plain `clang`, `git`, `python3`, `swift` and `make` run:

```bash
openshell --gateway appsandbox sandbox exec demo -- clang -c hello.c -o hello.o
```

If the tools are missing or fail the check, `PATH` is `/usr/bin:/bin:/usr/sbin:/sbin` and these commands fail as above; the helper log names the path that failed. See [workload environment](request-profile.md#workload-environment). A binary that clang links can't be run, as described [above](#files-the-workload-writes-cant-be-executed).

## Network and ports

- There's no network: outbound connections and DNS fail, and there's no proxy, so providers and inference routing aren't reachable. A policy with network rules is rejected at create.
- The workload can't listen on any port.
- The CLI and gateway accept `forward start`, `create --forward`, `forward service`, `service expose` and `create --expose`, and list the forward or service as running. Every connection through it fails with `native offline boundaries do not support port forwarding`. The gateway handles forwards and exposures without asking the driver, so the driver can't reject them at create. Remove them with `forward stop` and `service delete`.
- A live `policy update` that adds network rules is recorded but gives the workload no network, and the next start fails until the admitted policy is set again. See [policy revisions](operations.md#policy-revisions).

## Accounts

Every create that passes the driver's validation uses one of the 1,000 dedicated accounts, even if the launch fails later. Test, benchmark and probe runs use one per create too. See the [account lifetime limit](operations.md#account-lifetime-limit).
