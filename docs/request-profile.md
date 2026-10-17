<!-- rumdl-disable MD013 -->

# Admitted request profile

The driver admits one request shape:

- The image is `appsandbox:offline`. No OCI image is pulled.
- An explicit command runs detached, without a TTY. Exec sessions may request a terminal; the main process can't yet.
- Commands run under `/bin/sh -c`, and a login-shell request doesn't add `-l`. App Sandbox denies reading `/etc/profile`, so a login shell printed `/bin/sh: /etc/profile: Operation not permitted` on every exec, upload and download, and the `path_helper` it runs would reorder `PATH`. The baseline environment stands in for the login environment; source `~/.profile` in the command if you keep one in the container.
- The policy is exactly `deploy/native-policy.yaml`. Writes are allowed only under `/private` and `/dev`, mounts are denied, and there's no network. App Sandbox and file permissions restrict access further. Omitting `landlock` is accepted; requiring Linux Landlock is rejected.

The driver rejects caller-supplied environment variables, workload identity overrides, driver or platform configuration, CPU, memory and GPU requests, network policies and middleware, provider credentials, a terminal for the main process, SFTP and host loopback forwarding. A create without `--policy` is rejected. [Running workloads](workloads.md) describes how admitted workloads differ from Linux sandboxes.

The [quick start](../README.md#5-create-a-sandbox) shows a create command that fits this profile.

## Workload environment

Every command gets `HOME` set to the account's app container, plus `PATH`, `USER`, `LOGNAME` and `LANG`. The `/usr/bin` developer shims (`clang`, `git`, `python3`, `swift`) run `xcrun`, which refuses to run in App Sandbox. So when the Command Line Tools are installed at `/Library/Developer/CommandLineTools`, `PATH` puts their `usr/bin` first, `DEVELOPER_DIR` names that directory, and `SDKROOT` names its `SDKs/MacOSX.sdk`. Then `clang`, `git`, `python3`, `swift` and `make` resolve to the tools, and clang compiles against the SDK without `xcrun`.

The helper checks at every launch, and the supervisor checks again, that root owns the tools' directory, its ancestors, `usr/bin`, each program there and what each link there points to, and the SDK directory, and that none of them is writable by group or others. If the tools are missing or fail the check, `PATH` is `/usr/bin:/bin:/usr/sbin:/sbin`, and the helper log names the path that failed. Files deeper in the tree, such as SDK headers, aren't checked. An Xcode developer directory chosen with `xcode-select` isn't used.
