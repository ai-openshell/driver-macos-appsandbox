# Native C compilation

Use an existing Ready App Sandbox and the CLI from its matched release. With
Command Line Tools installed, the driver places their real executables first
in `PATH`; `/usr/bin/clang` uses `xcrun`, which refuses to run in App Sandbox.
The filesystem policy must also admit the toolchain and SDK; `PATH` does not
grant file access. See [request admission](../../docs/request-profile.md) when
using narrower grants.

```sh
cli=/absolute/path/to/bundle/bin/openshell
"$cli" --gateway appsandbox sandbox upload demo hello.c hello.c
"$cli" --gateway appsandbox sandbox exec demo --no-tty --no-login-shell -- \
  clang hello.c -o hello
"$cli" --gateway appsandbox sandbox exec demo --no-tty --no-login-shell -- ./hello
```

Expected output: `HELLO_APPSANDBOX`. The generated Mach-O executable inherits
App Sandbox. This compile/run sequence passed on Alpha7 with macOS 26.7.2.
See [Pi](../pi/README.md) for a retained interactive coding-agent sandbox, or
the [quick start](../../README.md#5-create-a-sandbox) for an offline lifecycle.
For a generated client that needs the managed proxy, follow
[Networked generated tools](../../docs/workloads.md#networked-generated-tools).
