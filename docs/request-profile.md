<!-- rumdl-disable MD013 -->

# Admitted request profile

`appsandbox:native` selects native macOS execution with optional mediated HTTP(S) networking. `appsandbox:offline` rejects initial network rules and service ports. Neither pulls an OCI image. An explicit version-1 policy is required; `deploy/native-policy.yaml` retains the earlier offline policy as a compatibility example.

Main and exec commands can use pipes or a controlling PTY, including raw terminal controls and job control. Omitting the command starts `/bin/sh`. Login-shell requests retain the platform environment and do not source `/etc/profile` automatically.

Filesystem read-only/read-write paths and `include_workdir` become deterministic, root-signed per-generation restrictions. `/sandbox` maps to the app container. Mandatory denials protect supervisor state, other account homes and installed code. Paths must be absolute, bounded and free of traversal/control characters. App Sandbox and DAC can restrict them further. Identity overrides, hard Linux Landlock, Linux namespaces, custom platform config, unregistered middleware and portable CPU/memory/GPU requests are rejected.

Launch requires `include_workdir: true` because the paired probes prove writable
container access. Alpha8 also admits narrower read grants, for
example `read_only: [/Library/Developer/CommandLineTools]` and `read_write: [/sandbox]`.
Its fixed runtime prerequisites include `/System`, `/usr`, `/bin` and `/sbin`.
The root directory itself remains readable so dyld can use it as an `openat`
base; this literal grant does not admit its descendants. Removing `/` adds an explicit read/execute denial
outside the admitted paths. Signed kernel tests verify inherited child execution,
allowed data access and refusal of an ordinary file
outside those grants. Alpha7 retains its root-read admission requirement; the
new admission path needs the complete updated runtime installed together.

Development after Alpha8 removes the supervisor executable from workload read
grants. The root helper verifies its bytes outside App Sandbox and seals its
protected path into the launch proof. The runner checks the kernel-reported
supervisor path alongside its existing process and ancestry checks. Workload
reads and execution of that executable are denied even with `/` in the policy.
Alpha8 still requires the earlier supervisor read grant. Launch proof v2 needs
the complete matching helper and runtime; older proofs are rejected.
An Alpha8 supervisor entry can remain visible in a retained stored policy after
upgrade. It is accepted for compatibility but cannot override the generated
supervisor denial. See the [roadmap](roadmap.md) for publication status.

With `/` present, Apple's base read restrictions and the driver's mandatory
denials still apply. Historical records remain readable for stop/delete after
an upgrade.

With initial network rules, the workload can reach only its root-reserved explicit CONNECT proxy. OpenShell evaluates endpoint/binary rules, TLS and provider rewriting there. The adapter publishes proxy routing, a public CA bundle and prepared provider placeholders for workloads. Caller proxy settings cannot replace the managed route. Direct sockets, UDP, direct DNS and Unix socket bypasses remain denied.

## Native driver options

Both gateway and driver must enable the existing `allow_driver_config` gate. External resource attachments must also satisfy the existing admission labels. The CLI accepts a driver-keyed JSON object; the gateway passes only the `appsandbox` block to this driver:

```json
{
  "appsandbox": {
    "service_ports": [8080],
    "allow_host_network_services": true,
    "mounts": [
      {"source": "/Users/Shared/project", "destination": "project", "read_only": true}
    ],
    "limits": {
      "max_processes": 128,
      "max_open_files": 1024,
      "max_resident_bytes": 1073741824,
      "max_cpu_time_millis": 60000
    }
  }
}
```

Pass this object with `--driver-config-json`. Keep the matching opted-in configuration while resources using caller configuration are retained: the driver revalidates those records at startup. Delete those resources and wait for cleanup before restoring restrictive gates. Unknown keys are rejected. At most 32 service ports and 32 nonoverlapping container-relative mount destinations are admitted. Sources must exist and cannot resolve into control-plane paths. These are native path grants with container-relative links, not kernel mounts. Read-only sources carry explicit write denials. Existing unrelated destinations are never overwritten, and publication never follows workload-created directory symlinks.

Service ports require explicit `allow_host_network_services: true` because macOS localhost rules allow wildcard binding and host-interface ingress. Forwarding accepts only configured IPv4 localhost destinations and verifies the connected server socket's UID. The host network namespace remains shared; see [scope limits](parity.md#scope-and-external-gaps). Portable `--cpu`, `--memory` and GPU/CDI requests remain unsupported. Native limits are per-process kernel rlimits plus a sampled workload-account watchdog (supervisor excluded), with the weaker guarantees described in the parity matrix.

## Workload environment

Create-time `--env` and `--env-from` settings apply to the main process and every exec, including after restart. Sandbox settings override template settings, and exec settings override the create-time settings. Managed proxy routing and trust variables take precedence over caller values; prepared provider placeholders are snapshotted for each new exec. Each caller environment is limited to 128 entries and 32 KiB. Platform identity, home, path, temporary directory, toolchain settings, loader controls, and supervisor/SSH credential namespaces are reserved. Values never appear in admission errors. These settings belong to the workload and are never installed in the supervisor process.

Every command gets `HOME` set to the account's app container, plus `PATH`, `USER`, `LOGNAME` and `LANG`. The `/usr/bin` developer shims (`clang`, `git`, `python3`, `swift`) run `xcrun`, which refuses to run in App Sandbox. So when the Command Line Tools are installed at `/Library/Developer/CommandLineTools`, `PATH` puts their `usr/bin` ahead of the system tools, `DEVELOPER_DIR` names that directory, and `SDKROOT` names its `SDKs/MacOSX.sdk`. Then `clang`, `git`, `python3`, `swift` and `make` resolve to the tools, and clang compiles against the SDK without `xcrun`.

The helper checks at every launch, and the supervisor checks again, that root owns the tools' directory, its ancestors, `usr/bin`, each program there and what each link there points to, and the SDK directory, and that none of them is writable by group or others. If the tools are missing or fail the check, `PATH` is `/usr/bin:/bin:/usr/sbin:/sbin`, and the helper log names the path that failed. Files deeper in the tree, such as SDK headers, aren't checked. An Xcode developer directory chosen with `xcode-select` isn't used. Immediately before workload execution, the authenticated runner prepends its sealed bundle directory to this path for `realpath` compatibility. The supervisor and preflight environments retain the fixed system/toolchain path.

## Host resource admission

Native mounts and explicit host filesystem grants have no trusted label resolver.
They are rejected while `resource_admission.enabled` is true, independently of
`allow_driver_config`. An administrator must explicitly disable resource admission
on both gateway and driver to permit those attachments. Native runtime prerequisites,
container-relative `/sandbox` paths, and the legacy fixed offline envelope do not
attach a new host resource. Virtual grants that resolve outside the container are
rejected before signing, including an escaping symlink above a missing path.

Use the common sampled CPU-time/RSS budget fields with the patched gateway for
portable discovery of the watchdog's actual guarantees. CPU-time budgets use
millisecond precision; resident-memory budgets must be at least 1 MiB. Supplying
an axis in both typed resources and driver configuration is rejected.
