<!-- rumdl-disable MD013 -->

# Running workloads

A workload is a native macOS process in App Sandbox. Use the complete release
named in the [quick start](../README.md#quick-start). Its installed coverage is
recorded in [validation](parity.md#validation); an implementation feature does
not by itself establish that every application works.

## Examples

For complete working examples, see [Pi](../examples/pi/README.md),
[native C compilation](../examples/native/README.md) and
[MCP tool policy](../examples/mcp/README.md). Pi's example retains its
interactive terminal and makes its allowed REST path visible in `openshell term`.

## Commands

- `exec --tty`, automatic TTY selection and `ssh -t` use a controlling PTY. The signed profile admits raw termios, line discipline reads, foreground process groups and window size controls. TIOCSTI input injection remains denied; see [terminal sessions](security-model.md#terminal-sessions).
- Commands run under `/bin/sh -c`, and a login-shell request doesn't add `-l`, because App Sandbox denies reading `/etc/profile`. `~/.profile` isn't sourced; source it in the command if you keep one.
- `exec --workdir DIR` becomes `cd DIR && ...` in the shell. Commands initially start in the app container; an explicit directory change remains subject to App Sandbox. Entering a readable path does not grant permission to write there.
- `sandbox connect` uses the terminal selected at create. Use `create --tty` for a terminal and resizing, or `--no-tty` for separate stdout/stderr pipes. Foreground create is accepted. An omitted command starts `/bin/sh`.
- App Sandbox refuses to run setuid programs, so `ps` fails with `Operation not permitted`.

## Files

- `HOME` is the account's app container, `.../Library/Containers/com.nvidia.openshell.appsandbox.runner/Data`. The workload can write there.
- Writes to `/tmp` and `/private/tmp` are denied. Use `$TMPDIR`, which points into the container.
- The operator's home isn't readable. System-file access depends on both App Sandbox and the signed filesystem policy; narrow policies can deny `/etc/hosts` too. `/etc/profile` remains unavailable to login shells.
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
With a narrow filesystem policy, the tool executables and SDK also need admitted
read grants. A `PATH` entry alone does not grant access to those files.

## Network and ports

REST policies support explicit `rules: [{allow: {method: POST, path: /v1/responses}}]`
instead of an `access` preset. Apply the same restrictions to attached provider
profiles, because their endpoints also contribute grants to the effective policy.
`policy get NAME --full -o json` includes both layers.

`allowed_ips` is a destination-address control, separate from REST method/path
and MCP tool rules. A host resolving to a private address needs the explicit
exception permitted by the matched proxy; that exception does not skip its
application rules. Loopback and link-local destinations remain blocked. In
`openshell --gateway appsandbox term`, inspect the selected sandbox's full rule,
not only its IP list. The [Pi example](../examples/pi/README.md#inspect-the-policy-and-reconnect)
shows the explicit `POST /v1/responses` rule.

The shared supervisor also supports `protocol: mcp`, with JSON-RPC method rules
and `params.name` matching for tool calls. The native driver uses that same
proxy and requires clients to honor it. The [MCP example](../examples/mcp/README.md)
uses system curl and a read-only host fixture to demonstrate one allowed and
one denied tool call, with explicit rules and full-policy inspection. Its
recorded Alpha8 result applies to that client, fixture and protocol revision.
The Pi example separately exercises REST inference.

`appsandbox:native` with initial network rules publishes authenticated HTTP(S)/CONNECT proxy variables and a public CA bundle. OpenShell policy, TLS inspection and credential rewriting apply in the supervisor. Prepared provider placeholders and provider files are published safely for new commands. Applications must honor an explicit proxy; direct TCP, UDP and DNS remain denied.

Native service ports require `allow_host_network_services: true` in the gated driver configuration. These ports share host interfaces and can be reached by host clients; they are not guest-private loopback. The backend forwards only to an admitted port whose actual server socket belongs to this sandbox. A listening socket that a server shares with its forked workers counts as one service; two different listening sockets on the same port are refused as ambiguous. A forward waits up to 5 s for the service to accept the connection, because only an accepted socket has an owner to check. The matched gateway checks admitted targets before opening a forward; see the [scope and validation](parity.md#scope-and-external-gaps).

An offline-created generation has no broker envelope. A later network policy cannot manufacture that kernel permission. Filesystem revisions likewise must match the grants signed at create; see [policy revisions](operations.md#policy-revisions).

Native path mappings and explicit resource watchdog budgets are documented in [request admission](request-profile.md). Portable hard CPU/memory limits and GPU/CDI remain unsupported.

## Networked generated tools

A generated Mach-O client can use the managed proxy after an administrator
installs reviewed bytes at a protected host path. The proxy checks the executable
that owns the connection and its same-account ancestors. Each executable and
its parent directories must be root-owned, with group and other write bits
clear.
Workspace copies lack the trusted digest needed for proxy authorization.

### Review and install a build

Build a macOS arm64 client that makes its own requests through the managed
HTTP(S) proxy and trusts its CA bundle. The commands below install one
executable. Use macOS system libraries or already installed, reviewed
dependencies at protected paths. Keep any code the client loads out of
writable locations. When using Apple's Command Line Tools, follow the
[native C example](../examples/native/README.md) to use the installed compiler.

Export the artifact from the build sandbox to a private directory on the host.
The examples in this section use Bash or Zsh.

```sh
cli=/absolute/path/to/bundle/bin/openshell
build_sandbox=build
artifact_dir=$(mktemp -d "${TMPDIR:-/tmp}/appsandbox-tool.XXXXXXXX")
"$cli" --gateway appsandbox sandbox download "$build_sandbox" client "$artifact_dir/client"
```

Review the build and obtain the expected SHA-256 for the approved artifact from
a trusted build or review record. A checksum supplied by the build sandbox
alone only establishes transfer integrity. The administrator publishes the
approved bytes under a fresh path named for that digest.

Use `ls -lde / /Library /Library/OpenShellTools` to inspect the destination
parents. If the tools directory is missing, create it with
`sudo install -d -o root -g wheel -m 0755 /Library/OpenShellTools`.
Use real directories owned by root with no group or other write access,
including through ACLs.

```sh
reviewed_sha256=REPLACE_WITH_APPROVED_SHA256
tool_dir="/Library/OpenShellTools/client-$reviewed_sha256"
(
  set -eu
  [[ $reviewed_sha256 =~ ^[0-9a-f]{64}$ ]]
  printf '%s  %s\n' "$reviewed_sha256" "$artifact_dir/client" | shasum -a 256 -c -
  sudo /bin/mkdir -m 0700 "$tool_dir"
  sudo /bin/chmod -N "$tool_dir"
  sudo /usr/bin/install -o root -g wheel -m 0555 "$artifact_dir/client" "$tool_dir/client"
  sudo /bin/chmod -N "$tool_dir/client"
  printf '%s  %s\n' "$reviewed_sha256" "$tool_dir/client" | sudo /usr/bin/shasum -a 256 -c -
  sudo /usr/bin/codesign --verify --strict "$tool_dir/client"
  sudo /bin/chmod 0755 "$tool_dir"
)
```

The new directory stays private until the copied file passes both checks.
An existing directory stops the install. Use a fresh digest path for every
different build so policy and the runtime's integrity cache keep identifying
the same executable.

### Admit and run the installed client

Save a policy like the one below as `client-policy.yaml`. Replace
`REVIEWED_SHA256` in both paths and set the destination and REST rule to the
request your client makes. An explicit host read like this requires an
administrator configuration that permits host filesystem grants. If the
sandbox already uses the legacy filesystem envelope and can read the tool, keep
that filesystem policy. See [host resource admission](request-profile.md#host-resource-admission).

```yaml
version: 1
filesystem_policy:
  include_workdir: true
  read_only: [/Library/OpenShellTools/client-REVIEWED_SHA256]
  read_write: [/sandbox]
landlock:
  compatibility: best_effort
network_policies:
  reviewed_client:
    name: reviewed-client
    endpoints:
      - host: service.example.com
        port: 443
        protocol: rest
        enforcement: enforce
        rules:
          - allow: {method: GET, path: /status}
    binaries:
      - {path: /Library/OpenShellTools/client-REVIEWED_SHA256/client}
network_middlewares: {}
```

Choose an unused sandbox name. Check the full policy for the installed path
and the expected destination and REST rule. Invoke the client by its installed
path and confirm the request succeeds. Use the arguments your client expects.

```sh
name=reviewed-client
"$cli" --gateway appsandbox sandbox create --name "$name" \
  --from appsandbox:native --policy client-policy.yaml \
  --detach --no-tty --no-auto-providers -- /bin/sleep 3600
"$cli" --gateway appsandbox policy get "$name" --full -o json
"$cli" --gateway appsandbox sandbox exec "$name" --no-tty --no-login-shell -- \
  "$tool_dir/client" https://service.example.com/status
```

Policy matches the executable path. The proxy measures and pins its digest
when it first sees that path. If you created the sandbox just for this check,
remove it with `"$cli" --gateway appsandbox sandbox delete "$name"` when finished.
See [proxy identity](security-model.md#per-generation-policy-and-network-transport).

## Accounts

Every create that passes the driver's validation uses one of the 1,000 dedicated accounts, even if the launch fails later. Test, benchmark and probe runs use one per create too. See the [account lifetime limit](operations.md#account-lifetime-limit).

## Codex with OpenAI

Networking requires an immutable root-owned tool and parent directories. An
uploaded executable can run, but cannot supply the trusted executable digest
required for proxy authorization. Keep Codex outside the protected helper
installation, for example `/Library/OpenShellTools/codex/VERSION/codex`, installed
by an administrator after verifying the official release's checksum and code
signature. Do not make that tree writable by a workload or the operator.

In testing on 2026-11-04, Codex 0.166.0 failed mandatory macOS managed-preference synchronization
in the native sandbox before making a model request. Existing upstream reports
include [Codex #50072](https://github.com/openai/codex/issues/50072) and
[#59160](https://github.com/openai/codex/issues/59160). This is a workload
compatibility limit; installation health and a successful simple command do
not establish Codex compatibility. Keep the Mach denial and administrator
policy checks intact. Older-version qualification, if successful, applies only
to the exact version and release recorded in its receipt.

The development checkout supplies opt-in `scripts/e2e-codex.py`. It runs a real CLI against an authenticated mock
Responses endpoint, with streaming and a command/edit/test/tool-result loop.
`--live --model MODEL` uses OpenAI with the operator's existing Codex login.
Only the access credential enters a temporary gateway provider; the workload
gets a placeholder and synthetic local auth file. The host auth file and real
refresh token are never uploaded. This check does not test refresh-token
renewal. It creates and removes only its own sandbox, provider and profile.
Command Line Tools are required for the Python task.
The Alpha7 runtime passed the mock streaming/tool loop, credential
rotation and detachment checks with Codex 0.156.1. A live ChatGPT-login run passed
the coding task and independent tests using `gpt-6-sol`, with its matching
`codex-code-mode-host` installed beside Codex. That companion must also be
immutable and root-owned. OpenAI rejected `gpt-6.1-sol` for that older client;
model discovery alone did not establish a successful request. The
[release validation summary](parity.md#published-alpha7) binds these review-run
receipts to the release's matching runtime binaries. The earlier Alpha5
installation also passed these probes. Neither result qualifies Codex 0.166.0.

```bash
python3 scripts/e2e-codex.py --bundle /path/to/verified/bundle \
  --codex-bin /Library/OpenShellTools/codex/VERSION/codex \
  --fixture-host PRIVATE_IPV4_ADDRESS_ON_THIS_MAC \
  --output-dir /path/to/new/mock-evidence
python3 scripts/e2e-codex.py --bundle /path/to/verified/bundle \
  --codex-bin /Library/OpenShellTools/codex/VERSION/codex \
  --output-dir /path/to/new/openai-evidence --live --model MODEL
```
