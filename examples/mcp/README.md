<!-- rumdl-disable MD013 -->

# MCP tool policy with a native client

This example uses macOS's immutable `/usr/bin/curl` inside App Sandbox to send
MCP Streamable HTTP requests through the existing mediated proxy. A small
Python fixture on the host offers two read-only tools. Policy allows
`read_status` and denies `echo`, although the fixture implements both. No model,
provider, API key or MCP SDK is needed.

Use the matched CLI from a verified, installed AppSandbox bundle and an already
qualified gateway. The host needs Python 3 to run the fixture; the sandbox only
needs system tools. This example fixes MCP's protocol revision to `2025-03-26`
and uses JSON responses without server sessions or SSE streams.

The allowed and denied calls passed on the published Alpha8 runtime
(`c9440bb2`, matched OpenShell `a5809e00`) on macOS 26.7.2 (25G332), including
full-policy inspection and account/process cleanup. This records that exact
runtime and fixture combination; it does not qualify other MCP clients or
server features.

## Start the fixture on the host

Work from this directory in Bash or Zsh. Choose a private IPv4 address assigned
to this Mac, for example the address printed by `ipconfig getifaddr en0`.
Loopback, link-local addresses and `0.0.0.0` are not admitted destinations.

```sh
fixture_host=192.168.1.10
python3 server.py --host "$fixture_host"
```

Leave this terminal running. The fixture binds only that address on port 18791,
rejects browser Origin headers, and exposes fixed messages without host data.
It has no authentication or TLS, so use a trusted local network and stop it
when finished. Other devices on that network can reach its two read-only tools.
Production services need their own authentication and transport configuration.

## Create a separate sandbox

In another host terminal, from this same directory:

```sh
cli=/absolute/path/to/bundle/bin/openshell
fixture_host=192.168.1.10
policy_file=$(mktemp "${TMPDIR:-/tmp/}mcp-policy.XXXXXX")
sed "s/192.168.1.10/$fixture_host/g" policy.yaml > "$policy_file"

"$cli" --gateway appsandbox sandbox create --name mcp-example \
  --from appsandbox:native --policy "$policy_file" \
  --detach --no-tty --no-auto-providers -- /bin/sleep 3600
"$cli" --gateway appsandbox sandbox upload mcp-example --no-git-ignore client.sh .
"$cli" --gateway appsandbox sandbox exec mcp-example --no-tty --no-login-shell -- \
  /bin/sh client.sh "http://$fixture_host:18791/mcp"
```

Choose another name if `mcp-example` already exists. Do not attach a provider or
add a broader policy grant: either policy layer can allow a request. The client
requires the sandbox's managed `http_proxy` and ignores `NO_PROXY`, so the
private fixture is reached through the authenticated supervisor proxy.
Direct TCP, UDP and DNS remain denied.

Expected output includes successful initialization, HTTP 200 and
`MCP_STATUS_OK` for `read_status`, HTTP 403 for `echo`, then `MCP_POLICY_OK`.
The fixture terminal should log `received tools/call read_status` and no
`received tools/call echo` line. The denial is made by OpenShell before the tool
reaches the server, rather than by the fixture rejecting an unknown tool.

## Inspect the full policy

```sh
"$cli" --gateway appsandbox policy get mcp-example --full -o json
"$cli" --gateway appsandbox term
```

Select `mcp-example` in the TUI. Inspect the complete endpoint rule, including
`protocol: mcp`, `/mcp`, the MCP revision, `tools/call` with `tool: read_status`,
and the `echo` denial. The tool shorthand matches JSON-RPC `params.name`;
it does not permit every `tools/call`. Initialization and tool listing have
their own method rules. Unlisted calls are denied as well.

`allowed_ips` only admits the private destination address. The proxy still
checks the endpoint, path, client binary, protocol revision and tool rule.
The filesystem grants retain this driver's usual writable-container envelope;
they do not permit direct networking. See [network behavior](../../docs/workloads.md#network-and-ports).

## Cleanup

```sh
"$cli" --gateway appsandbox sandbox delete mcp-example
"$cli" --gateway appsandbox sandbox list
```

Wait until the example disappears, then stop `server.py` with Ctrl-C. Remove
only the example sandbox you created. Each create permanently consumes one
dedicated UID; stop/start retains that account if you want to repeat the calls.
