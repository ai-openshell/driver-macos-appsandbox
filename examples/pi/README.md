<!-- rumdl-disable MD013 -->

# Pi in native macOS App Sandbox

Run Pi on the existing `appsandbox` gateway with an explicit HTTP path rule and
a gateway-held model credential. Keep the sandbox running so you can inspect
its policy in `openshell term` and attach to the same Pi terminal later.

Use the matched CLI from your verified driver bundle. Pi 1.5.0's standalone
macOS arm64 binary completed a real Responses tool/edit/test task on the
pre-Alpha8 runtime, on macOS 26.7.2 (25G332). Pi was stopped for the tagged
Alpha8 upgrade, then restarted with its original account, files and saved
sessions and left running without repeating that model task;
see [recorded validation](../../docs/parity.md#published-alpha8).
Other clients and provider flows need their own working
configuration. This example needs an authorized OpenAI Responses-compatible
service and an API key for it.

## Install Pi once

Download the official [Pi v1.5.0 release](https://github.com/earendil-works/pi/releases/tag/v1.5.0),
verify its checksum and install the complete runtime as root. The driver's proxy
requires immutable root-owned executables and parent directories for network
identity. An operator-owned Homebrew binary or uploaded binary cannot provide
that identity.

The commands below use Bash or Zsh. Run them from a new download directory:

```sh
gh release download v1.5.0 --repo earendil-works/pi --pattern pi-darwin-arm64.tar.gz
printf '%s  %s\n' a9bf0d82d58d2a7d337f4ae4171b5fc9ebffe42509527a831364c4b65adf2cdf pi-darwin-arm64.tar.gz | shasum -a 256 -c
tar -xzf pi-darwin-arm64.tar.gz
sudo install -d -o root -g wheel -m 0755 /Library/OpenShellTools /Library/OpenShellTools/pi
sudo test ! -e /Library/OpenShellTools/pi/1.5.0 && \
  sudo ditto pi /Library/OpenShellTools/pi/1.5.0
sudo chown -R root:wheel /Library/OpenShellTools/pi/1.5.0
sudo chmod -R go-w /Library/OpenShellTools/pi/1.5.0
```

Skip installation if this exact root-owned version is already present. Keep
the accompanying `native/` directory and other assets beside the executable.

## Configure the provider and sandbox

Work from this example directory. Replace `inference.example.com` in
`provider.yaml` and `models.json` with your service's hostname.
Replace `YOUR_MODEL_ID` in `models.json` and `settings.json` with your model ID.
Adjust the model's context/output limits to values supported by that service.
For a different base URL, change the explicit request path in `provider.yaml`
to match it. For private destinations, add `allowed_ips` to that endpoint.
Loopback and link-local destinations remain blocked.

The attached provider contributes its network rule automatically. This example
leaves the sandbox's `network_policies` empty to avoid duplicating that grant.
If you add sandbox rules, remember that either layer can allow a request;
a narrow sandbox rule does not restrict a broader provider rule.

```sh
# Set this to bin/openshell in your verified App Sandbox release.
cli=/absolute/path/to/bundle/bin/openshell

# Enter the key locally without putting it in shell history or an argv value.
read -r -s PI_MODEL_API_KEY
export PI_MODEL_API_KEY
"$cli" --gateway appsandbox provider profile import -f provider.yaml
"$cli" --gateway appsandbox provider create --name pi-example --type pi-example --credential PI_MODEL_API_KEY
unset PI_MODEL_API_KEY

"$cli" --gateway appsandbox sandbox create --name pi-example \
  --from appsandbox:native --policy policy.yaml --provider pi-example \
  --detach --tty --no-auto-providers -- /bin/sh -c \
  'while [ ! -f .pi/ready ]; do /bin/sleep 1; done; exec /Library/OpenShellTools/pi/1.5.0/pi --offline --no-extensions --no-mcp --no-skills --no-context-files --no-prompt-templates --no-themes --no-approve --session-dir sessions'

"$cli" --gateway appsandbox sandbox exec pi-example --no-tty --no-login-shell -- /bin/mkdir -p .pi/agent sessions
"$cli" --gateway appsandbox sandbox upload pi-example models.json .pi/agent/models.json
"$cli" --gateway appsandbox sandbox upload pi-example settings.json .pi/agent/settings.json
"$cli" --gateway appsandbox sandbox upload pi-example calc.py calc.py
"$cli" --gateway appsandbox sandbox upload pi-example test_calc.py test_calc.py
"$cli" --gateway appsandbox sandbox exec pi-example --no-tty --no-login-shell -- /usr/bin/touch .pi/ready
"$cli" --gateway appsandbox sandbox connect pi-example
```

Pi's `--offline` option disables startup downloads; the allowed inference
request still works. Pi receives a managed credential placeholder. The real
key stays in OpenShell's provider store. This example enables Pi's built-in
file and shell tools; it does not attach an MCP server.

Ask Pi to read `calc.py` and `test_calc.py`, fix addition, and run
`/Library/Developer/CommandLineTools/usr/bin/python3 -m unittest -v`.
The developer tools must be installed and pass the helper's ownership check.
Use `$TMPDIR` for scratch files; App Sandbox denies `/tmp` writes.

## Inspect the policy and reconnect

```sh
"$cli" --gateway appsandbox term
"$cli" --gateway appsandbox policy get pi-example --full -o json
"$cli" --gateway appsandbox sandbox connect pi-example
```

In the TUI, select `pi-example` and press Enter. The generated provider rule
should show `Allow: POST /v1/responses` without an access preset. Ctrl-P then
Ctrl-Q detaches from Pi while leaving it running.

An `allowed_ips` row controls destination addresses; it does not replace the
REST rule. Private DNS answers need explicit exceptions, while the proxy still
checks the hostname, port, binary identity and allowed method/path. Loopback and
link-local targets stay blocked. A private IP does not mean the workload can
connect to it directly: its sockets are restricted to the mediated proxy.

Alpha8 includes a supervisor executable read prerequisite for launch
authentication. [Post-Alpha8 source](../../docs/request-profile.md) removes it
and adds a mandatory denial; an old stored entry can remain visible but is
inert after installing that matching runtime. This example does not exercise
MCP; see [planned work](../../docs/roadmap.md#next-work-in-order).

The explicit path was exercised with a successful Pi inference request and a
403 policy denial for `/blocked-policy-check/responses` on the same host.
To try another path, change `baseUrl` in a separate copy of `models.json`, upload
it to a separate agent directory and run a new print-mode Pi command with
`PI_CODING_AGENT_DIR` pointing there. Keep the live session's configuration intact.

For existing profiles, export the current profile to retain its
`resource_version`, edit its endpoint rules, then use
`provider profile update pi-example -f FILE`. Use `policy set pi-example
--policy policy.yaml --wait` for filesystem changes. Inspect `policy get --full`
to confirm the effective provider rule.

## Stop or remove the example

```sh
# Stop and retain its account, files and Pi sessions for later use.
"$cli" --gateway appsandbox sandbox stop pi-example
"$cli" --gateway appsandbox sandbox start pi-example

# Remove only when finished with the retained workspace.
"$cli" --gateway appsandbox sandbox delete pi-example
"$cli" --gateway appsandbox provider delete pi-example
"$cli" --gateway appsandbox provider profile delete pi-example
```

Each create permanently consumes one of the driver's 1,000 dedicated UIDs.
Stop/start reuses the existing account. Deletion is asynchronous; wait for
the sandbox to disappear before treating its cleanup as complete.
