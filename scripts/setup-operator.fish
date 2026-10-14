#!/usr/bin/env fish
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Operator-side setup for the App Sandbox driver with the stock OpenShell v0.1.3
# gateway and CLI. Run it as the operator, never as root; root steps live in
# helper-admin.sh. All state goes under ~/Library/Application Support/OpenShellAppSandbox.
#
# prepare: generate gateway TLS (or reuse --tls-dir), issue the helper a
#   separate supervisor client certificate, write gateway.toml and the
#   LaunchAgents from deploy/, register the gateway with the CLI, and print
#   the root install steps.
# start: once the helper service runs, qualify the host with
#   `appsandbox-helper qualify`, load the driver and gateway LaunchAgents, and
#   print a sandbox create command.

argparse h/help 'gateway-bin=' 'cli-bin=' 'tls-dir=' 'port=' -- $argv
or exit 2
if set -q _flag_help; or not contains -- "$argv[1]" prepare start; or test (count $argv) -ne 1
    printf '%s\n' \
        'Usage: fish setup-operator.fish prepare [--gateway-bin PATH] [--cli-bin PATH] [--tls-dir PATH] [--port PORT]' \
        '       fish setup-operator.fish start' \
        'prepare: --gateway-bin and --cli-bin default to openshell-gateway and openshell on PATH;' \
        '  --tls-dir reuses `openshell-gateway generate-certs --output-dir` material including ca.key; --port defaults to 18780.' \
        'start: run after `helper-admin.sh install --bootstrap`.' >&2
    set -q _flag_help; and exit 0
    exit 2
end
function fail
    printf 'setup-operator: %s\n' $argv >&2
    exit 1
end
if test (/usr/bin/id -u) -eq 0
    fail 'Run as the operator, not root.'
end

set -l repo (path resolve (status dirname)/..)
set -l state "$HOME/Library/Application Support/OpenShellAppSandbox"
set -l logs "$HOME/Library/Logs/OpenShellAppSandbox"
set -l agents "$HOME/Library/LaunchAgents"
set -l labels com.nvidia.openshell.appsandbox.driver com.nvidia.openshell.appsandbox.gateway
set -l socket "$state/run/compute.sock"
set -l install_root /Library/PrivilegedHelperTools/com.nvidia.openshell.appsandbox
set -l gateway_name appsandbox
set -l uid (/usr/bin/id -u)

if test "$argv[1]" = start
    test -f "$state/gateway.toml"; or fail "Run prepare first; $state/gateway.toml is missing."
    test -x "$install_root/openshell-driver-appsandbox"; or fail 'The helper is not installed.'
    for attempt in (/usr/bin/seq 60)
        test -S /private/var/lib/os-asb/run/control.sock; and break
        /bin/sleep 0.5
    end
    test -S /private/var/lib/os-asb/run/control.sock
    or fail 'The helper control socket is missing; install with --bootstrap or start the LaunchDaemon.'
    for label in $labels
        if test -e "$agents/$label.plist"; or test -L "$agents/$label.plist"
            fail "LaunchAgent already exists: $agents/$label.plist"
        end
    end
    # A failed qualification refuses every create, so report it before starting services.
    "$install_root/appsandbox-helper" qualify
    or fail 'Host qualification failed; fix the reported stage, then rerun start.'
    /bin/mkdir -p -m 0700 "$logs"; and /bin/mkdir -p "$agents"
    or exit 1
    for label in $labels
        /usr/bin/install -m 0644 "$state/launchd/$label.plist" "$agents/$label.plist"
        or exit 1
    end
    /bin/launchctl bootstrap gui/$uid "$agents/$labels[1].plist"
    or exit 1
    for attempt in (/usr/bin/seq 60)
        test -S "$socket"; and break
        /bin/sleep 0.5
    end
    test -S "$socket"; or fail "The driver socket did not appear; see $logs/driver.log"
    /bin/launchctl bootstrap gui/$uid "$agents/$labels[2].plist"
    or exit 1
    printf '%s\n' "Started $labels[1] and $labels[2]; logs are in $logs." \
        "Check the gateway with: openshell --gateway $gateway_name status" \
        'Create a sandbox with:' \
        "  openshell --gateway $gateway_name sandbox create --from appsandbox:offline --policy "(string escape -- "$state/native-policy.yaml")" --detach --no-tty --no-auto-providers --label openshell.ai/sandbox-attachable=true --label openshell.ai/sandbox-attachable-workspace=default -- /bin/sleep 3600" \
        "Stop the services with: launchctl bootout gui/$uid/$labels[2]; launchctl bootout gui/$uid/$labels[1]"
    exit 0
end

# prepare
if test -e "$state"; or test -L "$state"
    fail "$state already exists. Inspect it; credentials are never rotated in place."
end
# The paths below go into TOML strings and plists unescaped by the readers.
if string match -rq '["\\\\\n]' -- "$state"
    fail 'The home directory path contains a quote, backslash or newline.'
end
test (string length -- "$socket") -lt 104; or fail "The socket path is too long for a Unix socket: $socket"
set -l port 18780
set -q _flag_port; and set port $_flag_port
if not string match -rq '^[1-9][0-9]{0,4}$' -- "$port"; or test "$port" -gt 65535
    fail 'Invalid --port.'
end
if /usr/sbin/lsof -nP -iTCP:$port -sTCP:LISTEN >/dev/null
    fail "Port $port is in use."
end
set -l gateway_bin (command -s openshell-gateway)
set -q _flag_gateway_bin; and set gateway_bin $_flag_gateway_bin
set -l cli_bin (command -s openshell)
set -q _flag_cli_bin; and set cli_bin $_flag_cli_bin
for program in "$gateway_bin" "$cli_bin"
    test -n "$program"; and test -f "$program"; and test -x "$program"
    or fail 'Provide executable --gateway-bin and --cli-bin, or put them on PATH.'
end
set gateway_bin (path resolve "$gateway_bin")
set cli_bin (path resolve "$cli_bin")
set -l cli_config "$HOME/.config"
set -q XDG_CONFIG_HOME; and set cli_config "$XDG_CONFIG_HOME"
# `openshell gateway remove` keeps the mtls directory; metadata.json is the registration.
if test -e "$cli_config/openshell/gateways/$gateway_name/metadata.json"
    fail "The CLI already has a gateway named $gateway_name."
end
set -l tls "$state/tls"
if set -q _flag_tls_dir
    set tls (path resolve "$_flag_tls_dir")
    for name in ca.crt ca.key server/tls.crt server/tls.key client/tls.crt client/tls.key jwt/signing.pem jwt/public.pem jwt/kid
        test -f "$tls/$name"; or fail "Missing TLS file: $tls/$name"
    end
    if string match -rq '["\\\\\n]' -- "$tls"
        fail 'The TLS path contains a quote, backslash or newline.'
    end
end

umask 077
/bin/mkdir -p (path dirname "$state")
and /bin/mkdir -m 0700 "$state"
and /bin/mkdir -m 0700 "$state"/{run,driver,helper-credentials,launchd,gateway} "$state"/gateway/{config,data,state,cache}
or exit 1
if not set -q _flag_tls_dir
    # Never pass --dry-run: it prints private keys. The isolated config home
    # catches the CLI copy generate-certs writes for a gateway named openshell.
    /usr/bin/env -i HOME="$HOME" PATH=/usr/bin:/bin:/usr/sbin:/sbin XDG_CONFIG_HOME="$state/gateway/config" \
        "$gateway_bin" generate-certs --output-dir "$tls" --server-san localhost --server-san 127.0.0.1 >/dev/null
    or fail 'openshell-gateway generate-certs failed.'
end

# The helper hands this credential to every supervisor, so it is not the
# operator's CLI certificate. It carries no OU, so the gateway maps no
# openshell-user role to it; on a gateway without OIDC, any CA-signed
# certificate still authenticates as a user.
set -l credentials "$state/helper-credentials"
/bin/cp "$tls/ca.crt" "$credentials/ca.crt"
and /usr/bin/openssl ecparam -name prime256v1 -genkey -noout | /usr/bin/openssl pkcs8 -topk8 -nocrypt -out "$credentials/client.key"
and /usr/bin/openssl req -new -key "$credentials/client.key" -subj /CN=appsandbox-supervisor -out "$credentials/client.csr"
and printf '%s\n' '[v3]' 'basicConstraints = critical, CA:FALSE' 'keyUsage = critical, digitalSignature' \
    'extendedKeyUsage = clientAuth' 'subjectKeyIdentifier = hash' 'authorityKeyIdentifier = keyid' >"$credentials/client.ext"
and /usr/bin/openssl x509 -req -in "$credentials/client.csr" -CA "$tls/ca.crt" -CAkey "$tls/ca.key" \
    -set_serial 0x(/usr/bin/openssl rand -hex 16) -days 3650 -sha256 \
    -extfile "$credentials/client.ext" -extensions v3 -out "$credentials/client.crt" 2>/dev/null
and /usr/bin/openssl verify -CAfile "$tls/ca.crt" -purpose sslclient "$credentials/client.crt" >/dev/null
and /bin/rm "$credentials/client.csr" "$credentials/client.ext"
or fail 'Could not issue the supervisor client certificate.'

function xml_escape
    string replace -a '&' '&amp;' -- $argv[1] | string replace -a '<' '&lt;' | string replace -a '>' '&gt;'
end
# string replace fails when a template lacks a placeholder, so check results instead.
string replace -a @PORT@ $port <"$repo/deploy/gateway.toml.example" \
    | string replace -a @TLS_DIR@ "$tls" \
    | string replace -a @COMPUTE_SOCKET@ "$socket" >"$state/gateway.toml"
not string match -rq '@[A-Z_]+@' <"$state/gateway.toml"
and /bin/cp "$repo/deploy/native-policy.yaml" "$state/native-policy.yaml"
or fail 'Could not write gateway.toml.'
for label in $labels
    string replace -a @LOG_DIR@ (xml_escape "$logs") <"$repo/deploy/$label.plist" \
        | string replace -a @STATE_DIR@ (xml_escape "$state") \
        | string replace -a @COMPUTE_SOCKET@ (xml_escape "$socket") \
        | string replace -a @GATEWAY_BIN@ (xml_escape "$gateway_bin") >"$state/launchd/$label.plist"
    /usr/bin/plutil -lint "$state/launchd/$label.plist" >/dev/null
    and not string match -rq '@[A-Z_]+@' <"$state/launchd/$label.plist"
    or fail "Could not write $label.plist."
end

# The CLI imports ca.crt and the operator's client/tls.{crt,key} from this
# directory. It does not contact the gateway, and it makes it the active one.
/usr/bin/env OPENSHELL_LOCAL_TLS_DIR="$tls" "$cli_bin" gateway add --local --name $gateway_name https://localhost:$port
or fail 'openshell gateway add failed.'

set -l stage /private/var/root/openshell-appsandbox
printf '%s\n' '' "Prepared $state." \
    'Next, an administrator installs and starts the root helper from a root-owned copy of helper-admin.sh.' \
    'Replace the three placeholders with reviewed values; a release lists both SHA-256 values in its notes:' \
    "  sudo /usr/bin/install -d -o root -g wheel -m 0700 $stage" \
    "  sudo /usr/bin/install -o root -g wheel -m 0500 "(string escape -- "$repo/scripts/helper-admin.sh")" $stage/" \
    "  echo 'REVIEWED_SCRIPT_SHA256  $stage/helper-admin.sh' | sudo /usr/bin/shasum -a 256 -c" \
    "  sudo /bin/sh $stage/helper-admin.sh install --artifacts-dir CANDIDATE_DIR --expected-manifest-sha256 REVIEWED_MANIFEST_SHA256 --credentials-dir "(string escape -- "$credentials")" --operator-uid $uid --gateway-endpoint https://localhost:$port --bootstrap" \
    'Then run:' \
    "  fish "(string escape -- "$repo/scripts/setup-operator.fish")" start"
