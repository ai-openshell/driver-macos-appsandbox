<!-- rumdl-disable MD013 -->

# Release readiness

[Alpha13](https://github.com/ai-openshell/driver-macos-appsandbox/releases/tag/v0.1.0-alpha.13)
is the newest experimental prerelease. Its exact tagged bundle passed
qualification and all 54 installed checks on one Apple silicon Mac running
macOS 26.7.3 (25G342). See the [roadmap](roadmap.md) for remaining work.

## Published Alpha13 evidence

| Identity | Alpha13 |
|---|---|
| Driver commit | `07b53e268091e7ab4735de465f6da39fd25c2058` |
| Matched OpenShell | `1e391128f29f71a216b64e1641bc29538aaed462`, ten patches |
| Installation manifest SHA-256 | `b6c2939397cce06b17d4806330358326d455d8799c14369a4e03cc82064616d9` |
| Compiled minimum / bundled Z3 | macOS 15.0 / Z3 5.3.3.0 |
| Publication | November 29, 2026, 20:29:14 UTC |

[Source CI](https://github.com/ai-openshell/driver-macos-appsandbox/actions/runs/46304786197)
and the [tagged build](https://github.com/ai-openshell/driver-macos-appsandbox/actions/runs/46304928216)
passed. The archive and installer checksums matched. Both assets and the Full
Disk Access profile passed tag-bound attestation verification. The extracted
bundle passed package verification.

The operator upgraded from Alpha12 and granted Full Disk Access to the new
ad hoc helper. Qualification and installed acceptance passed in the same boot
with `--repeat 1 --network --terminal`. The checks covered the lifecycle,
terminal Stop/Start after successful and failed main, retained UID and data,
transfers, network parity and test-account cleanup. Both pre-existing sandboxes
stayed stopped. [Installed acceptance receipt](https://github.com/ai-openshell/driver-macos-appsandbox/releases/download/v0.1.0-alpha.13/installed-acceptance-v0.1.0-alpha.13.json)

## Development pin qualification

The current development pin, `18fae6bd0`, still needs installed qualification. The results below cover the previous pin.

On November 30, 2026, the matched review bundle from driver `3b8054d7`
and OpenShell `4007fb9b` passed qualification and all 54 installed checks on
macOS 26.7.3 (25G342). The OpenShell source uses upstream `ee006bb8` plus four
patches. The hosted bundle passed checksum, provenance and package verification.
The upgrade preserved the gateway database and both retained sandboxes. The
installed checks covered lifecycle, terminal Stop/Start, transfer, network
policy and test-account cleanup. [Verified review build](https://github.com/ai-openshell/driver-macos-appsandbox/actions/runs/46430949410)

## Published Alpha12 evidence

| Identity | Alpha12 |
|---|---|
| Driver commit | `4929e05614335c23e78bb803f9f435ee62b40a6a` |
| Matched OpenShell | `02c286ce55240a35b4f0ba389d8461abb3655ee6`, eight patches |
| Installation manifest SHA-256 | `22d3a7810fcb7e2303aa0e8f1b87b21807fdbfed5b1f68b676a31a93253e676f` |
| Compiled minimum / bundled Z3 | macOS 15.0 / Z3 5.3.3.0 |
| Installer SHA-256 | `5673cbdd13db8dc4b14287ac08302e80e776199dd255655a4a9a6b1862612e27` |
| Installed qualification | Passed on macOS 26.7.2 (25G332), arm64, without rebooting |
| Installed acceptance | Passed: one lifecycle repetition, terminal Stop/Start, transfer/network parity and cleanup |
| Publication | November 17, 2026, 17:21:49 UTC |

[Source CI](https://github.com/ai-openshell/driver-macos-appsandbox/actions/runs/44116552992)
and the [tagged build](https://github.com/ai-openshell/driver-macos-appsandbox/actions/runs/44116564188)
passed on `4929e05`, including both configured dependency audits, strict
Clippy, the complete rootless suite and signed installation build. The archive,
installer and FDA profile passed checksums and attestations bound to this exact
tag and release workflow. Extracted package verification and expected source
identities passed. The source manifest records minimum macOS 15.0 and bundled
Z3 5.3.3.0. Installed host qualification passed in the same boot after the new
helper received Full Disk Access. The existing downloaded-bundle acceptance
passed all 57 checks with `--repeat 1 --network --terminal`, including terminal
Stop/Start after successful and failed main, fresh Start without replay, retained
UID/data, transfer/network parity and owned account/process cleanup. The exact
[installed acceptance receipt](https://github.com/ai-openshell/driver-macos-appsandbox/releases/download/v0.1.0-alpha.12/installed-acceptance-v0.1.0-alpha.12.json)
identifies these binaries and checks.

Alpha12 includes the supervisor read-grant removal from `4db2c1b8` and
`165d915a`. Root verifies the installed binary; launch proof v2 binds its
protected path, and the runner authenticates the kernel-reported path without
opening the file. Workload reads/execs are denied, including under broad
policies. Retained Alpha8 policies remain admissible and keep their legacy
write envelope. The original [source CI](https://github.com/ai-openshell/driver-macos-appsandbox/actions/runs/43304126979)
passed signed policy tests and the installation build. The exact Alpha12 helper
passed host qualification and the selected installed acceptance checks.

Alpha12 selects policy-only compatible commit `02c286ce` to record the
informational unmaintained-chrono exception RUSTSEC-2026-0543. Selected OpenShell
binary source, lockfiles, eight patches and pristine pin remain identical to
Alpha8. Alpha9 remained unpublished after its source audit refused this
advisory. Alpha10 also remained unpublished: its runtime and matched tools
compiled, but packaging rejected floating Homebrew Z3 5.4.1. Alpha12 pins the
qualified 5.3.3 distribution and retains the 5.3 ABI check.

The release includes the [MCP example](../examples/mcp/README.md), whose
allowed/denied tool calls and cleanup passed against the exact installed
Alpha8 runtime. This does not establish installed Alpha12 MCP coverage.

## Root-snapshot qualification correction

Alpha11 source CI and the tagged build passed at `91265f7`; archive, installer
and FDA-profile attestations and package verification passed. Its manifest
records minimum macOS 15.0, Z3 5.3.3.0 and installation-manifest SHA-256
`18133d55fc803d0acc25f53854d3be97188cf9787008647c7a298dfe9fd74662`.
Its helper was installed, but qualification and publication did not complete. The
unchanged seal probe then refused the host: `diskutil info /` reported the
update-staging parent as broken, while the booted snapshot remained sealed.
Alpha12 uses the reviewed correction at `1190ca26`: exact SIP and current
authenticated-root protection, plus kernel mount and sealing-state queries on
one root descriptor. The existing unit and read-only host tests passed without
a reboot. The exact Alpha12 helper then passed qualification on macOS 26.7.2
(25G332) in that same boot after the new Full Disk Access grant. The qualification
record captured by the passing acceptance run is
`df7021be395c8221db8d268605733ef554db37471d4d68154abf96cbe6b70962`.
No security setting or qualification result was overridden. Installed acceptance
and owned account/process cleanup passed in the same boot.

Both matching Alpha12 operator services were running after that upgrade. Pi was stopped for the
upgrade, then restarted Ready with its original UID `62208`, files, saved
sessions and canonical Pi 1.5.0 process. No Pi model task was repeated.
`alpha5-test` stayed stopped. The final status recorded 771 remaining account
IDs and 229 permanently reserved IDs.

The separate narrow-policy and MCP checks retain their Alpha8 scope. Older
Codex, toolchain/budget, recovery and host-resource results retain their original
release scope; none was rerun for Alpha12.

### Generated client on Alpha12

On November 29, 2026, the same Alpha12 installation passed host qualification
on macOS 26.7.3 (25G342) after three local accounts' primary GIDs were restored
from their verified leases. A workload compiled an arm64 MCP client with the
installed Command Line Tools. Its exported binary matched an independent build
byte for byte and passed signature verification. The operator installed the
reviewed binary at a root-owned path and added that path to policy. The proxy
denied the workspace copy with HTTP 403. The approved binary's `read_status`
call returned HTTP 200. Its `echo` call returned HTTP 403 and never reached the
fixture. Deletion removed the test account and its processes. The two existing
sandboxes stayed stopped. [Operator workflow](workloads.md#networked-generated-tools)

## Historical Alpha8 evidence

| Identity | Alpha8 |
|---|---|
| Driver commit | `c9440bb22578798a77f47613ad7efa3bb95a3426` |
| Matched OpenShell | `a5809e004891d5dc2ef09d5d43e1dfcb0725adf9`, eight patches |
| Installation manifest SHA-256 | `83a57fcb5ecbf6ef11ca7e208e73e39a84850e275235df5548a4c724f71351a4` |
| Compiled minimum / bundled Z3 | macOS 15.0 / Z3 5.3.3.0 |

[Source CI](https://github.com/ai-openshell/driver-macos-appsandbox/actions/runs/43286173044)
and the [tagged release build](https://github.com/ai-openshell/driver-macos-appsandbox/actions/runs/43288255060)
passed. Downloaded archive, installer and FDA-profile checksums/provenance were
verified against the exact tag and release workflow.

The installed bundle passed host qualification, one lifecycle repetition,
terminal Stop/Start from successful and failed main without replay,
transfer/network parity and account/process cleanup. A separate narrow-policy
check passed workspace access, denial of `/etc/hosts`, retained UID/data across
restart and cleanup. Existing sandboxes, credentials and Pi sessions were
preserved. The release includes the exact
[installed acceptance](https://github.com/ai-openshell/driver-macos-appsandbox/releases/download/v0.1.0-alpha.8/installed-acceptance-v0.1.0-alpha.8.json)
and [narrow-policy result](https://github.com/ai-openshell/driver-macos-appsandbox/releases/download/v0.1.0-alpha.8/manual-narrow-check-v0.1.0-alpha.8.json).

Alpha8 ships the Pi/C examples, read-only operator status, narrow read policies,
stopped-watch revalidation and dependency fixes. It did not repeat a Pi model
task, Codex, toolchain/budget, service-recovery or host-attachment qualification.
Those older results retain their [historical release scope](parity.md#published-alpha7).
Alpha6 was a review candidate and was not published.

## Remaining limits

| Area | Current limit or future work |
|---|---|
| Workload compatibility | Results apply to the recorded client/provider versions. Codex 0.166.0 failed macOS managed-preference synchronization in its recorded checks; no newer-client result is claimed. |
| Host coverage | One physical Mac across the recorded OS builds. Hosted no-SIP checks do not establish installed lifecycle coverage. Additional physical coverage is deferred. |
| Independent product security review | Not completed. Internal change review does not qualify production or multi-tenant trust claims. |
| Developer ID/notarization | Bundles remain ad hoc signed. Private-entitlement acceptance and hardened-runtime behavior need evaluation before changing signing. |
| Upstream adoption | Keep matched tools and the backports until the required contracts are adopted and validated; see [OpenShell #5114](https://github.com/ai-openshell/openshell/issues/5114) and [adoption status](../patches/OpenShell/README.md#adoption-status). |
| Host attachments | Host mappings/services need the documented explicit opt-in configuration; their older checks retain their recorded release scope. |
| Account capacity | Every admitted create permanently consumes one of 1,000 UIDs. Safe recycling needs a separate design; see [account lifetime](operations.md#account-lifetime-limit). |
