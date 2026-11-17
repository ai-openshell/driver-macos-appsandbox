<!-- rumdl-disable MD013 -->

# Release readiness

[Alpha8](https://github.com/ai-openshell/driver-macos-appsandbox/releases/tag/v0.1.0-alpha.8)
is the published experimental prerelease. Its exact tagged bundle was installed
and qualified on one Apple silicon Mac running macOS 26.7.2 (25G332). This
supports developer evaluation within the [recorded scope](parity.md#published-alpha8).
The [roadmap](roadmap.md) records the next work and deferred scope.

## Published evidence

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

## Unreleased source

The supervisor read-grant removal is on `v1alpha1` at
[165d915a](https://github.com/ai-openshell/driver-macos-appsandbox/commit/165d915a0d5ef09ec0b963a9012e4a36d21b333d).
Root verifies the installed binary; launch proof v2 binds its protected path,
and the runner authenticates the kernel-reported path without opening the file.
Workload reads/execs are denied, including under broad policies. Retained Alpha8
policies remain admissible and keep their legacy write envelope.

Independent change review and [source CI](https://github.com/ai-openshell/driver-macos-appsandbox/actions/runs/43304126979)
passed, including signed policy tests and the installation build. This change
has not passed installed qualification or been included in a published bundle.
Its selected OpenShell binary source and eight patches remain identical to
Alpha8. Alpha12 selects policy-only compatible commit `02c286ce` to document
the informational unmaintained-chrono exception RUSTSEC-2026-0543. Both
configured dependency audits passed locally with that policy. No dependency
versions changed. Alpha9 remains unpublished after its source audit refused
this advisory.
Alpha10 also remains unpublished: its runtime and matched tools compiled, but
packaging correctly rejected floating Homebrew Z3 5.4.1. Alpha12 pins the
qualified 5.3.3 distribution and retains the 5.3 ABI check.

Alpha12 also includes the [MCP example](../examples/mcp/README.md), whose
allowed/denied tool calls and cleanup passed against the exact installed
Alpha8 runtime. This does not establish installed Alpha12 qualification.

## Root-snapshot qualification correction

Alpha11 built and verified successfully and its helper was installed. The
unchanged seal probe then refused the host: `diskutil info /` reported the
update-staging parent as broken, while the booted snapshot remained sealed.
Alpha12 uses the reviewed correction at `1190ca26`: exact SIP and current
authenticated-root protection, plus kernel mount and sealing-state queries on
one root descriptor. The existing unit and read-only host tests passed without
a reboot. This is source validation; exact Alpha12 installed acceptance remains
pending. No security setting or qualification result was overridden.

## Next prerelease

Use the existing [release workflow](development.md#releases): build the complete
matched bundle, verify checksums and tag-bound attestations, then install and
qualify the exact helper through the normal state-preserving upgrade. Run the
existing installed lifecycle checks for the changed launch contract and verify
cleanup. Reuse passing checks while their inputs are unchanged; do not add a
new acceptance framework.

Host receipts and privileged logs stay outside the source checkout. A prepared
action, skipped job or source test does not establish an installed result.
Recurring Pi acceptance, credential-renewal checks and additional physical Macs
are deferred in the roadmap and are not next-release gates.

## Remaining limits

| Area | Current limit or future work |
|---|---|
| Workload compatibility | Results apply to the recorded client/provider versions. Codex 0.166.0 failed macOS managed-preference synchronization in its recorded checks; no newer-client result is claimed. |
| Host coverage | One physical Mac across the recorded OS builds. Hosted no-SIP checks do not establish installed lifecycle coverage. Additional physical coverage is deferred. |
| Independent product security review | Not completed. Internal change review does not qualify production or multi-tenant trust claims. |
| Developer ID/notarization | Bundles remain ad hoc signed. Private-entitlement acceptance and hardened-runtime behavior need evaluation before changing signing. |
| Upstream adoption | Keep matched tools and eight patches until the required contracts are adopted and validated; see [OpenShell #5114](https://github.com/NVIDIA/OpenShell/issues/5114) and [adoption status](../patches/OpenShell/README.md#adoption-status). |
| Host attachments | Host mappings/services need the documented explicit opt-in configuration; their older checks were not rerun for Alpha8. |
| Account capacity | Every admitted create permanently consumes one of 1,000 UIDs. Safe recycling needs a separate design; see [account lifetime](operations.md#account-lifetime-limit). |
