<!-- rumdl-disable MD013 -->

# Public alpha readiness

[Alpha5](https://github.com/ai-openshell/driver-macos-appsandbox/releases/tag/v0.1.0-alpha.5)
is published as an experimental prerelease. Its exact tagged bundle passed
installed qualification and acceptance on one physical Mac. Public developer
evaluation is the intended scope; production and multi-tenant readiness are
not claimed. Publishing the prerelease does not change repository visibility.

## Completed work

The next candidate is Alpha7. Alpha6's tag is preserved but remains unpublished:
its installed review bundle passed basic/terminal lifecycle and extended parity,
then failed gateway recovery. Alpha7 corrects the local declaration of compute
lifetime: the root helper runs independently, so the gateway must not stop and
replay its launch during a gateway restart. The replay guard stays intact.
The [qualification checklist](development.md) records that finding and
the additional provider, recovery and host-resource tests. Source test success
does not establish that the next binary passes them.

- Alpha5 downloaded binary provenance, checksums, upgrade, host qualification and installed lifecycle/parity passed on Apple silicon macOS 26.7.1 (25G241) on 2026-11-04, including native compilation, SCP, generated executables and sampled CPU/RSS active/idle controls. The retained Completed runtime needed the driver stop workaround below; its account/data and existing mTLS access were preserved. See [the validation record](parity.md#validation).
- The acceptance harness verifies release and installed artifact identities and the running gateway before repeated create/exec/stop/start/exec/delete checks. Existing sandboxes are preserved, and account/process removal is checked after asynchronous delete.
- Installed parity includes SFTP/SCP, generated scripts and copied executables. Optional flags exercise native compilation and sampled CPU/RSS active/idle controls.
- The installed-release workflow passed [one authorized ephemeral run](https://github.com/ai-openshell/driver-macos-appsandbox/actions/runs/41788804225) on that same Mac with the published Alpha5 binaries. The runner unregistered and exited after the job, and the schedule remains disabled. Both larger hosted Mac runners were available but had SIP disabled; see [runner evidence](ci-runners.md).
- macOS 15 build 24H232's base profile was source-reviewed against reviewed macOS 26 build 25G241 using the nightly artifact. The review inventory records the differences. This does not qualify a macOS 15 installation.
- Alpha5 rejects unqualified filesystem-policy shapes before account allocation. It keeps the existing launch checks and does not add filesystem grants.
- Alpha5's bounded socket-owner census grows past the former 16,384-FD buffer. Source tests cover larger complete inventories and refusal of truncated, malformed, unavailable and ambiguous evidence; the live rootless attribution test passes on the qualification Mac with a large-FD operator process.

## Before publishing another binary

Run rootless tests, formatting, strict Clippy, dependency audit and packaging
checks. Build and attest the complete matched bundle. Upgrade a test host using
the documented procedure, grant FDA for the exact helper build, and run
`accept-installed-release.py` with that verified bundle. Keep its receipt and
test logs outside the source checkout. Evidence applies to the exact installed
release. Crash recovery and provider/forwarding/path-mapping scenarios need
separate installed results; they are not covered by a basic lifecycle.

## External requirements and remaining scope

| Requirement | Current evidence and next action |
|---|---|
| Wider host coverage | Only one physical Mac is available. Obtain another SIP-enabled host before claiming more macOS builds. Hosted no-SIP checks cannot substitute. |
| Independent security review | None has taken place. Have an independent reviewer assess the root/FDA helper, credential boundaries, private SBPL behavior and documented accepted limitations. |
| Developer ID and notarization | No valid signing identity is available on the qualification Mac. Supply a Developer ID Application identity and notary credentials, then qualify hardened-runtime behavior and whether Apple accepts the private entitlement. |
| Upstream adoption | Required implementation PRs remain open. Keep the matched tools and tracked backports until the replacement source is adapted and passes installed qualification; see [adoption status](../patches/OpenShell/README.md#adoption-status). |
| Restrictive filesystem policies | Unsupported policy shapes now fail admission in Alpha5. Policy-aware launch probes and installed qualification remain necessary before supporting them. |
| Privileged installed scenarios | Provider rewriting, admitted forwarding and host mappings need a dedicated opt-in test configuration. Do not weaken the operator's resource-admission settings just to run them on an existing installation. |
| Stop from Completed | The matched gateway can leave the idle supervisor running and the CLI can time out. The Alpha5 upgrade used the driver's exact `StopSandbox` RPC and verified process absence while retaining the account/data; see [operations](operations.md#restarts-and-reboots). This needs a gateway/CLI fix and installed regression coverage. |
| Account capacity | Each create permanently consumes one of 1,000 UIDs. Keep the documented [capacity and reset limits](operations.md#account-lifetime-limit); recycling UIDs safely is a separate design, not a release-hygiene fix. |
