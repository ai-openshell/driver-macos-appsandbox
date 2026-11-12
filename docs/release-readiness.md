<!-- rumdl-disable MD013 -->

# Release readiness

Alpha8 adds native Pi/C examples, read-only operator diagnostics, narrower
filesystem read policies and OpenShell's stopped-watch revalidation backport.
It remains an experimental prerelease. The changed runtime was installed and
qualified on macOS 26.7.2 (25G332), with a passing targeted narrow-policy
lifecycle and account/process cleanup. See [validation scope](parity.md#validation)
for source identities; local runtime results do not establish tagged archive
provenance. Release assets carry the exact build identities and any installed
release receipt.

The preceding published installation is
[Alpha7](https://github.com/ai-openshell/driver-macos-appsandbox/releases/tag/v0.1.0-alpha.7),
an experimental prerelease. Its exact tagged bundle passed installed acceptance
on one physical Apple silicon Mac running macOS 26.7.1 (25G241). This supports
developer evaluation on that tested configuration. Production, multi-tenant use
and complete Linux-driver parity are not claimed. Repository visibility is a
separate publication decision.

## Published evidence

Alpha7 passed archive and installer provenance, checksums, upgrade preservation,
host qualification, two create/exec/stop/start/exec/delete repetitions and
account/process cleanup. Extended parity covered terminals, environment,
upload/download, SFTP/SCP, generated programs, native C compilation, HTTPS
allow/deny behavior, direct-network refusal and sampled CPU/RSS active/idle
controls. Terminal checks cover Stop from Completed and failed main without
replay, followed by an explicit fresh Start with the retained account and data.
See [validation identities and receipts](parity.md#validation).

Alpha7 rejects unsupported filesystem envelopes before account allocation and
refuses incomplete or ambiguous socket-owner evidence. Its matched gateway
fixes CLI Stop from Completed. The binary-equivalent review runtime passed
gateway/driver restart without replay, helper restart and actual reboot recovery,
opted-in host paths and service forwarding, and Codex 0.156.1 mock/live tool
loops. Release evidence distinguishes these review runs from exact tagged-bundle
acceptance. Long-lived provider renewal remains unqualified.

## Release evidence

Alpha7 includes a terminal-workload Stop backport and a helper-owned lifetime
declaration, plus coding-agent, recovery and host-resource acceptance harnesses.
The release assets retain exact tagged-bundle acceptance and a validation
summary that binds supplemental review receipts to matching runtime hashes.
Review artifacts do not replace tagged archive provenance or final installed
acceptance. Alpha6 was a review candidate and was not published.

The [development guide](development.md#installed-validation) describes the
checks. Keep host-specific receipts, privileged logs and working qualification
notes outside the source checkout. A prepared action, skipped job or source
unit test is not a passing installed scenario.

## Publication gates and remaining limits

| Area | Requirement |
|---|---|
| Exact release acceptance | Run formatting, strict Clippy, rootless tests, dependency audit and packaging checks; build and attest the complete bundle; upgrade without discarding state; qualify the exact helper; run the applicable installed scenarios and verify cleanup. |
| Workload compatibility | Qualify the actual client version and provider flow. Codex 0.166.0 has a macOS managed-preference failure; older-version results do not qualify it. See [Codex with OpenAI](workloads.md#codex-with-openai). |
| Additional hosts | Current installed coverage is one physical Mac. Add SIP-enabled physical hosts before claiming more builds. Hosted no-SIP checks do not substitute. |
| Independent security review | No independent review has taken place. Review the root/FDA helper, credential boundaries, private SBPL, cleanup/generation fences and accepted limitations. |
| Developer ID and notarization | Current bundles are ad hoc signed. A Developer ID build needs Apple acceptance of the private entitlement and fresh installed qualification under hardened runtime. |
| Upstream adoption | Retain matched tools and tracked backports until a replacement OpenShell source is adapted and qualified. Existing work is coordinated by [OpenShell #5114](https://github.com/NVIDIA/OpenShell/issues/5114); see [adoption status](https://github.com/ai-openshell/driver-macos-appsandbox/blob/v1alpha1/patches/OpenShell/README.md#adoption-status). |
| Filesystem envelope | Alpha8 admits narrower reads with signed kernel and installed lifecycle coverage, retaining fixed runtime prerequisites and the writable-container launch proof. Alpha7 requires root-read. Use the matching updated artifacts for the new admission path. |
| Host attachments | Use an explicit matching opt-in configuration for host mappings and services; restore normal gates only after attached resources are cleaned. |
| Account capacity | Every admitted create permanently consumes one of 1,000 UIDs. Safe recycling requires a separate reviewed design; retain [the capacity and reset limits](operations.md#account-lifetime-limit). |
