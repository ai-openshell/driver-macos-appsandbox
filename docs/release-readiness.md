<!-- rumdl-disable MD013 -->

# Release readiness

The published installation is
[Alpha5](https://github.com/ai-openshell/driver-macos-appsandbox/releases/tag/v0.1.0-alpha.5),
an experimental prerelease. Its exact tagged bundle passed installed acceptance
on one physical Apple silicon Mac running macOS 26.7.1 (25G241). This supports
developer evaluation on that tested configuration. Production, multi-tenant use
and complete Linux-driver parity are not claimed. Repository visibility is a
separate publication decision.

## Published evidence

Alpha5 passed archive and installer provenance, checksums, upgrade preservation,
host qualification, two create/exec/stop/start/exec/delete repetitions and
account/process cleanup. Extended parity covered terminals, environment,
upload/download, SFTP/SCP, generated programs, native C compilation, HTTPS
allow/deny behavior, direct-network refusal and sampled CPU/RSS active/idle
controls. The same physical Mac also passed the
[installed-release workflow](https://github.com/ai-openshell/driver-macos-appsandbox/actions/runs/41788804225).
See [validation identities and receipts](parity.md#validation).

Alpha5 rejects unsupported filesystem envelopes before account allocation and
refuses incomplete or ambiguous socket-owner evidence. Its gateway has a known
CLI Stop-from-Completed limitation; use the
[operational guidance](operations.md#restarts-and-reboots) when preserving a
finished workload during upgrade. Service restart recovery, provider renewal,
forwarding and host-path scenarios require their own installed results.

## Development target

The checkout targets Alpha7, which is not yet a published release. It includes
a terminal-workload Stop backport and a helper-owned lifetime declaration, plus
expanded coding-agent, recovery and host-resource acceptance harnesses. These
changes do not extend Alpha5's release evidence. New binary results must be
recorded against the exact verified bundle before publication.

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
| Filesystem envelope | Policies require the qualified root-read/writable-workdir shape. Narrower static policies need policy-aware probes and installed qualification. |
| Host attachments | Use an explicit matching opt-in configuration for host mappings and services; restore normal gates only after attached resources are cleaned. |
| Account capacity | Every admitted create permanently consumes one of 1,000 UIDs. Safe recycling requires a separate reviewed design; retain [the capacity and reset limits](operations.md#account-lifetime-limit). |
