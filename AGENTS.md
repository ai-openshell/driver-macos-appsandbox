<!-- rumdl-disable MD013 -->

# Working with OpenShell App Sandbox

For installation, upgrades, everyday use and live validation, follow the
[OpenShell App Sandbox Agent Skill](.agents/skills/openshell-appsandbox/SKILL.md).
The [README quick start](README.md#quick-start) is the corresponding human guide.

Install the published macOS bundle with [`scripts/install.sh`](scripts/install.sh). The bundle includes the matching `openshell` CLI, `openshell-gateway`, driver and Z3 library. Source builds and the OpenShell patches are for development; an installation does not need a compiler or a source checkout. Keep all tools from the same release together.

Inspect an existing installation before changing it. Preserve its credentials,
leases and user workloads; use the [upgrade procedure](docs/operations.md#upgrade)
instead of deleting state to make a fresh install succeed. Administrator
authentication and Full Disk Access use the Mac's normal authorization flow.

For development, follow [CONTRIBUTING.md](CONTRIBUTING.md) and
[the development guide](docs/development.md). Distinguish packaging checks,
unit tests and a live installed lifecycle run when reporting validation.

## Commits and source files

- Use Conventional Commits and sign off every commit (`git commit --signoff`).
- Start a new source file with only `SPDX-License-Identifier: Apache-2.0`. Never add a copyright line to a new file, and never remove one from an existing file.
- Never mention Claude or any AI agent in commits, pull request descriptions or issues: no author attribution, no `Co-Authored-By` and no "Generated with" footers.
