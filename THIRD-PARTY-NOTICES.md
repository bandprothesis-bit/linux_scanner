# Third-party notices

The [license notice](LICENSE) of this repository does not cover the material below. It belongs to its owners and stays under their terms.

## Parts of other projects

| Project | Where it is used | License |
|---|---|---|
| [DefectDojo](https://github.com/DefectDojo/django-DefectDojo), Copyright (c) 2015-2023 DefectDojo, Inc. | `defectdojo/server/docker-compose.yml` is based on its Docker Compose file. `defectdojo/server/extra_settings/` changes its page templates when it starts and quotes short parts of them. | [BSD 3-Clause](third-party-licenses/DefectDojo-BSD-3-Clause.md) |
| [cve-mcp-server](https://github.com/mukul975/cve-mcp-server), Copyright 2025-2026 Mahipal Jangra (mukul975) | `defectdojo/cve-mcp/fixes.patch` changes its source code and contains lines of it. | [Apache 2.0](third-party-licenses/cve-mcp-server-Apache-2.0.txt) |
| [WiX Toolset](https://github.com/wixtoolset/wix), Copyright (c) .NET Foundation and contributors | The Windows installer (`vulnagent.msi` in the releases) is built with it and contains its dialogs and its library for custom actions. | [MS-RL](third-party-licenses/WiX-MS-RL.txt) |

DefectDojo itself, PostgreSQL, Valkey, cve-mcp-server and the other programs that the setup scripts download are not in this repository. Each comes from its own publisher, under its own license.

## Standards that the hardening checks refer to

| Source | What is used |
|---|---|
| Microsoft Security Compliance Toolkit baselines | The settings and values that the checks compare with |
| [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks), Center for Internet Security | Recommendation numbers, and the settings of the checks `CIS-001` and up |
| DISA STIGs | STIG IDs and categories |
| [Wazuh](https://github.com/wazuh/wazuh) policies for Windows | Source of some of the CIS recommendation numbers |

VulnAgent is not affiliated with, certified or endorsed by any of the projects and organizations on this page. Their names are used only to say what the software works with.
