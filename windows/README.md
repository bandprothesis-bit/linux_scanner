# VulnAgent for Windows → DefectDojo

A PowerShell agent that reports Windows servers (and PCs) to the same DefectDojo as the Linux agents. It needs nothing beyond what Windows already has: Windows PowerShell 5.1 is built into Windows Server 2016 and later. On Windows Server 2012 R2, install WMF 5.1 first.

Every night, as a scheduled task running as SYSTEM, it does this:

| Check | Source | DefectDojo finding |
|---|---|---|
| **Missing security updates** | Windows Update, or the WSUS server the machine already uses | One finding per update, with the KB, CVEs and Microsoft's severity: Critical → Critical, Important → High, Moderate → Medium, unrated → High |
| **Windows version support** | endoflife.date, by build and edition | High when out of support. Low when support ends within 90 days. |
| **Runtimes and SQL Server**: .NET, Java (Oracle, Temurin), Python, Node.js, PowerShell 7, SQL Server | Installed programs, compared with endoflife.date | High when end-of-life. Medium when patch releases (or SQL Server CUs) are missing. |
| **Classic Outlook**: Microsoft 365 Apps, Office 2021/2024, Office LTSC, and Outlook 2010 to 2016 installed from MSI | The Office build and update channel, compared with the builds of the latest Office security release (November 2026). See [Outlook check](#outlook-check). | Critical when the fix for the exploited CVE-2026-124194 is missing. High on Office 2019, and for MSI Outlook, which gets no fixes. |
| **IIS / ASP.NET** (NemesIIS): classic ASP.NET on the .NET Framework | Where IIS is installed: the installed .NET Framework line (registry) and its `System.Web` build. See [IIS / ASP.NET check](#iis--aspnet-check). | Critical when a .NET Framework line is below the December 8, 2026 fixed build (CVE-2026-142748, exploited). High when the 3.5 line can't be confirmed patched. |
| **Outdated applications** such as Chrome, 7-Zip and Notepad++ | `winget upgrade`, only where winget is installed | Low, with the version to update to |
| **Restart pending** after updates | Registry | Low |
| **Certificates** in the computer's Personal, Web Hosting and Remote Desktop stores | Certificate store, plus the IIS/HTTP.sys bindings and the Remote Desktop certificate setting to show where each one is used | High when expired or expiring within 7 days. Medium within 30 days. Every other certificate is listed as Info, as an inventory. |

Each run also writes a readable **HTML report** of everything it found: see [HTML report](#html-report).

A second script, **vulnagent-harden.ps1**, compares each machine with the **Microsoft security baseline** and reports every deviation to DefectDojo. It can also apply the recommended settings, with a backup and undo. See [Hardening](#hardening-microsoft-security-baseline).

The same nightly run also finds the **AI agents** on each machine (coding agents, AI editors and extensions, local AI servers such as Ollama, MCP servers) and their risks: servers open to the network, API keys in plain text, agents set to run commands without asking, known vulnerabilities. They go to their own engagement, **ai-agents**. See [AI agent scan](#ai-agent-scan).

An administrator can also start a scan, the security updates, a restart, the hardening check or the safe hardening **from the machine's page in DefectDojo**. See [Actions from DefectDojo](#actions-from-defectdojo).

Without DefectDojo, use [VulnAgent without a server](../windows-local/README.md): the same checks, with the reports kept on each machine.

Each machine becomes its own DefectDojo asset in the organization **Windows servers** (DefectDojo 3 calls products *assets* and product types *organizations*; the API and the settings keep the old names). Fixed findings close automatically, new ones are added, and notes and risk acceptances are kept, the same as on Linux.

Defender antivirus signature updates are ignored. Non-security updates are left out unless you turn on `include_non_security_updates`.

## Install with the MSI

**[vulnagent.msi](msi/README.md)** asks for the server's IP address, the group and the API key, checks them, and installs everything below. It suits Intune and SCCM too, and has a normal uninstall. The rest of this page installs the same agent with scripts.

## Install on one server

You need the DefectDojo address and an API v2 key, the same ones the Linux machines use. With the server from [defectdojo/server](../defectdojo/server/README.md), that is `https://<dojo-server>:8443` and the key `setup.sh` printed for the user `vulnagent`. Trust its CA on the machine first, or the upload fails with a certificate error: `Import-Certificate -FilePath .\defectdojo-ca.crt -CertStoreLocation Cert:\LocalMachine\Root` (for many machines, use Group Policy; see [Connect the agents](../defectdojo/server/README.md#connect-the-agents)).

Open **PowerShell as administrator** on the server and run these three lines, with your key and address:

```powershell
[Net.ServicePointManager]::SecurityProtocol = 'Tls12'
$env:DD_API_TOKEN = '<your-api-key>'
iwr https://raw.githubusercontent.com/bandprothesis-bit/linux_scanner/defectdojo/windows/install.ps1 -UseBasicParsing -OutFile $env:TEMP\vulnagent-install.ps1; powershell -ExecutionPolicy Bypass -File $env:TEMP\vulnagent-install.ps1 -Url https://<dojo-server>:8443
```

If the server has no internet access, copy the `windows` folder to it (for example over a file share), then run this in that folder:

```powershell
$env:DD_API_TOKEN = '<your-api-key>'; powershell -ExecutionPolicy Bypass -File .\install.ps1 -Url https://<dojo-server>:8443
```

The installer does six things:

1. Copies the agent (which includes the AI agent scan) and the hardening script to `C:\Program Files\vulnagent\`.
2. Writes `C:\ProgramData\vulnagent\defectdojo.json`. Only SYSTEM and Administrators can read that folder, because the file holds the key.
3. Creates the scheduled task **vulnagent**, which runs daily at 03:30 plus up to 45 minutes of random delay, and the task **vulnagent-hardening** at the same time. The hardening check only checks and reports; it changes nothing. An earlier install's **vulnagent-ai** task and script are removed: the **vulnagent** task does the AI agent scan now.
4. Creates the task **vulnagent-actions**, which asks DefectDojo every 5 minutes for [actions](#actions-from-defectdojo).
5. Runs the first scan (with the AI agent scan) and hardening check. The scan takes 2–10 minutes, mostly the Windows Update search. Then the server appears in DefectDojo under **Assets → All Assets**.
6. Checks whose API key it is, and warns if it belongs to a DefectDojo administrator. Every machine holds the key, so use the one of the user `vulnagent` (`sudo ./setup.sh --agent-token` on the DefectDojo server), which can't delete anything. To check a machine later: `& "C:\Program Files\vulnagent\vulnagent-win.ps1" -CheckKey`.

Installer options:

| Option | Meaning |
|---|---|
| `-ProductType "Site B servers"` | Group the machine in another organization. First run `sudo ./setup.sh --organization "Site B servers"` on the DefectDojo server. |
| `-ProductName "{short}"` | Name the asset by computer name instead of the full DNS name. |
| `-At 22:00` | Change the time of the daily run. |
| `-Insecure` | Accept a self-signed HTTPS certificate on DefectDojo. Better: import your internal CA into the server's *Trusted Root Certification Authorities*. |
| `-CheckCertificate` | Check the certificate again after an earlier `-Insecure`. |
| `-NoRun` | Don't run the first scan now. |
| `-NoHardening` | Don't install the hardening script and task (removes them if they were installed before). |
| `-NoAiScan` | No AI agent scan: sets `include_ai_agents` to `false` in the config. |
| `-NoActions` | Take no actions from DefectDojo: sets `remote_actions` to `false` in the config and leaves out the task. |
| `-Uninstall` (`-Purge`) | Remove the task and agent. Add `-Purge` to also delete the config and reports. |

Running the installer again updates the agent and keeps the config and the time of the daily run.

## Actions from DefectDojo

Open a machine in DefectDojo (**Assets → All Assets**) and its tab **Actions**. Only administrators (superusers) see it. It needs version 1.2.0 of the agent, and the current [DefectDojo server](../defectdojo/server/README.md#actions-on-machines).

| Button | What the agent does |
|---|---|
| **Scan now** | The nightly scan, with the AI agent scan. It installs nothing, even with `install_updates` in the config. |
| **Install security updates** | Installs the missing Windows security updates, then scans. It never restarts the machine: the result says when a restart is needed. |
| **Restart** | Restarts Windows after 5 minutes. People who are signed in see a message; then their programs are closed, saved or not. To stop it on the machine: `shutdown /a`. |
| **Run hardening check** | The nightly hardening check. It changes nothing. |
| **Apply safe hardening** | Turns on the settings of the Microsoft baseline that nobody notices, checks again, and sends a report with every value before and after. See [Safe hardening](#safe-hardening). Needs version 1.4.0 of the agent. |
| **Undo safe hardening** | Puts back every value that *Apply safe hardening* changed on this machine, also in several runs, and sends the same kind of report. |

The task **vulnagent-actions** asks every 5 minutes over the same HTTPS connection as the uploads, so no port is opened on the machine. DefectDojo sends only the name of an action; what it means is written in `vulnagent-win.ps1`, which knows these six and no others.

- **Without a checked certificate** (`-Insecure`, or plain HTTP), the agent refuses the updates, the restart and the safe hardening, because somebody on the network could pretend to be DefectDojo. The page says so in place of the button. To allow them, trust the server's CA and run the installer with `-CheckCertificate`.
- **Machines that were off:** a restart waits at most 1 hour for the machine, the others 24 hours. Then they expire.
- **To turn it off** on a machine, run the installer with `-NoActions`. To turn it on again, set `"remote_actions": true` in `defectdojo.json` and run the installer again.

To ask right away instead of within 5 minutes: `Start-ScheduledTask vulnagent-actions`. What was asked and how it went is in `vulnagent.log` too.

### Safe hardening

*Apply safe hardening* is for a click from far away on a machine that nobody tested, so it is stricter than the mark **safe** [below](#applying-the-settings). It sets only this:

| Settings | Effect |
|---|---|
| AUD-01 to AUD-30, AUD-40 | More events in the Security log: sign-ins, changes of accounts, groups and policies, started programs (without their command lines), access to file shares and USB drives |
| AUD-43 | Larger event logs: Security 192 MB, System and Application 32 MB each |
| FW-04 | Windows Firewall logs connections. It blocks nothing more than before |
| LSA-01, LSA-02 | No plain-text passwords in memory (WDigest), no LAN Manager hashes of new passwords |
| LSA-12 | Servers: logs where NTLM is still used. It blocks none |
| NET-04, NET-05, NET-06, NET-08 | Ignores NetBIOS name release requests, IP source routing and ICMP redirects; signs LDAP requests when the server can |
| SMB-09, SMB-10 | Windows 11 24H2 and Server 2025: slows down password guessing on file shares, logs connections without signing or encryption |
| SYS-01 | No AutoRun and AutoPlay |
| SYS-05, SYS-08 | Keeps two Windows defaults on: protected system objects, and the Mark of the Web |

**Left out on purpose**, although most of it is worth doing after a test:

- What can cut somebody off or stop an older application: SMB 1.0, guest access to shares, LLMNR, NTLM and Kerberos rules, RDP, WinRM, TLS, UAC, printing, password and lockout rules, screen lock, user rights.
- What an undo can't take back: Defender and attack surface reduction rules (a file that was quarantined stays away).
- What can write a password into a log: command lines in process events (AUD-41) and PowerShell script block logging (AUD-42).

They stay in the findings, and `-Apply` sets them [on the machine](#applying-the-settings).

- **Report.** In the log on the tab *Actions*: every setting with its value in Windows before and after, read again after the change, plus what was set already, what was left out and why, and what a Group Policy set differently. It can be printed or saved as a PDF.
- **Undo.** The button *Undo safe hardening*, or on the machine `... vulnagent-harden.ps1 -Undo quick`. It doesn't touch what somebody changed with `-Apply safe`, `all` or `cis`.
- Accepted deviations (`hardening_exclude`) are left alone. A computer that stops when it can't write the Security log (`CrashOnAuditFail`) gets no more events.
- In a domain, a Group Policy that sets one of these values wins.

## Install on many servers

From an admin workstation, run this in the `windows` folder as a user who is administrator on the servers. WinRM must be on, which it is by default on domain-joined servers.

```powershell
.\deploy-fleet.ps1 -ComputerName (Get-Content .\servers.txt) -Url https://<dojo-server>:8443
```

`servers.txt` holds one server name per line. The script asks for the API key once, installs on each server, starts each first scan in the background, and prints a table of the results. Add `-Credential (Get-Credential)` to connect as a different account. `-At`, `-NoHardening` and `-NoAiScan` work as in the installer.

With **Group Policy** instead: put the `windows` folder on a share that the computer accounts can read, and add a computer startup script that runs `install.ps1 -Url ... -NoRun`, with the key in `$env:DD_API_TOKEN`. Keep in mind that the key is then readable from the share.

## Daily operation

| Task | Command (PowerShell as administrator) |
|---|---|
| Run a scan and AI agent scan and upload now | `Start-ScheduledTask vulnagent` |
| Watch the result | `Get-Content C:\ProgramData\vulnagent\vulnagent.log -Tail 30` |
| Last run result | `Get-ScheduledTaskInfo vulnagent` (LastTaskResult 0 = OK, 2 = part of a scan or one of the two uploads failed, 3 = failed) |
| Scan and upload, in this window | `powershell -ExecutionPolicy Bypass -File "C:\Program Files\vulnagent\vulnagent-win.ps1"` |
| Install missing security updates now, then scan and upload | `powershell -ExecutionPolicy Bypass -File "C:\Program Files\vulnagent\vulnagent-win.ps1" -InstallUpdates security` |
| Scan and upload, skip the patching set in the config | `... vulnagent-win.ps1 -NoPatch` |
| Scan without uploading | `... vulnagent-win.ps1 -DryRun -Output C:\Temp\findings.json` |
| Scan without uploading, and open the HTML report | `... vulnagent-win.ps1 -DryRun -Html $env:TEMP\vulnagent.html; start $env:TEMP\vulnagent.html` (the AI agent report goes to `vulnagent-ai.html`) |
| HTML report of the last nightly run | `Copy-Item C:\ProgramData\vulnagent\reports\latest.html $env:TEMP; start $env:TEMP\latest.html` |
| Full local report | `C:\ProgramData\vulnagent\reports\latest.json` (includes the list of installed programs) |
| Hardening check and upload now | `Start-ScheduledTask vulnagent-hardening` |
| Hardening report without uploading | `... vulnagent-harden.ps1 -DryRun -Html $env:TEMP\hardening.html; start $env:TEMP\hardening.html` |
| Hardening: apply the safe settings | `... vulnagent-harden.ps1 -Apply safe` (see [Hardening](#hardening-microsoft-security-baseline)) |
| Hardening log | `Get-Content C:\ProgramData\vulnagent\hardening.log -Tail 30` |
| Only the AI agent scan and upload, in this window (about a minute) | `... vulnagent-win.ps1 -Only ai` |
| AI agent report without uploading | `... vulnagent-win.ps1 -Only ai -DryRun -Html $env:TEMP\ai-agents.html; start $env:TEMP\ai-agents.html` |

## HTML report

Every run, including `-DryRun`, writes `C:\ProgramData\vulnagent\reports\latest.html`. It is one file with no external links, so it opens on servers without internet access, and it can be attached to an email or a ticket.

It contains:

- The machine, Windows version, last restart and when the scan ran, plus warnings when part of the scan failed or a restart is pending.
- Counts by severity, missing updates, certificates and Windows support status. Click a severity count to show only those findings.
- All findings, sorted by severity, with a search box (KB, CVE, name, thumbprint...). Click a finding to see its details: KB, CVEs, path, store, what uses it.
- Tables of the missing Windows updates, runtimes and SQL Server, classic Outlook, applications with updates, and certificates.
- The updates installed in this run, when patching is on.

Printing it (or *Print → Save as PDF*) expands every finding.

The `C:\ProgramData\vulnagent` folder is readable only by administrators, so a browser can't open the file there directly. Copy it out first (see [Daily operation](#daily-operation)), or write it somewhere else with `-Html <path>` when you run the scan by hand.

## Outlook check

The November 10, 2026 Office security release fixes **CVE-2026-124194**, which attackers already use: opening a crafted file makes Outlook connect to the attacker's server without the usual warning, which hands over the user's NTLMv2 hash. CISA lists it as a known exploited vulnerability. The same release fixes 20 more Outlook CVEs, among them the critical remote code execution bugs CVE-2026-110043, CVE-2026-110068 and CVE-2026-111309.

Windows Update doesn't report these: Microsoft 365 Apps and Office 2021/2024/LTSC update themselves through Click-to-Run. So the scan reads the Office build (`VersionToReport`) and update channel from `HKLM\SOFTWARE\Microsoft\Office\ClickToRun\Configuration` (or the update channel policy) and compares the build with the fixed build of that channel:

| Channel | Fixed in |
|---|---|
| Current Channel, Office 2021 and 2024 retail | 16.0.20527.20196 |
| Monthly Enterprise Channel | 16.0.20527.20194, 16.0.20430.20264 or 16.0.20326.20320, by version |
| Semi-Annual Enterprise Channel | 16.0.20527.20192, 16.0.20430.20262 or 16.0.20326.20318, by version |
| Office LTSC 2024 | 16.0.17932.21140 |
| Office LTSC 2021 | 16.0.14334.21048 |
| Office 2019 volume licensed | 16.0.10417.20236 (Microsoft doesn't list it as affected by CVE-2026-124194, so High, not Critical) |

The check only runs where `OUTLOOK.EXE` is installed. An Office install without Outlook is skipped.

- **Finding:** *Microsoft Outlook is missing the November 2026 security update (CVE-2026-124194, exploited)*, Critical, with all 21 CVE IDs, so DefectDojo and the report search find it by CVE. When the update is already downloaded and only waits for Office to close, the finding says so.
- **Outlook 2016, 2013 and 2010 installed from MSI** are out of support and get no fix: *Outlook 2016 is end-of-life...*, High.
- **The fix:** update Office (in Outlook: *File → Office Account → Update Options → Update Now*, or `"C:\Program Files\Common Files\microsoft shared\ClickToRun\OfficeC2RClient.exe" /update user`, or your Office update tool), then restart Outlook. Until every machine is updated, block outbound SMB (TCP 445) to the internet, which stops the hash from leaving the network.
- **Not checked:** the new Outlook (`olk.exe`), which isn't affected, and Outlook on the web.
- **Later releases:** the fixed builds are in the script (`$OutlookAdvisory`). Builds newer than these pass, so the check stays correct, but it doesn't know about later Office security releases until the table is updated.

Turn it off with `"include_outlook": false`.

## IIS / ASP.NET check

**NemesIIS (CVE-2026-142748)** is a critical (CVSS 9.8), unauthenticated remote code execution flaw in classic ASP.NET on the .NET Framework, reached through IIS with a single crafted HTTP request — including on default sites. Microsoft shipped the fix in the **December 8, 2026** .NET Framework security update, it is exploited in the wild, and CISA lists it in the Known Exploited Vulnerabilities catalog. Two related bugs ship alongside it: **CVE-2026-105519** (improper path handling in IIS, remote code execution), fixed by a separate **out-of-band IIS update on December 10, 2026**, and **CVE-2026-145705** (IIS2Bleed, HTTP.sys), fixed by the December Windows updates.

Windows Update does report the missing .NET Framework update, but as a generic update. This check adds the IIS exposure context, the exploited/KEV framing and the CVE IDs, and works offline. It only runs where **IIS is installed** (the `W3SVC` service or `inetsrv\w3wp.exe`); on other machines the missing .NET update is still reported by the normal missing-updates check. It reads the installed .NET Framework line from the registry (`NDP\v4\Full` `Release`, and `NDP\v3.5`) and compares the `System.Web.dll` build with the fixed build for that line:

| .NET Framework line | Fixed build (`System.Web`) |
|---|---|
| 4.8.1 | 4.8.9366.0 (4.8.10011.0 on Windows 11 26H2) |
| 4.8 | 4.8.4813.0 |
| 4.6.2, 4.7, 4.7.1, 4.7.2 | 4.7.4152.0 |
| 2.0 / 3.5 | 2.0.50727.8990, .9077 or .9192, by Windows version |

- **Finding:** *IIS / ASP.NET is vulnerable to NemesIIS (CVE-2026-142748, exploited)*, Critical, tagged with all three CVE IDs so DefectDojo and the report search find it by CVE. For the 2.0/3.5 line, whose December build varies by Windows version, a build at or above `.8990` but below `.9192` is reported as High (*may be missing the December 2026 .NET Framework update*) so you confirm the KB rather than being told, wrongly, that it is safe.
- **The fix:** install the December 8, 2026 .NET Framework update **and** the December 10 out-of-band IIS update, then **reboot the whole server** — Microsoft states that restarting IIS or recycling the application pools is not enough. Patch internet-facing IIS servers first. If a server may already have been reached, rotate its ASP.NET `machineKey` values; the update alone does not remove a planted web shell.
- **Not checked:** ASP.NET Core / .NET 5+, which is not affected.
- **Later releases:** the fixed builds are in the script (`$IisAdvisory`). Builds at or above these pass.

Turn it off with `"include_iis": false`.

## AI agent scan

Each nightly run of **vulnagent-win.ps1** (task **vulnagent**) also finds the AI agents on each machine: what is installed for each user, what is running, and the risks they bring. It reports them to the same DefectDojo asset, in their own engagement **ai-agents**, and writes `C:\ProgramData\vulnagent\reports\ai-agents.html`. Turn it off with `"include_ai_agents": false` in the config, or install with `-NoAiScan`. If the AI agent part fails, the vulnerability scan is still uploaded, and the other way round.

It looks in every user profile and machine-wide for:

| Kind | Examples | Found from |
|---|---|---|
| AI coding agents | Claude Code, Codex CLI, Gemini CLI, GitHub Copilot CLI, Qwen Code, OpenCode, Amp, Augment, Aider, Open Interpreter, OpenHands, Goose | Global npm packages (npm, pnpm, bun), the Claude Code native install, Python packages |
| AI code editors | Cursor, Windsurf, Kiro, Trae | Program folders, the list of installed programs |
| Editor extensions | GitHub Copilot, Cline, Roo Code, Kilo Code, Continue, Amazon Q, Gemini Code Assist, Tabnine, the Claude Code and Codex extensions | The extension folders of VS Code, VS Code Insiders, VSCodium, Cursor, Windsurf, Kiro and Trae |
| AI assistant apps | Claude, ChatGPT, Microsoft Copilot, Perplexity | Program folders, Store apps |
| Local AI servers | Ollama, LM Studio, Jan, GPT4All, AnythingLLM, Msty, llama.cpp, KoboldCpp, LocalAI, Open WebUI, vLLM, LiteLLM | Program folders, Python packages, running processes, open ports, Windows services |
| Agent frameworks (Python) | LangChain, LangGraph, CrewAI, AutoGen, LlamaIndex, Semantic Kernel, smolagents, OpenAI Agents SDK, Browser Use, Letta | Python in the user profile and in Program Files, pipx, uv tools, Anaconda and Miniconda |
| MCP servers | Every server configured for Claude Code, the Claude app, Cursor, Windsurf, VS Code and its forks, Cline, Roo Code, Kilo Code, Gemini CLI, Codex CLI, Copilot CLI and OpenCode | Their config files |

Findings:

| Finding | Severity |
|---|---|
| *Ollama API reachable from the network on port 11434*: a local AI server listening on an address other machines can reach (`0.0.0.0`, `::` or a network address). Local AI servers have no login by default. Also llama.cpp, LM Studio with *Serve on Local Network*, and the others in the list. | High |
| *Ollama is set to listen on the network (OLLAMA_HOST=0.0.0.0)*, when Ollama isn't running at the time of the scan | High |
| *Secret in plain text in the ... config*: an API key or token written in an agent or MCP config. Known formats (Anthropic, OpenAI, GitHub, GitLab, Slack, AWS, Google, Hugging Face, Stripe, bearer tokens, private keys) are High; other values of keys named like a secret (`apiKey`, `PASSWORD`, `token`) are Medium. | High, Medium |
| *... runs without asking*: Claude Code `permissions.defaultMode` `bypassPermissions` (High when set in the managed settings for everyone), Codex `approval_policy = "never"` together with `sandbox_mode = "danger-full-access"` (High; one of them alone is Medium), Gemini CLI `defaultApprovalMode` `yolo`, VS Code agent mode `chat.tools.autoApprove`, Aider `yes-always` | High, Medium |
| *... has N known vulnerabilities*: the installed version compared with OSV.dev (npm and Python packages, Claude Code, Ollama), with the version that fixes them | From the advisory |
| *Ollama runs as a Windows service under LocalSystem* (any local AI server installed as a service running as SYSTEM) | Medium |
| *Ollama accepts requests from any website* (`OLLAMA_ORIGINS=*`): any web page the user opens can use the local API | Medium |
| *MCP server ... uses unencrypted HTTP*: an `http://` address that isn't on this machine | Medium |
| *MCP server ... runs an unpinned package*: `npx -y <package>` or `uvx <package>` without a version, so each start downloads the latest release | Low |
| *AI agent not on the approved list* (with `ai_allowed`) or *Blocked AI agent installed* (with `ai_blocked`) | Medium (`ai_unapproved_severity`), High |
| *AI agent installed* and *MCP server configured*: the inventory | Info |

- **It only reads.** It runs nothing it finds (a program in a user's profile is never started as SYSTEM) and changes nothing. The only network access is to OSV.dev, with package names and versions. Secrets never leave the machine: the findings and reports show only their first characters and length.
- **A policy for the fleet.** List the approved tools in `ai_allowed`, by the names the report uses, with wildcards: `"ai_allowed": ["GitHub Copilot", "Claude*", "Microsoft Copilot"]`. Every other agent is then reported as *not on the approved list*. `ai_blocked` reports the named ones as High.
- **Fewer findings.** `"ai_inventory": false` leaves out the Info findings. `ai_ignore` leaves out findings by agent name, finding ID (for example `ai-mcp-unpinned`) or unique ID.
- **Claude Code managed settings.** When `C:\Program Files\ClaudeCode\managed-settings.json` sets `permissions.disableBypassPermissionsMode` to `"disable"`, bypass mode can't be used, so the users' `bypassPermissions` settings aren't reported.
- **Not covered.** Project folders aren't searched: an MCP config (`.mcp.json`, `.vscode\mcp.json`) or a Python virtual environment inside a project isn't found, only the user's own configs and global installs. Environment variables (`OLLAMA_HOST`) and per-user entries in the list of installed programs can only be read for users who are logged on. Docker containers aren't inspected, except that a container publishing Ollama's port 11434 is reported. Sign-in tokens the tools keep themselves (for example `.codex\auth.json`) aren't reported, because they are expected there.
- **Reachable from the network** means listening on all or on network addresses. The Windows firewall may still block the port: the finding says so, and the fix is the same either way.

Report without uploading, without the Windows Update search: `powershell -ExecutionPolicy Bypass -File "C:\Program Files\vulnagent\vulnagent-win.ps1" -Only ai -DryRun -Html $env:TEMP\ai-agents.html; start $env:TEMP\ai-agents.html`

## Hardening (Microsoft security baseline)

`vulnagent-harden.ps1` checks the machine against the baselines of Microsoft's [Security Compliance Toolkit](https://www.microsoft.com/en-us/download/details.aspx?id=55319):

| Machine | Compared with |
|---|---|
| Server (member or standalone) | Windows Server 2025 v2602, *Member Server* |
| Domain controller | Windows Server 2025 v2602, *Domain Controller* |
| Workstation | Windows 11 v26H2 |

The values are the newest baseline's, also on Windows Server 2016, 2019 and 2022. Settings that need a newer Windows than the machine has are skipped. On top of the baseline it checks Microsoft's guidance on TLS 1.0/1.1, PowerShell 2.0 and the Print Spooler.

On Windows 11 24H2 and later, `UAC-07` checks that Administrator protection is on. It is a *review* fix: afterwards a domain account in the local Administrators group gets no administrator rights over WinRM, so `deploy-fleet.ps1` can no longer install or update the agent on that machine, unless the policy *User Account Control: Allow remote logon with elevated privileges for domain users in the local Administrators group when Administrator protection is enabled* is turned on.

About 120 to 150 checks apply per machine, plus the CIS Level 1 checks and, where IIS or SQL Server is installed, their checks (see below):

| Area | Examples |
|---|---|
| SMB | SMB 1.0 off, signing required, no insecure guest logons, anonymous access blocked |
| Network | LLMNR and NetBIOS name resolution off, hardened SYSVOL/NETLOGON paths, LDAP signing |
| Credentials | WDigest off, NTLMv2 only, LSA protection, Credential Guard, anonymous enumeration blocked |
| Accounts | UAC, Administrator protection (Windows 11), password length and lockout, Guest disabled, no stored auto-logon password, LAPS |
| User rights | Debug, act as OS, backup/restore and similar rights; local admins denied network and RDP logon |
| Audit | 23–30 advanced audit subcategories, command line in 4688 events, PowerShell script block logging, event log sizes |
| Defender | Real-time, behaviour and cloud protection, PUA blocking, attack surface reduction rules, network protection |
| Firewall | All three profiles on, inbound blocked by default, logging |
| Remote access | RDP with NLA and high encryption, WinRM without Basic auth or unencrypted traffic |
| System | AutoRun off, AlwaysInstallElevated off, Point and Print restricted, Print Spooler on DCs, PowerShell 2.0 removed, Secure Boot, BitLocker, IPP class driver preferred for new printers (Windows 11) |
| TLS | SSL 3.0, TLS 1.0 and TLS 1.1 off; strong crypto for .NET; only TLS 1.2 and 1.3 for WinINet (Windows 11) |

List the checks that apply to a machine with `vulnagent-harden.ps1 -List`.

### CIS Level 1 checks

On top of the Microsoft baseline, the script checks the **CIS Benchmark Level 1** recommendations that the baseline doesn't cover. They have the IDs `CIS-001` to `CIS-205` and areas that start with *CIS* (`CIS security options`, `CIS user rights`, `CIS firewall`, `CIS audit`, `CIS admin templates`, `CIS Defender`, `CIS accounts`). They come from the CIS benchmarks below, and each one runs only where the machine's benchmark lists it:

| Machine | CIS Level 1 checks added |
|---|---|
| Server 2022, member server or DC | about 150, plus 30 for Defender |
| Server 2025, member server or DC | about 155, plus 30 for Defender |
| Server 2019, 2022 or 2025 not in a domain (Stand-alone benchmark) | about 125 to 140, plus 30 for Defender |
| Server 2016, Server 2019 in a domain | only the 30 Defender checks (there is no newer CIS benchmark for these here) |
| Windows 11 | only the 30 Defender checks (the Windows 11 benchmark gives the CIS numbers of the baseline checks) |

Keep in mind:

- **A setting that isn't configured counts as failed**, as in a CIS audit, even where the Windows default would be the same. Expect the score to drop a lot the first time, until a CIS GPO or `-Apply cis` sets them.
- **The value is the CIS one**, and the finding names the recommendation (and the STIG ID on Server 2019 and 2022). Severity comes from the STIG category where there is one (CAT II is Medium), otherwise Low.
- **They are not applied by `-Apply safe` or `-Apply all`**, only by `-Apply cis` (see below). They haven't been reviewed one by one for side effects, so test them first.
- **13 are by hand only**: renaming the Administrator and Guest accounts and the logon message (they need your input), and settings that can stop a server from working: the Windows Update install and restart policy, printer sharing (Print Spooler client connections), ignoring local firewall rules on the Public profile, and restricting Remote Desktop logon to Administrators.
- **Not checked:** the per-user recommendations (CIS section 19, about 10 settings under `HKEY_USERS`), because the task runs as SYSTEM and can't see every user's settings reliably, and all Level 2 recommendations.
- **Turn them off** with `"cis_checks": false` in the config, to compare only with the Microsoft baseline.

### IIS and SQL Server checks

On machines with **IIS** or **SQL Server**, more checks cover their own settings. They run only where IIS (the W3SVC service) or a SQL Server database engine instance is installed. On other machines nothing changes.

| Area | Checks | What they cover | STIG IDs from |
|---|---|---|---|
| `IIS` | `IIS-01` to `IIS-24` | Directory browsing, detailed error pages, WebDAV, MIME types of shell programs, logging (file and ETW, the fields logged), the Server and X-Powered-By headers, HSTS, ASP.NET session state, machine key and debugging, the request smuggling filter, request filtering (TRACE, double encoding, non-ASCII URLs, size limits, unlisted extensions), one application pool per website, content off the system drive, pool identities, ISAPI/CGI and handler permissions | DISA IIS 10.0 Server STIG V3R7 and Site STIG V2R16 |
| `SQL Server` | `SQL-01` to `SQL-18`, for each instance | sa disabled and renamed; xp_cmdshell, CLR, OLE Automation, remote access and other unused features and options; Windows Authentication or the password policy for SQL logins; login auditing; forced encryption; feedback to Microsoft; the Browser service; service accounts; the rights of NT AUTHORITY\SYSTEM; the default trace; the number of error logs; TRUSTWORTHY databases | DISA SQL Server 2022 Instance STIG V1R4 |

Keep in mind:

- **They only report.** IIS and SQL Server settings are changed by hand: each finding says how (an `appcmd` command, a T-SQL statement, or the setting in IIS Manager, SSMS or SQL Server Configuration Manager). The exceptions are two IIS registry settings, `IIS-07` (the HTTP.sys Server header) and `IIS-13` (the request smuggling filter), which `-Apply all` applies and `-Undo` puts back. They take effect after the HTTP service or the machine restarts.
- **The IIS checks** read the configuration at the server level and as each website sees it, including its `web.config`. The ASP.NET checks (`IIS-11`, `IIS-12`, `IIS-19`) pass when ASP.NET isn't installed. `IIS-08` and `IIS-10` need Windows Server 2019 or later.
- **The SQL Server checks** read the registry and connect to each local instance with Windows authentication, as the account that runs the script: SYSTEM for the nightly task. They need only what NT AUTHORITY\SYSTEM has by default (CONNECT SQL and VIEW ANY DATABASE), and the STIG says it should have no more, which `SQL-15` checks. So SYSTEM can't see the SQL logins (`SQL-09`) or the server audits (`SQL-10`): when these matter, the checks say so and fail, and you check them by hand as a SQL administrator. When an instance is stopped or SYSTEM has no login in it, its query checks show as errors with the reason.
- **Severity** comes from the STIG category (CAT I is High, CAT II Medium, CAT III Low); the checks without a STIG ID are Low or Medium. The STIG IDs are from the SQL Server 2022 STIG; instances of SQL Server 2016 to 2019 get the same checks.
- **Some can affect applications.** Read the *Possible impact* of `IIS-10` (HSTS), `IIS-16` (non-ASCII URLs), `IIS-18` (only listed file extensions), `SQL-04` (CLR) and `SQL-11` (forced encryption) before you change them, and accept deviations with `hardening_exclude`.
- In DefectDojo they have the tags `iis` or `sql-server`, and `stig-cat-i`, `stig-cat-ii` or `stig-cat-iii`.
- **Turn them off** with `"iis_checks": false` or `"sql_checks": false` in the config.

### CIS Benchmark numbers and DISA STIG IDs

Each check also names the CIS Benchmark recommendations for the same setting, in the benchmark that matches the machine. Servers that are not in a domain get the CIS *Stand-alone* benchmark where there is one:

| Windows | In a domain (member server or DC) | Not in a domain | Source |
|---|---|---|---|
| Server 2016 | CIS Windows Server 2016 Benchmark v2.0.0 | same | Wazuh |
| Server 2019 | CIS Windows Server 2019 Benchmark v2.0.0 | CIS Windows Server 2019 Stand-alone Benchmark v4.0.0 | Wazuh / CIS PDF |
| Server 2022 | CIS Windows Server 2022 Benchmark v5.1.0 | CIS Windows Server 2022 Stand-alone Benchmark v2.0.0 | CIS PDF |
| Server 2025 | CIS Windows Server 2025 Benchmark v2.1.1 | CIS Windows Server 2025 Stand-alone Benchmark v2.0.0 | CIS PDF |
| Windows 11 | CIS Windows 11 Enterprise Benchmark v5.1.1 | same | CIS PDF |

Two more references are added where they apply:

- **Defender:** the newer CIS benchmarks, Windows 11 v5.1.1 included, moved all Microsoft Defender Antivirus settings into a separate benchmark. The Defender and attack surface reduction checks name their recommendation in the **CIS Microsoft Defender Antivirus Benchmark v1.0.0**, on every Windows version.
- **DISA STIG:** on Server 2019 and 2022, each check also names the DISA STIG IDs for the same setting, with their category, for example `WN22-SO-000310 (CAT II)`. They come from the CIS STIG benchmarks: Server 2019 STIG V3R2 (CIS v3.0.0) and Server 2022 STIG V2R2 (CIS v2.0.0). There is no STIG mapping for Server 2025 yet.

They appear in the finding, the HTML report, `hardening.json` (`cis`, `cis_defender`, `stig`) and `-List` (Defender numbers there start with `AV`). CIS numbers look like `2.3.11.7 (L1)`: the level is L1 or L2, NG (Next Generation Windows Security, needs virtualization-based security) or BL (BitLocker). On domain servers, recommendations and STIG IDs for domain controllers only or member servers only are shown only there. DefectDojo findings get the tags `cis-l1`, `cis-l2`, `cis-ng` or `cis-bl`, and `stig-cat-i`, `stig-cat-ii` or `stig-cat-iii`.

Keep in mind:

- **The values are Microsoft's.** The CIS number says which recommendation covers the same setting. Where CIS asks for another value, the check still wants the Microsoft one, and the finding and the HTML report say so under *CIS value*. This is the case for six checks:

  | Check | Microsoft (what the check wants) | CIS |
  |---|---|---|
  | ACC-05 lockout threshold | 3 or fewer attempts | 5 or fewer |
  | ACC-14 smart card removal | 1, lock the workstation | 1, 2 or 3 |
  | LSA-09 LSA protection | 1 or 2 (with or without UEFI lock) | 1 only |
  | SMB-08 lowest SMB version | SMB 3.0 (768) | SMB 3.1.1 (785), which blocks Windows 8.1 and Server 2012 R2 |
  | SYS-04 boot-start drivers | 1, 3 or 8 | 3 only |
  | UAC-02 admin elevation prompt | 2, ask for consent | 1 or 2 |

- **Not every check has a CIS number.** On a Server 2022 or 2025 domain member, 15 to 17 checks have none: SSL 3.0, TLS 1.0/1.1 and .NET strong cryptography, PowerShell 2.0, Secure Boot, BitLocker, sudo, the stored auto-logon password, whether an antivirus runs at all, two attack surface reduction rules (web shells, PsExec and WMI), and the WDigest and Group Policy reprocessing settings, which CIS removed from its newer benchmarks (Server 2025 v2.1.1 also removed the LAN Manager hash setting). On Server 2022, three SMB settings that are new in Server 2025 have none either. These checks say *no matching recommendation*.
- **CIS Level 1 is covered too.** The recommendations that no baseline check covers have their own checks, `CIS-001` and up: see [CIS Level 1 checks](#cis-level-1-checks).
- **The numbers are for the versions above.** CIS renumbers recommendations between releases (for example, `LSA-03` is 2.3.11.7 in Server 2022 v5.1.0 but 2.3.11.6 in Server 2025 v2.1.1), so check the version when you compare with another benchmark PDF.
- **Not shown on Windows 10 or on Server 2012 R2 and older.**

### In DefectDojo

Each failed check becomes one finding in the machine's asset, in the engagement **hardening**, with the check's severity. The description says why it matters, the expected value, the baseline setting, the CIS recommendation and, on Server 2019 and 2022, the DISA STIG ID. The mitigation shows the current value and how to fix it. Fixed checks close at the next run.

Filter by the tag `hardening` to see all of them across the fleet. The tags `fix-safe`, `fix-review`, `fix-cis` and `fix-manual` say how each one can be fixed.

DefectDojo doesn't update the description or tags of findings that are already open when it imports a new report. Findings created before the CIS numbers or STIG IDs were added (or changed) keep their old text until they close. To get the current numbers on all of them at once, delete the *hardening* test in the machine's *hardening* engagement in DefectDojo, then start the `vulnagent-hardening` task again.

### The HTML report

Every run writes `C:\ProgramData\vulnagent\reports\hardening.html`, and `-Html <path>` writes a copy where a browser can open it. It shows the compliance score and the failed checks by severity. Click a check to see the expected and current value of each setting. Passed checks are hidden until you tick *show passed checks*.

### Applying the settings

Each check is marked:

| Mark | Meaning | Applied by |
|---|---|---|
| **safe** | Doesn't break a normal, current environment | `-Apply safe` |
| **review** | Can break old clients, devices or applications. The finding says what. Test it on one machine first. | `-Apply all` |
| **cis** | A CIS Level 1 setting outside the Microsoft baseline. Not reviewed one by one: test it on one machine first. | `-Apply cis` |
| **manual** | Needs hardware, Active Directory or a decision: Credential Guard, Secure Boot, BitLocker, LAPS, the auto-logon password, and 13 CIS settings | never automatic |

```powershell
# see what would change, without changing anything
powershell -ExecutionPolicy Bypass -File "C:\Program Files\vulnagent\vulnagent-harden.ps1" -Apply safe -DryRun

# apply the safe settings, then check again and upload
powershell -ExecutionPolicy Bypass -File "C:\Program Files\vulnagent\vulnagent-harden.ps1" -Apply safe

# apply selected "review" checks after testing them: by ID, ID pattern or area
... vulnagent-harden.ps1 -Apply all -Only SMB-03, SMB-04, LSA-03
... vulnagent-harden.ps1 -Apply all -Only Firewall -Exclude FW-01

# apply CIS Level 1 checks after testing them: by ID or by CIS area
... vulnagent-harden.ps1 -Apply cis -Only 'CIS security options' -DryRun
... vulnagent-harden.ps1 -Apply cis -Only CIS-013, CIS-014, CIS-015

# put back what the last -Apply changed (repeat to go back further)
... vulnagent-harden.ps1 -Undo last

# the button "Apply safe hardening" of DefectDojo, and its undo
... vulnagent-harden.ps1 -Apply quick
... vulnagent-harden.ps1 -Undo quick
```

Before each change the old value is saved in `C:\ProgramData\vulnagent\hardening\backup-<date>-<time>.json`, and `-Undo` puts it back. `-Undo <file>` undoes a specific run. The values before and after of the last `-Apply` or `-Undo` are in `C:\ProgramData\vulnagent\reports\hardening-changes.json`. One limitation: password and lockout policy values that did not exist before (for example the lockout duration while lockout was off) cannot be removed again, so they keep the new value.

Some settings need a restart: the output then says `RESTART NEEDED`. The script never restarts the machine.

**In a domain, use Group Policy for the fleet.** The script changes the local settings. A Group Policy that sets the same setting overwrites the local value at the next refresh, so the check fails again. For many machines, import the Microsoft baseline GPOs from the toolkit (`Baseline-ADImport.ps1`) and link them, and use `vulnagent-harden.ps1` to see where they are missing or overridden. Use `-Apply` for standalone servers and for single exceptions.

### Accepted deviations

When a check is deliberately not followed on a machine, for example because another antivirus replaces Defender, list it in that machine's config:

```json
"hardening_exclude": ["DEF-*", "SMB-03"]
```

These checks then show as *Exception* in the report. They are not sent to DefectDojo, and `-Apply` doesn't change them. For exceptions on many machines, use DefectDojo's risk acceptance on the findings instead.

## Configuration (`C:\ProgramData\vulnagent\defectdojo.json`)

| Key | Default | Meaning |
|---|---|---|
| `url`, `api_token` | – | DefectDojo address and API v2 key. |
| `product_type` | `Windows servers` | DefectDojo organization (product type in the API). *Windows endpoints*, for PCs, is set up on the server too. For another name, first run `sudo ./setup.sh --organization "<name>"` on the DefectDojo server. |
| `product_name` | `{host}` | The asset's name. `{host}` is the full DNS name, `{short}` the computer name. |
| `windows_update_source` | `default` | `default` uses the machine's own setting: WSUS if configured, otherwise Windows Update. `windows_update` asks Microsoft directly, bypassing WSUS. `microsoft_update` also covers SQL Server and Office, but only on machines where "updates for other Microsoft products" is enabled. |
| `include_non_security_updates` | `false` | Also report non-security updates, as Info. |
| `include_runtimes` | `true` | The end-of-life and patch checks for .NET, Java, Python, Node.js, PowerShell and SQL Server. |
| `include_outlook` | `true` | The [Outlook check](#outlook-check): classic Outlook compared with the latest Office security release. |
| `include_iis` | `true` | The [IIS / ASP.NET check](#iis--aspnet-check): on IIS hosts, the .NET Framework `System.Web` build compared with the December 2026 NemesIIS fix. |
| `include_winget` | `true` | Outdated applications, where winget is installed. |
| `eol_warning_days` | `90` | Warn this many days before Windows support ends. |
| `include_certificates` | `true` | The certificate check. |
| `include_valid_certificates` | `true` | Also list valid certificates, as Info. Set to `false` to see only expired and expiring ones. |
| `certificate_stores` | `["My", "WebHosting", "Remote Desktop"]` | Stores under `Cert:\LocalMachine` to check. Add `"Root"` and `"CA"` to include trusted root and intermediate CAs. Those also contain old Microsoft roots that Windows keeps on purpose, which then show as expired. |
| `cert_warning_days` | `30` | Report certificates expiring within this many days as Medium. |
| `install_updates` | `none` | `security` or `all`: install updates before each scan (see below). |
| `reboot_after_updates` | `false` | Restart 10 minutes after the scan when installed updates need it. |
| `remote_actions` | `true` | Do what administrators ask for on the page of the machine in DefectDojo. See [Actions from DefectDojo](#actions-from-defectdojo). |
| `winget_upgrade` | `false` | Also run `winget upgrade --all`. This accepts the apps' licence terms. |
| `close_old_findings` | `true` | Close findings that are no longer found. Skipped automatically when part of the scan failed. |
| `minimum_severity` | `Info` | Don't import findings below this. |
| `verify_tls` | `true` | `false` accepts any certificate (same as `-Insecure`). |
| `hardening_engagement`, `hardening_test_title` | `hardening` | Where the hardening findings go in each asset. |
| `hardening_exclude` | `[]` | Hardening checks that are accepted deviations on this machine: IDs, patterns such as `"DEF-*"`, or areas such as `"Firewall"`. |
| `hardening_include_passed` | `false` | Also send passed hardening checks, as Info, for a complete compliance record in DefectDojo. |
| `cis_checks` | `true` | Also check the CIS Level 1 settings outside the Microsoft baseline (`CIS-001` and up). |
| `iis_checks` | `true` | Check the IIS settings (`IIS-01` and up), where IIS is installed. |
| `sql_checks` | `true` | Check the SQL Server settings (`SQL-01` and up), where SQL Server is installed. |
| `include_ai_agents` | `true` | Run the AI agent scan with each scan. `install.ps1 -NoAiScan` sets it to `false`. |
| `ai_engagement`, `ai_test_title` | `ai-agents` | Where the AI agent findings go in each asset. |
| `ai_inventory` | `true` | Also send every AI agent and MCP server found, as Info. |
| `ai_osv` | `true` | Look up known vulnerabilities of the AI agents on OSV.dev. Set to `false` on machines without internet access. |
| `ai_allowed` | `[]` | Approved AI agents (names as in the report, wildcards allowed). When set, every other agent is reported. |
| `ai_blocked` | `[]` | AI agents that are not allowed: reported as High. |
| `ai_unapproved_severity` | `Medium` | Severity of an agent that isn't in `ai_allowed`. |
| `ai_ignore` | `[]` | AI agent findings to leave out: agent names, finding IDs such as `ai-mcp-unpinned`, or unique IDs (wildcards allowed). |

## Patching

### Now, by hand

```powershell
powershell -ExecutionPolicy Bypass -File "C:\Program Files\vulnagent\vulnagent-win.ps1" -InstallUpdates security
```

This installs the missing security updates (`-InstallUpdates all` installs every update), then scans and uploads, so DefectDojo shows what is still missing. **It never restarts the server**, even if `reboot_after_updates` is on in the config. When a restart is needed, the output says `RESTART NEEDED`, and a "Restart pending" finding stays open until you restart.

Run it in a local administrator PowerShell, or through Remote Desktop. Windows doesn't allow installing updates from a remote PowerShell session (`Invoke-Command`, `Enter-PSSession`); that fails with `0x80070005`.

### Every night

Off by default. To turn it on for a server, set `"install_updates": "security"` in its config (and optionally `"reboot_after_updates": true`). The nightly run then installs the missing security updates, scans, and reports what is still missing.

It skips three kinds of update, which you install by hand:

- Feature upgrades, such as a new Windows version.
- Updates with a licence agreement.
- Updates that need user input.

On servers that WSUS or another patch tool already manages, leave it at `none` and use the DefectDojo findings to see what that tool missed.

## Troubleshooting

| Message in the log | Cause and fix |
|---|---|
| `Windows Update: 0x8024402C` / `0x80072EE2` / `0x80072EFD` | The server can't reach its update server. Check DNS, the proxy, or the WSUS address in Group Policy. |
| `Windows Update: 0x80244019` | The WSUS address is wrong. |
| `Windows Update: 0x80248014` | `microsoft_update` is set, but Microsoft Update isn't enabled on this machine. Use `default`. |
| `cannot download end-of-life data` | No internet access to `endoflife.date`. The last download is reused for 30 days. For servers that are always offline, set `include_runtimes` to `false`. |
| `DefectDojo returned HTTP 401` | Wrong API key in the config. |
| `cannot reach DefectDojo` | Firewall: the server needs TCP 8443 (or the port in your URL) to the DefectDojo server. |
| `winget upgrade failed` | winget can't open its source as SYSTEM, which is common on Windows Server 2019. Set `include_winget` to `false`. |
| `vulnagent.log`: `OSV.dev: ...` | No internet access to `api.osv.dev`. The rest of the AI agent scan is complete; set `ai_osv` to `false` on machines that are always offline. |
| `vulnagent.log`: `<tool> config <file>: cannot read` | That config file isn't valid JSON (the tool would fail to read it too). The other configs are still checked. |
| `hardening.log`: `X still fails after the change (a Group Policy may set it back)` | A domain GPO sets this setting to another value. Change it in the GPO, or add the check to `hardening_exclude`. |
| `hardening.log`: `the audit policy could not be read` | `auditpol.exe` failed. Run the script as administrator or SYSTEM. |
| Defender checks missing from the hardening report | Defender is not the active antivirus (passive mode, or another antivirus). Check `DEF-01`. |
| `hardening.log`: `SQL-..: <instance>: could not connect to ...` | The SQL Server instance is stopped, or NT AUTHORITY\SYSTEM has no login in it (it has one by default). Start the instance or recreate the login with only CONNECT SQL; or set `sql_checks` to `false`. |
| `hardening.log`: `IIS-..: could not read the IIS configuration` | A website's `web.config` is missing or not valid XML, or its folder is gone. The message names the website. |

**WSUS note:** with WSUS, "missing" means approved in WSUS and not yet installed. Updates that nobody has approved in WSUS don't appear. To compare against everything Microsoft has released, set `windows_update_source` to `windows_update`. The server then needs internet access to Windows Update.
