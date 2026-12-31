<#
.SYNOPSIS
    vulnagent-local scan for Windows: finds missing Windows security updates,
    end-of-life Windows versions, outdated runtimes and applications, and the
    AI agents on the machine and the risks they bring, and writes the reports
    on this machine. Nothing is sent to a server, unless you set up a webhook
    for alerts.

.DESCRIPTION
    install-local.ps1 sets up vulnagent-local-monitor.ps1 as a daily scheduled
    task (runs as SYSTEM), which starts this script. Each run does two scans.

    The vulnerability scan:

      * optionally installs updates first (install_updates in the config, off
        by default),
      * asks Windows Update, or the machine's WSUS server, which updates are
        missing,
      * checks the Windows version, SQL Server, .NET, Java, Python, Node.js and
        PowerShell 7 against endoflife.date,
      * checks classic Outlook (Microsoft 365 Apps, Office LTSC) for the
        latest Office security release, which fixes CVE-2026-124194 (exploited)
        and the critical Outlook bugs of November 2026, where Outlook is installed,
      * checks IIS hosts for the December 2026 classic ASP.NET / .NET Framework
        remote code execution bug NemesIIS (CVE-2026-142748, exploited) and the
        related IIS updates (CVE-2026-105519, CVE-2026-145705),
      * marks findings whose CVE is in CISA's list of known exploited
        vulnerabilities (KEV) as Critical,
      * lists applications that winget can upgrade (when winget is present),
      * lists the machine's certificates (Personal, Web Hosting and Remote
        Desktop stores) and flags expired and soon-expiring ones.

    The AI agent scan (include_ai_agents in the config, on by default) looks in
    every user profile and machine-wide for:

      * AI coding agents (Claude Code, Codex CLI, Gemini CLI, GitHub Copilot
        CLI, Aider, ...), AI code editors (Cursor, Windsurf, Kiro, ...) and
        agent extensions (GitHub Copilot, Cline, Roo Code, Continue, ...),
      * AI assistant apps (Claude, ChatGPT, Microsoft Copilot, ...),
      * local AI servers (Ollama, LM Studio, Jan, GPT4All, llama.cpp, Open
        WebUI, LiteLLM, ...) and agent frameworks in Python (LangChain, CrewAI,
        AutoGen, ...),
      * the MCP servers configured for these tools,

    and reports:

      * local AI servers that other machines can reach, or that run as SYSTEM,
      * API keys and tokens stored in plain text in AI agent and MCP configs
        (the report shows only the first characters),
      * agents set to run commands without asking (Claude Code
        bypassPermissions, Codex approval_policy "never", ...),
      * known vulnerabilities of the installed versions and of pinned MCP
        server packages, from OSV.dev,
      * MCP servers that start an unpinned package, use an unencrypted
        connection, run a risky command or can read a whole drive or profile,
      * AI agents your policy doesn't allow (ai_allowed, ai_blocked),
      * every AI agent and MCP server found, as Info (an inventory).

    It only reads files, the registry and the process list: it runs nothing it
    finds and changes nothing.

    Each scan compares its findings with the previous run (what is new, what
    was fixed) and writes its own reports to C:\vulnagent-local\reports:
    scan.html and ai.html (open in a browser), scan.json and ai.json (all
    data), scan-findings.json and ai-findings.json, a dated copy in
    reports\history and index.html, which lists all of them. Old copies are
    deleted after keep_reports_days (90). Both log to C:\vulnagent-local\scan.log.

    The only network access is to Windows Update or WSUS, endoflife.date,
    winget's sources, OSV.dev (package names and versions only), the CISA KEV
    list (cisa.gov, or its copy on GitHub) and your webhook, if you set one.
    Needs only Windows PowerShell 5.1 (built into Windows Server 2016 and
    later; install WMF 5.1 on 2012 and 2012 R2).

    New findings are also written to the Application event log (source
    vulnagent-local, IDs 4101 for the scan and 4102 for the AI agent scan).

    Exit codes: 0 done, 2 part of a scan failed (a report may be incomplete
    or missing), 3 failed (no report written).

.EXAMPLE
    vulnagent-local-scan.ps1
    Run both scans and write the reports, using C:\vulnagent-local\config.json.

.EXAMPLE
    vulnagent-local-scan.ps1 -Html $env:TEMP\vulnagent.html
    Also write the HTML reports where your browser can open them without
    administrator rights: vulnagent.html and vulnagent-ai.html.

.EXAMPLE
    vulnagent-local-scan.ps1 -Only ai -Html $env:TEMP\ai.html
    Only the AI agent scan: about a minute, without the Windows Update search.

.EXAMPLE
    vulnagent-local-scan.ps1 -InstallUpdates security
    Install the missing security updates now, then scan. Never restarts the
    machine: the log says when a restart is needed.
#>
[CmdletBinding()]
param(
    [string]$ConfigPath,
    [string]$Output,
    [string]$Html,
    [switch]$NoPatch,
    [ValidateSet('none', 'security', 'all')][string]$InstallUpdates,
    [switch]$NoRestart,
    [string]$WebhookUrl,
    [ValidateSet('scan', 'ai')][string]$Only
)
$ErrorActionPreference = 'Stop'
$VERSION = '1.3.0'
$SCAN_TYPE = 'Generic Findings Import'
$EOL_API = 'https://endoflife.date/api/'
$OSV_QUERY_URL = 'https://api.osv.dev/v1/query'
$CISA_KEV_URLS = @('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
                   'https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json')   # CISA's own copy
$DataDir = Join-Path "$env:SystemDrive\" 'vulnagent-local'   # C:\vulnagent-local
if (-not $ConfigPath) { $ConfigPath = Join-Path $DataDir 'config.json' }
$LogFile = Join-Path $DataDir 'scan.log'

$DefaultConfig = [ordered]@{
    windows_update_source        = 'default'          # default (WSUS if configured) | windows_update | microsoft_update
    include_non_security_updates = $false
    include_runtimes             = $true
    include_outlook              = $true              # check classic Outlook for missing Office security releases
    include_iis                  = $true              # check IIS/ASP.NET for the December 2026 .NET Framework RCE (NemesIIS, CVE-2026-142748)
    include_winget               = $true
    include_cisa_kev             = $true              # cross-reference CVEs against CISA Known Exploited Vulnerabilities (cached 24h)
    eol_warning_days             = 90
    include_certificates         = $true
    include_valid_certificates   = $true              # also list valid certificates, as Info (inventory)
    certificate_stores           = @('My', 'WebHosting', 'Remote Desktop')  # under Cert:\LocalMachine
    cert_warning_days            = 30
    install_updates              = 'none'             # none | security | all
    exclude_kb                   = @()                # KB IDs to skip during auto-install (e.g. 'KB5034441')
    max_updates_per_run          = 0                  # 0 = no limit
    winget_upgrade               = $false
    reboot_after_updates         = $false             # kept false by default; -NoRestart always overrides
    event_log_alerts             = $true              # write Windows Application Event Log entries on new findings
    alert_webhook_url            = ''                 # optional HTTPS URL to POST JSON alerts when new findings appear
    alert_webhook_headers        = @{}                # optional extra HTTP headers (e.g. X-Api-Key)
    alert_webhook_format         = 'json'             # json | slack | teams | discord
    alert_min_severity           = 'High'             # Critical | High | Medium | Low | Info
    alert_on_new_only            = $true              # only fire webhook when NEW findings are detected
    include_ai_agents            = $true              # also run the AI agent scan
    ai_inventory                 = $true              # list every AI agent and MCP server found, as Info
    ai_osv                       = $true              # look up known vulnerabilities on OSV.dev
    ai_allowed                   = @()                # when set, AI agents not named here are reported (wildcards allowed)
    ai_blocked                   = @()                # AI agents that are not allowed at all (wildcards allowed)
    ai_unapproved_severity       = 'Medium'           # severity of an agent missing from ai_allowed
    ai_ignore                    = @()                # agent names, finding IDs or unique IDs to leave out (wildcards allowed)
    keep_reports_days            = 90                 # dated copies in reports\history; 0 keeps them all
}

# Windows Update classification IDs (the names can be localised)
$UpdateClasses = @{
    '0fa1201d-4330-4fa8-8ae9-b877473b6441' = 'Security Updates'
    'e6cf1350-c01b-414d-a61f-263d14d133b4' = 'Critical Updates'
    'e0789628-ce08-4437-be74-2495b842f43b' = 'Definition Updates'
    '28bc880e-0592-4cbf-8f95-c79b17911d5f' = 'Update Rollups'
    'cd5ffd1e-e932-4e3a-bf74-18bf0b1bbd83' = 'Updates'
    'b54e7d24-7add-428f-8b75-90a396fa584f' = 'Feature Packs'
    '68c5b0a3-d1a6-4553-ae49-01d3a7827828' = 'Service Packs'
    '3689bdc8-b205-4af4-8d4a-a63924c5e9d5' = 'Upgrades'
    'b4832bd8-e735-4761-8daf-37f882276dab' = 'Tools'
    'ebfc1fc5-71a4-4f7b-9aca-3b9a503104a0' = 'Drivers'
}
$MsrcSeverity = @{ Critical = 'Critical'; Important = 'High'; Moderate = 'Medium'; Low = 'Low' }
$MicrosoftUpdateService = '7971f918-a847-4430-9279-4a52d1efe18d'

$WUErrors = @{
    '0x8024402C' = 'cannot reach the update server: check DNS, the proxy or the WSUS address'
    '0x80072EE2' = 'the connection to the update server timed out'
    '0x80072EFD' = 'cannot connect to the update server'
    '0x8024401C' = 'the update server timed out'
    '0x80244022' = 'the update server returned HTTP 503'
    '0x80244019' = 'the update server returned HTTP 404: check the WSUS address'
    '0x80240438' = 'Windows Update is blocked (policy or proxy)'
    '0x8024002E' = 'access to Windows Update is disabled by policy'
    '0x80070005' = 'access denied: run as administrator or SYSTEM'
    '0x80248014' = 'Microsoft Update is not registered on this machine: use windows_update_source "default" or "windows_update"'
}

# Installed programs (Uninstall registry) that are checked against endoflife.date.
# Version: group v from the name, or m + u for Java 8 style "8u401", else DisplayVersion.
$RuntimeRules = @(
    @{ product = 'python';          label = 'Python';               cycle = 'minor';  re = '^Python (?<v>\d+\.\d+\.\d+)( \((32|64)-bit\))?$' }
    @{ product = 'nodejs';          label = 'Node.js';              cycle = 'major';  re = '^Node\.js$' }
    @{ product = 'dotnet';          label = '.NET Runtime';         cycle = 'dotnet'; re = '^Microsoft \.NET (Core )?Runtime - (?<v>\d+\.\d+\.\d+)' }
    @{ product = 'dotnet';          label = 'ASP.NET Core Runtime'; cycle = 'dotnet'; re = '^Microsoft ASP\.NET Core (?<v>\d+\.\d+\.\d+) (- )?Shared Framework' }
    @{ product = 'dotnet';          label = '.NET Desktop Runtime'; cycle = 'dotnet'; re = '^Microsoft Windows Desktop Runtime - (?<v>\d+\.\d+\.\d+)' }
    @{ product = 'powershell';      label = 'PowerShell';           cycle = 'minor';  re = '^PowerShell 7-(x64|x86|arm64)$' }
    @{ product = 'oracle-jdk';      label = 'Oracle Java';          cycle = 'major';  re = '^Java(\(TM\))? (SE Development Kit )?(?<m>\d+) Update (?<u>\d+)' }
    @{ product = 'oracle-jdk';      label = 'Oracle Java';          cycle = 'major';  re = '^Java(\(TM\))? SE Development Kit (?<v>\d+(\.\d+)*)' }
    @{ product = 'eclipse-temurin'; label = 'Eclipse Temurin';      cycle = 'major';  re = '^Eclipse Temurin (JDK|JRE) with Hotspot (?<v>\d+[0-9u.+-]*)' }
)

# Classic Outlook: the Office builds of the latest security release that fix the Outlook
# vulnerabilities, per update channel. Source:
# https://learn.microsoft.com/officeupdates/microsoft365-apps-security-updates
# A build is fixed when it is at least the listed build of the same version (the number
# before the dot), or newer than every listed version.
$OutlookAdvisory = @{
    name      = 'November 2026'
    released  = '2026-11-10'
    exploited = @('CVE-2026-124194')
    critical  = @('CVE-2026-110043', 'CVE-2026-110068', 'CVE-2026-111309')
    cves      = @('CVE-2026-124194', 'CVE-2026-110043', 'CVE-2026-110068', 'CVE-2026-111309', 'CVE-2026-119993',
                  'CVE-2026-119995', 'CVE-2026-119996', 'CVE-2026-119997', 'CVE-2026-123375', 'CVE-2026-123376',
                  'CVE-2026-123377', 'CVE-2026-123378', 'CVE-2026-123379', 'CVE-2026-123380', 'CVE-2026-123381',
                  'CVE-2026-123382', 'CVE-2026-123383', 'CVE-2026-123384', 'CVE-2026-123385', 'CVE-2026-124227',
                  'CVE-2026-124228')
    builds    = [ordered]@{
        Current           = @('20527.20196')
        MonthlyEnterprise = @('20527.20194', '20430.20264', '20326.20320')
        SemiAnnual        = @('20527.20192', '20430.20262', '20326.20318')
        LTSC2024          = @('17932.21140')
        LTSC2021          = @('14334.21048')
        LTSC2019          = @('10417.20236')
    }
    # Microsoft does not list these as affected by the exploited CVE
    not_exploited = @('LTSC2019')
}
# Click-to-Run channel GUIDs (the last part of UpdateChannel or CDNBaseUrl) and policy names
$OfficeChannels = @{
    '492350f6-3a01-4f97-b9c0-c7c6ddf67d60' = 'Current';           '64256afe-f5d9-4f86-8936-8840a6a4f5be' = 'CurrentPreview'
    '5440fd1f-7ecb-4221-8110-145efaa6372f' = 'Beta';              '55336b82-a18d-4dd6-b5f6-9e5095c314a6' = 'MonthlyEnterprise'
    '7ffbc6bf-bc32-4f92-8982-f9dd17fd3114' = 'SemiAnnual';        'b8f9b850-328d-4355-9145-c59439a0c4cf' = 'SemiAnnualPreview'
    'f2e724c1-748f-4b47-8fb8-8e0d210e9208' = 'LTSC2019';          '5030841d-c919-4594-8d2d-84ae4f96e58e' = 'LTSC2021'
    '7983bac0-e531-40cf-be00-fd24fe66619c' = 'LTSC2024'
    Current = 'Current'; FirstReleaseCurrent = 'CurrentPreview'; InsiderFast = 'Beta'; MonthlyEnterprise = 'MonthlyEnterprise'
    Deferred = 'SemiAnnual'; FirstReleaseDeferred = 'SemiAnnualPreview'
}
$OfficeChannelNames = @{
    Current = 'Current Channel'; CurrentPreview = 'Current Channel (Preview)'; Beta = 'Beta Channel'
    MonthlyEnterprise = 'Monthly Enterprise Channel'; SemiAnnual = 'Semi-Annual Enterprise Channel'
    SemiAnnualPreview = 'Semi-Annual Enterprise Channel (Preview)'
    LTSC2019 = 'Office 2019 volume licensed'; LTSC2021 = 'Office LTSC 2021'; LTSC2024 = 'Office LTSC 2024'
}
# Outlook installed with Windows Installer (MSI): Office folder -> name, end of support
$OutlookMsi = @{
    Office16 = @('Outlook 2016', '2025-10-14'); Office15 = @('Outlook 2013', '2023-04-11'); Office14 = @('Outlook 2010', '2020-10-13')
}

# Classic ASP.NET on the .NET Framework, reached through IIS: the December 2026
# vulnerabilities, chiefly NemesIIS (CVE-2026-142748), an unauthenticated remote
# code execution bug that is exploited in the wild and in CISA's KEV catalog. The
# fix is the December 8, 2026 .NET Framework update plus a full server reboot; the
# December 10 out-of-band IIS update fixes the related CVE-2026-105519. A .NET
# Framework line is fixed when its System.Web build is at least the build below.
# Sources: https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748
#          https://www.tenable.com/blog/cve-2026-142748-nemesiis-faq-remote-code-execution-in-microsoft-iis-asp-net-framework
$IisAdvisory = @{
    name      = 'December 2026'
    released  = '2026-12-08'
    exploited = @('CVE-2026-142748', 'CVE-2026-105519')
    critical  = @('CVE-2026-142748', 'CVE-2026-105519')
    cves      = @('CVE-2026-142748', 'CVE-2026-105519', 'CVE-2026-145705')
    # .NET Framework line -> the System.Web build that first carries the December fix
    fixed = [ordered]@{
        '4.8.1' = '4.8.9366.0'      # 4.8.10011.0 on Windows 11 26H2 (see fixed_4811_win26h2)
        '4.8'   = '4.8.4813.0'
        '4.7'   = '4.7.4152.0'      # 4.6.2, 4.7, 4.7.1 and 4.7.2
        '2.0'   = '2.0.50727.9192'  # 2.0/3.5; the December build varies by Windows version
    }
    fixed_4811_win26h2 = '4.8.10011.0'
    fixed_20_min       = '2.0.50727.8990'  # below this, the 2.0/3.5 line is certainly unpatched
}

# AI agent scan: finding kinds, and what is looked for
$AiFindingKinds = [ordered]@{
    exposed = 'Network'; service = 'Service'; secret = 'Secret'; setting = 'Setting'; vulnerability = 'Vulnerability'
    policy = 'Policy'; mcp = 'MCP server'; inventory = 'Inventory'
}
$AiKinds = [ordered]@{
    cli = 'AI coding agent'; ide = 'AI code editor'; ext = 'Editor extension'; desktop = 'AI assistant app'
    server = 'Local AI server'; framework = 'Agent framework (Python)'
}

# What is looked for. app: files, where L = the user's AppData\Local, R = AppData\Roaming,
# H = the user's profile folder, P = Program Files (both), M = the machine's application data
# folder for all users, A = an absolute path.
# npm: global npm packages. ext: VS Code (and Cursor, Windsurf, ...) extension IDs.
# py: Python packages. appx: Store app names. proc: process names of local AI servers,
# cmd: a regex for their command line. appOsv: OSV.dev package for the app's version.
# port: the server's default port.
$AiCatalog = @(
    # AI coding agents
    @{ name = 'Claude Code'; kind = 'cli'; vendor = 'Anthropic'; npm = @('@anthropic-ai/claude-code'); ext = @('anthropic.claude-code')
       app = @('H:.local\bin\claude.exe'); versions = 'H:.local\share\claude\versions'; appOsv = @('npm', '@anthropic-ai/claude-code') }
    @{ name = 'Codex CLI'; kind = 'cli'; vendor = 'OpenAI'; npm = @('@openai/codex'); ext = @('openai.chatgpt') }
    @{ name = 'Gemini CLI'; kind = 'cli'; vendor = 'Google'; npm = @('@google/gemini-cli') }
    @{ name = 'GitHub Copilot CLI'; kind = 'cli'; vendor = 'GitHub'; npm = @('@github/copilot') }
    @{ name = 'Qwen Code'; kind = 'cli'; vendor = 'Alibaba'; npm = @('@qwen-code/qwen-code') }
    @{ name = 'OpenCode'; kind = 'cli'; vendor = 'SST'; npm = @('opencode-ai') }
    @{ name = 'Amp'; kind = 'cli'; vendor = 'Sourcegraph'; npm = @('@sourcegraph/amp'); ext = @('sourcegraph.amp') }
    @{ name = 'Augment'; kind = 'cli'; vendor = 'Augment Code'; npm = @('@augmentcode/auggie'); ext = @('augment.vscode-augment') }
    @{ name = 'Cline'; kind = 'ext'; vendor = 'Cline'; npm = @('cline'); ext = @('saoudrizwan.claude-dev') }
    @{ name = 'Aider'; kind = 'cli'; vendor = 'Aider'; py = @('aider-chat') }
    @{ name = 'Open Interpreter'; kind = 'cli'; vendor = 'Open Interpreter'; py = @('open-interpreter') }
    @{ name = 'OpenHands'; kind = 'cli'; vendor = 'All Hands AI'; py = @('openhands-ai') }
    @{ name = 'Goose'; kind = 'cli'; vendor = 'Block'; app = @('L:Programs\Goose\Goose.exe', 'H:.local\bin\goose.exe') }
    # AI code editors
    @{ name = 'Antigravity'; kind = 'ide'; vendor = 'Google'; app = @('L:Programs\Antigravity\Antigravity.exe', 'P:Antigravity\Antigravity.exe'); uninstall = '^Antigravity( \(User\))?$' }
    @{ name = 'Cursor'; kind = 'ide'; vendor = 'Anysphere'; app = @('L:Programs\cursor\Cursor.exe', 'P:cursor\Cursor.exe'); uninstall = '^Cursor( \(User\))?$' }
    @{ name = 'Windsurf'; kind = 'ide'; vendor = 'Windsurf'; app = @('L:Programs\Windsurf\Windsurf.exe', 'P:Windsurf\Windsurf.exe'); ext = @('codeium.codeium', 'codeium.windsurf') }
    @{ name = 'Kiro'; kind = 'ide'; vendor = 'Amazon'; app = @('L:Programs\Kiro\Kiro.exe', 'P:Kiro\Kiro.exe') }
    @{ name = 'Trae'; kind = 'ide'; vendor = 'ByteDance'; app = @('L:Programs\Trae\Trae.exe') }
    @{ name = 'Zed'; kind = 'ide'; vendor = 'Zed Industries'; app = @('L:Programs\Zed\Zed.exe', 'P:Zed\Zed.exe') }
    # agent extensions for VS Code and its forks
    @{ name = 'GitHub Copilot'; kind = 'ext'; vendor = 'GitHub'; ext = @('github.copilot', 'github.copilot-chat') }
    @{ name = 'Roo Code'; kind = 'ext'; vendor = 'Roo Code'; ext = @('rooveterinaryinc.roo-cline') }
    @{ name = 'Kilo Code'; kind = 'ext'; vendor = 'Kilo Code'; ext = @('kilocode.kilo-code') }
    @{ name = 'Continue'; kind = 'ext'; vendor = 'Continue'; ext = @('continue.continue') }
    @{ name = 'Amazon Q'; kind = 'ext'; vendor = 'Amazon'; ext = @('amazonwebservices.amazon-q-vscode') }
    @{ name = 'Gemini Code Assist'; kind = 'ext'; vendor = 'Google'; ext = @('google.geminicodeassist') }
    @{ name = 'Tabnine'; kind = 'ext'; vendor = 'Tabnine'; ext = @('tabnine.tabnine-vscode') }
    # AI assistant apps
    @{ name = 'Claude desktop app'; kind = 'desktop'; vendor = 'Anthropic'; app = @('L:AnthropicClaude\claude.exe'); appx = @('*Claude*'); appxPublisher = '*Anthropic*' }
    @{ name = 'ChatGPT desktop app'; kind = 'desktop'; vendor = 'OpenAI'; appx = @('OpenAI.ChatGPT*') }
    @{ name = 'Microsoft Copilot'; kind = 'desktop'; vendor = 'Microsoft'; appx = @('Microsoft.Copilot') }
    @{ name = 'Perplexity'; kind = 'desktop'; vendor = 'Perplexity'; app = @('L:Programs\Perplexity\Perplexity.exe') }
    # local AI servers
    @{ name = 'Ollama'; kind = 'server'; vendor = 'Ollama'; app = @('L:Programs\Ollama\ollama.exe', 'P:Ollama\ollama.exe'); uninstall = '^Ollama'
       proc = @('ollama', 'ollama app'); appOsv = @('Go', 'github.com/ollama/ollama'); port = @(11434) }
    @{ name = 'LM Studio'; kind = 'server'; vendor = 'Element Labs'; uninstall = '^LM Studio'; proc = @('LM Studio', 'lms'); port = @(1234)
       app = @('L:Programs\LM Studio\LM Studio.exe', 'L:Programs\lm-studio\LM Studio.exe', 'P:LM Studio\LM Studio.exe', 'H:.lmstudio\bin\lms.exe') }
    @{ name = 'Jan'; kind = 'server'; vendor = 'Menlo Research'; app = @('L:Programs\jan\Jan.exe'); proc = @('Jan'); port = @(1337) }
    @{ name = 'GPT4All'; kind = 'server'; vendor = 'Nomic'; app = @('H:gpt4all\bin\chat.exe', 'P:gpt4all\bin\chat.exe'); uninstall = '^GPT4All'; port = @(4891) }
    @{ name = 'AnythingLLM'; kind = 'server'; vendor = 'Mintplex Labs'; proc = @('AnythingLLM'); port = @(3001)
       app = @('L:Programs\AnythingLLM\AnythingLLM.exe', 'L:Programs\anythingllm-desktop\AnythingLLM.exe') }
    @{ name = 'Msty'; kind = 'server'; vendor = 'CloudStack'; app = @('L:Programs\Msty\Msty.exe'); proc = @('Msty') }
    @{ name = 'llama.cpp server'; kind = 'server'; vendor = 'ggml'; proc = @('llama-server') }
    @{ name = 'KoboldCpp'; kind = 'server'; vendor = 'KoboldCpp'; proc = @('koboldcpp', 'koboldcpp_cu12', 'koboldcpp_nocuda'); port = @(5001) }
    @{ name = 'LocalAI'; kind = 'server'; vendor = 'LocalAI'; proc = @('local-ai') }
    @{ name = 'Open WebUI'; kind = 'server'; vendor = 'Open WebUI'; py = @('open-webui'); cmd = '(?i)open[-_]webui' }
    @{ name = 'vLLM'; kind = 'server'; vendor = 'vLLM'; py = @('vllm'); cmd = '(?i)\bvllm\b' }
    @{ name = 'LiteLLM'; kind = 'server'; vendor = 'BerriAI'; py = @('litellm'); cmd = '(?i)\blitellm\b'; port = @(4000) }
    @{ name = 'llama-cpp-python'; kind = 'server'; vendor = 'llama-cpp-python'; py = @('llama-cpp-python'); cmd = '(?i)llama_cpp\.server' }
    @{ name = 'MCP Inspector'; kind = 'server'; vendor = 'Anthropic / MCP'; npm = @('@modelcontextprotocol/inspector'); cmd = '(?i)(@modelcontextprotocol[/\\]inspector|mcp-inspector)'; port = @(6274, 6277) }
    @{ name = 'MCP Remote / Proxy'; kind = 'server'; vendor = 'MCP'; npm = @('mcp-remote', 'supergateway'); py = @('mcp-proxy'); cmd = '(?i)\b(mcp-remote|mcp-proxy|supergateway)\b' }
    # agent & MCP frameworks (Python / Node.js)
    @{ name = 'MCP SDK (Python)'; kind = 'framework'; vendor = 'MCP'; py = @('mcp', 'fastmcp') }
    @{ name = 'MCP SDK (Node.js)'; kind = 'framework'; vendor = 'MCP'; npm = @('@modelcontextprotocol/sdk') }
    @{ name = 'LangChain'; kind = 'framework'; vendor = 'LangChain'; py = @('langchain', 'langchain-core', 'langchain-community', 'langchain-experimental') }
    @{ name = 'LangGraph'; kind = 'framework'; vendor = 'LangChain'; py = @('langgraph') }
    @{ name = 'CrewAI'; kind = 'framework'; vendor = 'CrewAI'; py = @('crewai') }
    @{ name = 'AutoGen'; kind = 'framework'; vendor = 'Microsoft'; py = @('autogen-agentchat', 'pyautogen', 'ag2') }
    @{ name = 'LlamaIndex'; kind = 'framework'; vendor = 'LlamaIndex'; py = @('llama-index', 'llama-index-core') }
    @{ name = 'Semantic Kernel'; kind = 'framework'; vendor = 'Microsoft'; py = @('semantic-kernel') }
    @{ name = 'smolagents'; kind = 'framework'; vendor = 'Hugging Face'; py = @('smolagents') }
    @{ name = 'OpenAI Agents SDK'; kind = 'framework'; vendor = 'OpenAI'; py = @('openai-agents') }
    @{ name = 'Anthropic Agent SDK'; kind = 'framework'; vendor = 'Anthropic'; py = @('claude-agent-sdk'); npm = @('@anthropic-ai/claude-agent-sdk') }
    @{ name = 'Google ADK'; kind = 'framework'; vendor = 'Google'; py = @('google-adk') }
    @{ name = 'PydanticAI'; kind = 'framework'; vendor = 'Pydantic'; py = @('pydantic-ai', 'pydantic-ai-slim') }
    @{ name = 'Strands Agents'; kind = 'framework'; vendor = 'AWS'; py = @('strands-agents') }
    @{ name = 'Browser Use'; kind = 'framework'; vendor = 'Browser Use'; py = @('browser-use') }
    @{ name = 'Letta'; kind = 'framework'; vendor = 'Letta'; py = @('letta') }
)

# Editors that share the VS Code layout: extension folder (in the profile) and settings folder (in AppData\Roaming)
$Editors = @(
    @{ name = 'VS Code'; ext = '.vscode\extensions'; data = 'Code' }
    @{ name = 'VS Code Insiders'; ext = '.vscode-insiders\extensions'; data = 'Code - Insiders' }
    @{ name = 'VSCodium'; ext = '.vscode-oss\extensions'; data = 'VSCodium' }
    @{ name = 'Antigravity'; ext = '.antigravity\extensions'; data = 'Antigravity' }
    @{ name = 'Cursor'; ext = '.cursor\extensions'; data = 'Cursor' }
    @{ name = 'Windsurf'; ext = '.windsurf\extensions'; data = 'Windsurf' }
    @{ name = 'Kiro'; ext = '.kiro\extensions'; data = 'Kiro' }
    @{ name = 'Trae'; ext = '.trae\extensions'; data = 'Trae' }
)

# Global package folders, per user (and Python machine-wide)
$NpmDirs = @('R:npm\node_modules', 'L:pnpm\global\5\node_modules', 'H:.bun\install\global\node_modules')
$PythonDirs = @(
    'L:Programs\Python\Python*\Lib\site-packages', 'R:Python\Python*\site-packages',
    'H:pipx\venvs\*\Lib\site-packages', 'L:pipx\pipx\venvs\*\Lib\site-packages', 'R:uv\tools\*\Lib\site-packages',
    'H:anaconda3\Lib\site-packages', 'H:anaconda3\envs\*\Lib\site-packages',
    'H:miniconda3\Lib\site-packages', 'H:miniconda3\envs\*\Lib\site-packages',
    'P:Python*\Lib\site-packages', 'A:C:\Python*\Lib\site-packages',
    'M:anaconda3\Lib\site-packages', 'M:miniconda3\Lib\site-packages'
)

# Config files with MCP servers and keys. mcp: where the servers are (a property path,
# "projects.*.mcpServers" for each project); scope "all" checks the whole file for secrets,
# "mcp" only the MCP servers (for files with other content, such as chat history).
$AgentConfigs = @(
    @{ client = 'Claude Code'; file = 'H:.claude.json'; mcp = @('mcpServers', 'projects.*.mcpServers'); scope = 'mcp' }
    @{ client = 'Claude Code'; file = 'H:.claude\mcp.json'; mcp = @('mcpServers'); scope = 'all' }
    @{ client = 'Claude Code'; file = 'H:.claude\settings.json'; scope = 'all' }
    @{ client = 'Claude Code'; file = 'H:.claude\settings.local.json'; scope = 'all' }
    @{ client = 'Claude desktop app'; file = 'R:Claude\claude_desktop_config.json'; mcp = @('mcpServers'); scope = 'all' }
    @{ client = 'Antigravity'; file = 'H:.gemini\antigravity\mcp_config.json'; mcp = @('mcpServers'); scope = 'all' }
    @{ client = 'Cursor'; file = 'H:.cursor\mcp.json'; mcp = @('mcpServers'); scope = 'all' }
    @{ client = 'Windsurf'; file = 'H:.codeium\windsurf\mcp_config.json'; mcp = @('mcpServers'); scope = 'all' }
    @{ client = 'Kiro'; file = 'H:.kiro\settings\mcp.json'; mcp = @('mcpServers'); scope = 'all' }
    @{ client = 'Amazon Q'; file = 'H:.aws\amazonq\mcp.json'; mcp = @('mcpServers'); scope = 'all' }
    @{ client = 'LM Studio'; file = 'H:.lmstudio\mcp.json'; mcp = @('mcpServers'); scope = 'all' }
    @{ client = 'Gemini CLI'; file = 'H:.gemini\settings.json'; mcp = @('mcpServers'); scope = 'all' }
    @{ client = 'GitHub Copilot CLI'; file = 'H:.copilot\mcp-config.json'; mcp = @('mcpServers'); scope = 'all' }
    @{ client = 'OpenCode'; file = 'H:.config\opencode\opencode.json'; mcp = @('mcp'); scope = 'all' }
    @{ client = 'Zed'; file = 'R:Zed\settings.json'; mcp = @('context_servers'); scope = 'mcp'; jsonc = $true }
    @{ client = 'Continue'; file = 'H:.continue\config.json'; scope = 'all' }
    @{ client = 'Codex CLI'; file = 'H:.codex\config.toml'; format = 'toml'; scope = 'all' }
    @{ client = 'Continue'; file = 'H:.continue\config.yaml'; format = 'text'; scope = 'all' }
    @{ client = 'Goose'; file = 'R:Block\goose\config\config.yaml'; format = 'text'; scope = 'all' }
    @{ client = 'Goose'; file = 'H:.config\goose\config.yaml'; format = 'text'; scope = 'all' }
    @{ client = 'Aider'; file = 'H:.aider.conf.yml'; format = 'text'; scope = 'all' }
)
foreach ($e in $Editors) {
    $AgentConfigs += @{ client = $e.name; file = "R:$($e.data)\User\mcp.json"; mcp = @('servers'); scope = 'all' }
    $AgentConfigs += @{ client = $e.name; file = "R:$($e.data)\User\settings.json"; mcp = @('mcp.servers'); scope = 'mcp'; jsonc = $true }
    foreach ($x in @(@('Cline', 'saoudrizwan.claude-dev\settings\cline_mcp_settings.json'), @('Roo Code', 'rooveterinaryinc.roo-cline\settings\mcp_settings.json'),
                     @('Kilo Code', 'kilocode.kilo-code\settings\mcp_settings.json'))) {
        $AgentConfigs += @{ client = "$($x[0]) in $($e.name)"; file = "R:$($e.data)\User\globalStorage\$($x[1])"; mcp = @('mcpServers'); scope = 'all' }
    }
}

# Secrets in plain text: known token formats (High) and values of keys named like a secret (Medium)
$SecretPatterns = @(
    @{ kind = 'Anthropic API key'; re = '(?<![A-Za-z0-9])sk-ant-[A-Za-z0-9_-]{20,}' }
    @{ kind = 'OpenRouter API key'; re = '(?<![A-Za-z0-9])sk-or-v1-[A-Za-z0-9]{32,}' }
    @{ kind = 'OpenAI API key'; re = '(?<![A-Za-z0-9])sk-(proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}' }
    @{ kind = 'xAI API key'; re = '(?<![A-Za-z0-9])xai-[A-Za-z0-9_-]{24,}' }
    @{ kind = 'Groq API key'; re = '\bgsk_[A-Za-z0-9]{30,}' }
    @{ kind = 'Perplexity API key'; re = '\bpplx-[A-Za-z0-9]{30,}' }
    @{ kind = 'GitHub token'; re = '\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}' }
    @{ kind = 'GitLab token'; re = 'glpat-[A-Za-z0-9_-]{20,}' }
    @{ kind = 'Slack token'; re = 'xox[abposr]-[A-Za-z0-9-]{10,}' }
    @{ kind = 'AWS access key'; re = '\b(AKIA|ASIA)[0-9A-Z]{16}\b' }
    @{ kind = 'Google API key'; re = 'AIza[0-9A-Za-z_-]{35}' }
    @{ kind = 'Hugging Face token'; re = '\bhf_[A-Za-z0-9]{30,}' }
    @{ kind = 'Notion token'; re = '\b(ntn_[A-Za-z0-9]{30,}|secret_[A-Za-z0-9]{32,})' }
    @{ kind = 'Linear API key'; re = '\blin_api_[A-Za-z0-9]{30,}' }
    @{ kind = 'Tavily API key'; re = '\btvly-(dev-|prod-)?[A-Za-z0-9_-]{20,}' }
    @{ kind = 'Supabase token'; re = '\bsbp_[A-Za-z0-9]{30,}' }
    @{ kind = 'Stripe key'; re = '\b(sk|rk)_live_[A-Za-z0-9]{20,}' }
    @{ kind = 'Databricks token'; re = '\bdapi[a-f0-9]{32}\b' }
    @{ kind = 'Bearer token'; re = '(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{20,}' }
    @{ kind = 'Private key'; re = '-----BEGIN [A-Z ]*PRIVATE KEY-----' }
)
$SecretKeyRe = '(?i)(api[_-]?key|apikey|token|secret|passw(or)?d|pwd|credential|^auth(orization)?$|access[_-]?key|private[_-]?key|connection[_-]?string)'
$NotSecretKeyRe = '(?i)(path|file|dir|url|uri|env|var|name|type|mode|count|limit|max|min|budget|header|prefix|helper|command|endpoint|expires?)$|^max_?tokens$'

# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

function Write-Log([string]$Message) {
    $line = '{0} {1}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'), $Message
    Write-Host $Message
    try {
        if ((Test-Path $LogFile) -and (Get-Item $LogFile).Length -gt 2MB) {
            Move-Item $LogFile "$LogFile.1" -Force
        }
        Add-Content -Path $LogFile -Value $line -Encoding UTF8
    } catch { }
}

function Write-TextFile([string]$Path, [string]$Text) {
    $enc = New-Object Text.UTF8Encoding $false
    $dir = Split-Path -Path $Path -Parent
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $tmp = '{0}.{1}.{2}.tmp' -f $Path, $PID, ([Guid]::NewGuid().ToString('N').Substring(0, 8))
    try {
        [IO.File]::WriteAllText($tmp, $Text, $enc)
        for ($attempt = 1; $attempt -le 5; $attempt++) {
            try {
                if (Test-Path -LiteralPath $Path) {
                    [IO.File]::Replace($tmp, $Path, [NullString]::Value)
                } else {
                    [IO.File]::Move($tmp, $Path)
                }
                return
            } catch {
                if ($attempt -eq 5) { throw }
                Start-Sleep -Milliseconds (150 * $attempt)
            }
        }
    } finally {
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    }
}

function Write-JsonFile([string]$Path, $Object) {
    Write-TextFile $Path (ConvertTo-Json -InputObject $Object -Depth 8)
}

function Get-Clip([string]$Text, [int]$Max) {
    if ($Text.Length -le $Max) { return $Text }
    $Text.Substring(0, $Max - 3) + '...'
}

# -1, 0 or 1. Compares the numbers in two version strings ("8u401" < "8u511b33").
function Compare-Version([string]$A, [string]$B) {
    $x = @([regex]::Matches($A, '\d+') | ForEach-Object { [long]$_.Value })
    $y = @([regex]::Matches($B, '\d+') | ForEach-Object { [long]$_.Value })
    $n = [Math]::Max($x.Count, $y.Count)
    for ($i = 0; $i -lt $n; $i++) {
        $p = if ($i -lt $x.Count) { $x[$i] } else { 0 }
        $q = if ($i -lt $y.Count) { $y[$i] } else { 0 }
        if ($p -ne $q) { return [Math]::Sign($p - $q) }
    }
    0
}

function Get-CycleName([string]$Kind, [string]$Version) {
    $p = @([regex]::Matches($Version, '\d+') | ForEach-Object { $_.Value })
    switch ($Kind) {
        'major'  { return $p[0] }
        'minor'  { return '{0}.{1}' -f $p[0], $p[1] }
        'dotnet' { if ([int]$p[0] -ge 5) { return $p[0] } else { return '{0}.{1}' -f $p[0], $p[1] } }
    }
}

function Initialize-DataDir {
    if (-not (Test-Path $DataDir)) {
        # same access as install-local.ps1 sets: SYSTEM and Administrators only
        New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
        & icacls.exe $DataDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    }
    New-Item -ItemType Directory -Force -Path (Join-Path $DataDir 'reports\history') | Out-Null
}

$script:ConfigError = $null
function Read-Config([string]$Path) {
    $cfg = [ordered]@{}
    foreach ($k in $DefaultConfig.Keys) { $cfg[$k] = $DefaultConfig[$k] }
    if (Test-Path -LiteralPath $Path) {
        try {
            $raw = Get-Content -LiteralPath $Path -Raw
            if (-not [string]::IsNullOrWhiteSpace($raw)) {
                $j = $raw | ConvertFrom-Json
                foreach ($p in $j.PSObject.Properties) {
                    if (-not $p.Name.StartsWith('_')) { $cfg[$p.Name] = $p.Value }
                }
            }
        } catch {
            $script:ConfigError = "$Path is not valid JSON: $($_.Exception.Message)"
            Write-Log "WARN $script:ConfigError; using the defaults"
        }
    }
    $cfg
}

# TLS 1.2, plus 1.3 where Windows supports it (Windows 11, Server 2022): older versions list 1.3 but can't use it
function Enable-ModernTls {
    $p = [Net.ServicePointManager]::SecurityProtocol -bor 3072
    if ([Environment]::OSVersion.Version.Build -ge 20348) {
        try { [Net.ServicePointManager]::SecurityProtocol = $p -bor 12288; return } catch { }   # .NET before 4.8
    }
    [Net.ServicePointManager]::SecurityProtocol = $p
}

# The URL of a Slack, Teams or Discord webhook is a password: anyone who has it can post. Log only the server.
function Format-WebhookUrl([string]$Url) {
    if ($Url -match '^(https?://[^/?#@]+)([/?#]|$)') { return $Matches[1] + '/...' }
    '(webhook)'
}

# the alerts list the machine's weaknesses, so they are only sent encrypted
function Test-WebhookUrl([string]$Url) { $Url -match '^https://[^/\s]+' }

function Write-AppEvent([string]$Source, [int]$EventId, [string]$EntryType, [string]$Message) {
    if (-not [Diagnostics.EventLog]::SourceExists($Source)) {
        [Diagnostics.EventLog]::CreateEventSource($Source, 'Application')
    }
    $type = [Diagnostics.EventLogEntryType]::$EntryType
    $clipped = if ($Message.Length -gt 30000) { $Message.Substring(0, 29997) + '...' } else { $Message }
    [Diagnostics.EventLog]::WriteEntry($Source, $clipped, $type, $EventId)
}

# CVE -> entry of the CISA list; throws when the text is something else, such as a proxy's block page
function ConvertFrom-KevJson([string]$Raw) {
    $j = $null
    if ($PSVersionTable.PSVersion.Major -le 5) {
        try {
            # ConvertFrom-Json in 5.1 stops at 2 MB, and the list is about that size
            Add-Type -AssemblyName System.Web.Extensions -ErrorAction Stop
            $ser = New-Object System.Web.Script.Serialization.JavaScriptSerializer
            $ser.MaxJsonLength = [int]::MaxValue
            $j = $ser.DeserializeObject($Raw)
        } catch {
            $j = ConvertFrom-Json $Raw
        }
    } else {
        $j = ConvertFrom-Json $Raw
    }
    $list = if ($j -is [Collections.IDictionary]) { @($j['vulnerabilities']) } else { @($j.vulnerabilities) }
    $map = @{}
    foreach ($v in $list) {
        $cid = if ($v -is [Collections.IDictionary]) { $v['cveID'] } elseif ($v) { $v.cveID } else { $null }
        if ($cid) { $map["$cid".ToUpper()] = $v }
    }
    if (-not $map.Count) { throw 'the answer is not the CISA KEV list' }
    $map
}

$script:CisaKevMap = $null
function Get-CisaKevCatalog {
    if ($null -ne $script:CisaKevMap) { return $script:CisaKevMap }
    $dir = Join-Path $DataDir 'cache'
    $file = Join-Path $dir 'cisa-kev.json'
    $age = if (Test-Path -LiteralPath $file) { (Get-Date) - (Get-Item -LiteralPath $file).LastWriteTime } else { $null }
    if ($age -and $age.TotalHours -lt 24) {
        try { $script:CisaKevMap = ConvertFrom-KevJson ([IO.File]::ReadAllText($file)); return $script:CisaKevMap } catch { }
    }
    $why = @()
    foreach ($u in $CISA_KEV_URLS) {
        try {
            $r = Invoke-WebRequest -Uri $u -UseBasicParsing -TimeoutSec 30 -UserAgent "vulnagent-local-scan/$VERSION"
            $raw = $r.Content
            if ($raw -is [byte[]]) { $raw = [Text.Encoding]::UTF8.GetString($raw) }
            $script:CisaKevMap = ConvertFrom-KevJson $raw   # before saving it: a bad answer must not replace a good copy
            New-Item -ItemType Directory -Force -Path $dir | Out-Null
            Write-TextFile $file $raw
            return $script:CisaKevMap
        } catch {
            if ($script:CisaKevMap) { return $script:CisaKevMap }   # only saving the copy failed
            $why += "$(([uri]$u).Host): $($_.Exception.Message)"
        }
    }
    if ($age -and $age.TotalDays -lt 30) {
        try {
            $script:CisaKevMap = ConvertFrom-KevJson ([IO.File]::ReadAllText($file))
            Write-Log "CISA KEV list not reachable ($($why -join '; ')): using the copy from $([int]$age.TotalDays) day(s) ago"
            return $script:CisaKevMap
        } catch { $why += "saved copy: $($_.Exception.Message)" }
    }
    Write-Log "WARN CISA KEV list not available, so exploited vulnerabilities are not marked: $($why -join '; ')"
    $script:CisaKevMap = @{}
    $script:CisaKevMap
}

function Add-CisaKevEnrichment($Findings, $KevMap) {
    $hits = 0
    if (-not $KevMap -or $KevMap.Count -eq 0) { return 0 }
    foreach ($f in $Findings) {
        $ids = @($f['vulnerability_ids'] | Where-Object { "$_" -match '^CVE-\d{4}-\d+$' })
        if (-not $ids.Count) { continue }
        $matched = @()
        foreach ($id in $ids) {
            $k = "$id".ToUpper()
            if ($KevMap.ContainsKey($k)) { $matched += $KevMap[$k] }
        }
        if (-not $matched.Count) { continue }
        $hits++
        if ($f['severity'] -ne 'Critical') { $f['severity'] = 'Critical' }
        $tags = @($f['tags'])
        if ($tags -notcontains 'cisa-kev') { $tags += 'cisa-kev' }
        if ($tags -notcontains 'exploited') { $tags += 'exploited' }
        $f['tags'] = $tags
        $kevNotes = foreach ($m in ($matched | Select-Object -First 5)) {
            $isDict = $m -is [Collections.IDictionary]
            $cid = if ($isDict) { $m['cveID'] } else { $m.cveID }
            $added = if ($isDict) { $m['dateAdded'] } else { $m.dateAdded }
            $due = if ($isDict) { $m['dueDate'] } else { $m.dueDate }
            $rwVal = if ($isDict) { $m['knownRansomwareCampaignUse'] } else { $m.knownRansomwareCampaignUse }
            $rw = if ("$rwVal" -eq 'Known') { ', used in ransomware campaigns' } else { '' }
            "$cid (added $added, due $due$rw)"
        }
        $line = '**CISA KEV (Actively Exploited):** ' + ($kevNotes -join '; ')
        if ("$($f['description'])" -notmatch 'CISA KEV \(Actively Exploited\)') {
            $f['description'] = "$($f['description'])`n$line"
        }
        if ("$($f['title'])" -notmatch '(?i)exploited|KEV') {
            $f['title'] = Get-Clip ("$($f['title']) [CISA KEV]") 500
        }
    }
    $hits
}

# --------------------------------------------------------------------------
# machine
# --------------------------------------------------------------------------

function Get-HostInfo {
    $cs = Get-CimInstance Win32_ComputerSystem
    $os = Get-CimInstance Win32_OperatingSystem
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $name = if ($cs.DNSHostName) { $cs.DNSHostName } else { $env:COMPUTERNAME }
    $fqdn = if ($cs.PartOfDomain) { '{0}.{1}' -f $name, $cs.Domain } else { $name }
    $release = if ($cv.DisplayVersion) { $cv.DisplayVersion } else { $cv.ReleaseId }
    [pscustomobject]@{
        host      = $fqdn.ToLower()
        short     = $name.ToLower()
        os        = "$($os.Caption)".Trim()
        version   = "$($os.Version)"
        ubr       = "$($cv.UBR)"
        release   = "$release"
        edition   = "$($cv.EditionID)"
        server    = ($os.ProductType -ne 1)
        last_boot = $os.LastBootUpTime.ToString('s')
    }
}

function Get-InstalledSoftware {
    $keys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
              'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
    $seen = @{}
    foreach ($e in (Get-ItemProperty -Path $keys -ErrorAction SilentlyContinue)) {
        if (-not $e.DisplayName) { continue }
        $name = "$($e.DisplayName)".Trim()
        $ver = "$($e.DisplayVersion)".Trim()
        if ($seen.ContainsKey("$name|$ver")) { continue }
        $seen["$name|$ver"] = $true
        [pscustomobject]@{
            name = $name; version = $ver
            publisher = "$($e.Publisher)".Trim(); location = "$($e.InstallLocation)".Trim()
        }
    }
}

function Test-PendingReboot {
    foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired',
                   'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\PostRebootReporting',
                   'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
                   'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootInProgress',
                   'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\PackagesPending') {
        if (Test-Path $k) { return $true }
    }
    try { return [bool](New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired } catch { return $false }
}

# --------------------------------------------------------------------------
# Windows Update
# --------------------------------------------------------------------------

function Get-WUSession {
    if (-not $script:WUSession) {
        $script:WUSession = New-Object -ComObject Microsoft.Update.Session
        $script:WUSession.ClientApplicationID = 'vulnagent'
    }
    $script:WUSession
}

function Get-WUErrorText($ErrorRecord) {
    $ex = $ErrorRecord.Exception
    while ($ex.InnerException) { $ex = $ex.InnerException }   # COM errors arrive wrapped
    $hr = '0x{0:X8}' -f $ex.HResult
    $hint = $WUErrors[$hr]
    if ($hint) { return "$hr, $hint" }
    "$hr, $($ex.Message)"
}

function Get-MissingUpdates($Cfg) {
    $searcher = (Get-WUSession).CreateUpdateSearcher()
    switch ("$($Cfg.windows_update_source)".ToLower()) {
        'windows_update'   { $searcher.ServerSelection = 2 }
        'microsoft_update' { $searcher.ServerSelection = 3; $searcher.ServiceID = $MicrosoftUpdateService }
    }
    $result = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
    if ($result.ResultCode -ne 2 -and $result.ResultCode -ne 3) {
        throw "Windows Update search failed (result code $($result.ResultCode))"
    }
    foreach ($u in $result.Updates) {
        $class = ''
        $products = @()
        foreach ($c in $u.Categories) {
            if ($c.Type -eq 'UpdateClassification') {
                $class = if ($UpdateClasses[$c.CategoryID]) { $UpdateClasses[$c.CategoryID] } else { $c.Name }
            } elseif ($c.Type -eq 'Product') {
                $products += $c.Name
            }
        }
        $kbs = @(foreach ($k in $u.KBArticleIDs) { 'KB' + $k })
        $cves = @(foreach ($c in $u.CveIDs) { "$c" })
        $published = try { ([datetime]$u.LastDeploymentChangeTime).ToString('yyyy-MM-dd') } catch { '' }
        [pscustomobject]@{
            title          = "$($u.Title)"
            kb             = $kbs
            classification = $class
            msrc_severity  = "$($u.MsrcSeverity)"
            security       = ($class -eq 'Security Updates' -or "$($u.MsrcSeverity)" -ne '')
            cves           = $cves
            products       = $products
            published      = $published
            support_url    = "$($u.SupportUrl)"
            update_id      = "$($u.Identity.UpdateID)"
            com            = $u
        }
    }
}

function Install-WindowsUpdates($Cfg, $PreScannedUpdates = $null) {
    $mode = "$($Cfg.install_updates)".ToLower()
    $done = [pscustomobject]@{
        mode            = $mode
        installed       = @()
        installed_kbs   = @()
        failed          = @()
        skipped         = @()
        reboot_required = $false
        no_restart      = $true
    }
    $wuSvc = Get-Service -Name wuauserv -ErrorAction SilentlyContinue
    if ($wuSvc -and $wuSvc.StartType -eq 'Disabled') {
        throw 'Windows Update service (wuauserv) is Disabled; enable it before installing updates'
    }
    $sourceUpdates = if ($null -ne $PreScannedUpdates) { @($PreScannedUpdates) } else { @(Get-MissingUpdates $Cfg) }
    $excludeKb = @($Cfg.exclude_kb | Where-Object { $_ } | ForEach-Object { "$_".Trim().ToUpper() })
    $todo = @($sourceUpdates | Where-Object {
        ($mode -eq 'all' -or $_.security) -and $_.classification -ne 'Upgrades' -and $_.classification -ne 'Drivers'
    })
    if (-not $todo) { Write-Log 'patch: no updates to install'; return $done }
    $maxPerRun = [int]$Cfg.max_updates_per_run
    $coll = New-Object -ComObject Microsoft.Update.UpdateColl
    $metaByTitle = @{}
    foreach ($u in $todo) {
        $kbHit = @($u.kb | Where-Object { $excludeKb -contains "$_".ToUpper() })
        if ($kbHit.Count -gt 0) {
            $done.skipped += "$($u.title) (excluded by exclude_kb: $($kbHit -join ', '))"
        } elseif (-not $u.com.EulaAccepted) {
            $done.skipped += "$($u.title) (has a licence agreement: install it by hand)"
        } elseif ($u.com.InstallationBehavior.CanRequestUserInput) {
            $done.skipped += "$($u.title) (needs user input)"
        } elseif ($maxPerRun -gt 0 -and $coll.Count -ge $maxPerRun) {
            $done.skipped += "$($u.title) (deferred by max_updates_per_run=$maxPerRun)"
        } else {
            [void]$coll.Add($u.com)
            $metaByTitle["$($u.com.Title)"] = $u
        }
    }
    foreach ($s in $done.skipped) { Write-Log "patch: skipped $s" }
    if ($coll.Count -eq 0) { return $done }

    $session = Get-WUSession
    $inst = $session.CreateUpdateInstaller()
    if ($inst.IsBusy) {
        throw 'Windows Update installer is currently busy with another operation; retry later'
    }

    Write-Log "patch: downloading $($coll.Count) update(s) (no-restart mode)"
    $dl = $session.CreateUpdateDownloader()
    $dl.ClientApplicationID = 'vulnagent'
    try { $dl.ForceQuiet = $true } catch { }
    $dl.Updates = $coll
    $dlRes = $dl.Download()

    $toInstall = New-Object -ComObject Microsoft.Update.UpdateColl
    for ($i = 0; $i -lt $coll.Count; $i++) {
        $item = $coll.Item($i)
        $ur = $dlRes.GetUpdateResult($i)
        if ($item.IsDownloaded -or $ur.ResultCode -eq 2 -or $ur.ResultCode -eq 3) {
            [void]$toInstall.Add($item)
        } else {
            $hr = '0x{0:X8}' -f $ur.HResult
            $done.failed += "$($item.Title) (download failed: result code $($ur.ResultCode), $hr)"
        }
    }
    if ($toInstall.Count -eq 0) {
        Write-Log ("patch: 0 downloaded, {0} failed to download" -f $done.failed.Count)
        return $done
    }

    Write-Log "patch: installing $($toInstall.Count) downloaded update(s) silently without restart"
    $inst.ClientApplicationID = 'vulnagent'
    $inst.AllowSourcePrompts = $false
    try { $inst.ForceQuiet = $true } catch { }
    $inst.Updates = $toInstall
    # WUA COM UpdateInstaller.Install() never initiates a reboot on its own; it only sets RebootRequired.
    $res = $inst.Install()
    for ($i = 0; $i -lt $toInstall.Count; $i++) {
        $ur = $res.GetUpdateResult($i)
        $rc = $ur.ResultCode
        $t = "$($toInstall.Item($i).Title)"
        $uMeta = $metaByTitle[$t]
        $kbLabel = if ($uMeta -and @($uMeta.kb).Count) { ' [' + ($uMeta.kb -join ', ') + ']' } else { '' }
        if ($rc -eq 2 -or $rc -eq 3) {
            $done.installed += "$t$kbLabel"
            if ($uMeta -and @($uMeta.kb).Count) { $done.installed_kbs += @($uMeta.kb) }
        } else {
            $hr = '0x{0:X8}' -f $ur.HResult
            $done.failed += "$t$kbLabel (install failed: result code $rc, $hr)"
        }
    }
    $done.installed_kbs = @($done.installed_kbs | Sort-Object -Unique)
    $done.reboot_required = [bool]$res.RebootRequired
    Write-Log ("patch: {0} installed, {1} failed, {2} skipped{3}" -f $done.installed.Count, $done.failed.Count, $done.skipped.Count,
               $(if ($done.reboot_required) { ' (restart pending - NOT restarting automatically)' } else { '' }))
    $done
}

# --------------------------------------------------------------------------
# end-of-life checks
# --------------------------------------------------------------------------

$script:EolCache = @{}

function Get-EolData([string]$Product) {
    if ($script:EolCache.ContainsKey($Product)) { return $script:EolCache[$Product] }
    $dir = Join-Path $DataDir 'cache'
    $file = Join-Path $dir "eol-$Product.json"
    try {
        $r = Invoke-WebRequest -Uri ($EOL_API + $Product + '.json') -UseBasicParsing -TimeoutSec 30 `
                               -UserAgent "vulnagent-local-scan/$VERSION"
        $raw = $r.Content
        if ($raw -is [byte[]]) { $raw = [Text.Encoding]::UTF8.GetString($raw) }
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        [IO.File]::WriteAllText($file, $raw)
    } catch {
        if ((Test-Path $file) -and (Get-Item $file).LastWriteTime -gt (Get-Date).AddDays(-30)) {
            Write-Log "endoflife.date unreachable ($($_.Exception.Message)): using cached $Product data"
            $raw = [IO.File]::ReadAllText($file)
        } else {
            throw "cannot download end-of-life data for ${Product}: $($_.Exception.Message)"
        }
    }
    $parsed = ConvertFrom-Json $raw
    $data = @(foreach ($x in $parsed) { $x })   # PowerShell 5.1 returns a JSON array as one object
    $script:EolCache[$Product] = $data
    $data
}

function Get-EolState($Cycle, [datetime]$Today) {
    $e = $Cycle.eol
    if ($e -is [bool]) { return @{ eol = $e; date = ''; days = $null } }
    if (-not $e) { return @{ eol = $false; date = ''; days = $null } }
    $d = if ($e -is [datetime]) { $e } else {
        [datetime]::ParseExact("$e", 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
    }
    @{ eol = ($d.Date -lt $Today.Date); date = $d.ToString('yyyy-MM-dd'); days = [int]($d.Date - $Today.Date).TotalDays }
}

function Get-OsStatus($HostInfo, [datetime]$Today) {
    $product = if ($HostInfo.server) { 'windows-server' } else { 'windows' }
    $cands = @(Get-EolData $product | Where-Object { "$($_.latest)" -eq $HostInfo.version })
    if (-not $cands) { return $null }
    if ($HostInfo.server) {
        $pick = @($cands | Where-Object { $_.lts -eq $true })[0]
    } else {
        $ed = $HostInfo.edition
        $suffix = if ($ed -match '^(IoT)?Enterprise(S|SN)$') { if ($ed -like 'IoT*') { '-iot-lts' } else { '-e-lts' } }
                  elseif ($ed -match 'Enterprise|Education') { '-e' } else { '-w' }
        $pick = @($cands | Where-Object { "$($_.cycle)".EndsWith($suffix) })[0]
        if (-not $pick) { $pick = @($cands | Where-Object { "$($_.cycle)" -notmatch '-(e|w|lts|iot)$' })[0] }
    }
    if (-not $pick) { $pick = $cands[0] }
    $label = if ($pick.releaseLabel) { "$($pick.releaseLabel)" } else { "$($pick.cycle)" }
    if ($HostInfo.server) {
        if ($label -notlike 'Windows Server*') { $label = 'Windows Server ' + $label }
    } elseif ($label -notlike 'Windows*') { $label = 'Windows ' + $label }
    $st = Get-EolState $pick $Today
    [pscustomobject]@{
        product = $product; cycle = "$($pick.cycle)"; label = $label
        eol = $st.eol; eol_date = $st.date; days_left = $st.days
    }
}

function Get-Runtimes($Software) {
    $found = [ordered]@{}
    foreach ($s in $Software) {
        foreach ($r in $RuntimeRules) {
            if ($s.name -notmatch $r.re) { continue }
            if ($Matches['u']) { $v = '{0}u{1}' -f $Matches['m'], $Matches['u'] }
            elseif ($Matches['v']) { $v = $Matches['v'] }
            else { $v = $s.version }
            $v = ($v -replace '\+.*$', '').Trim()
            if ($v -notmatch '^\d') { break }
            $cycle = Get-CycleName $r.cycle $v
            $key = '{0}|{1}|{2}' -f $r.product, $r.label, $cycle
            # side-by-side installs: the newest patch of a release line counts
            if (-not $found.Contains($key) -or (Compare-Version $v $found[$key].version) -gt 0) {
                $found[$key] = [pscustomobject]@{
                    product = $r.product; name = $r.label; version = $v; cycle = $cycle
                    label = '{0} {1}' -f $r.label, $cycle
                    path = $(if ($s.location) { $s.location } else { $s.name })
                }
            }
            break
        }
    }
    @($found.Values)
}

function Get-SqlInstances {
    $base = 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server'
    $names = Get-ItemProperty "$base\Instance Names\SQL" -ErrorAction SilentlyContinue
    if (-not $names) { return }
    foreach ($p in $names.PSObject.Properties) {
        if ($p.Name -like 'PS*') { continue }
        $setup = Get-ItemProperty "$base\$($p.Value)\Setup" -ErrorAction SilentlyContinue
        if (-not $setup) { continue }
        $ver = if ($setup.PatchLevel) { $setup.PatchLevel } else { $setup.Version }
        [pscustomobject]@{ instance = $p.Name; version = "$ver"; edition = "$($setup.Edition)" }
    }
}

# A SQL Server version maps to one service-pack line; GDR-branch builds are
# compared with the latest GDR, CU-branch builds with the latest CU.
function Get-SqlRuntime($Instance) {
    $iv = @([regex]::Matches($Instance.version, '\d+') | ForEach-Object { [int]$_.Value })
    $cands = @(Get-EolData 'mssqlserver' | Where-Object {
        $c = "$($_.cycle)" -split '[.-]'
        "$($_.cycle)" -notlike '*-acp' -and [int]$c[0] -eq $iv[0] -and [int]$c[1] -eq $iv[1]
    })
    if (-not $cands) { return $null }
    $pick = $null
    foreach ($c in $cands) {
        $lat = ("$($c.latest)" -split ' ')[0]
        if ((Compare-Version $Instance.version $lat) -le 0 -and
            (-not $pick -or (Compare-Version $lat ("$($pick.latest)" -split ' ')[0]) -lt 0)) { $pick = $c }
    }
    if (-not $pick) {
        foreach ($c in $cands) {
            if (-not $pick -or (Compare-Version ("$($c.latest)" -split ' ')[0] ("$($pick.latest)" -split ' ')[0]) -gt 0) { $pick = $c }
        }
    }
    $latest = ("$($pick.latest)" -split ' ')[0]
    if ($pick.latestGdr) {
        $gdr = @([regex]::Matches("$($pick.latestGdr)", '\d+') | ForEach-Object { [int]$_.Value })
        if ($iv.Count -gt 2 -and $gdr.Count -gt 2 -and [Math]::Floor($iv[2] / 1000) -eq [Math]::Floor($gdr[2] / 1000)) {
            $latest = "$($pick.latestGdr)"
        }
    }
    $rel = ("$($pick.releaseLabel)" -replace " ?'__CODENAME__'", '').Trim()
    if (-not $rel) { $rel = "$($pick.cycle)" }
    [pscustomobject]@{
        product = 'mssqlserver'; name = "SQL Server $rel ($($Instance.instance))"; version = $Instance.version
        cycle = "$($pick.cycle)"; label = "SQL Server $rel ($($Instance.instance))"
        path = "SQL Server instance $($Instance.instance)"; cycle_data = $pick; latest_override = $latest
    }
}

function Add-RuntimeStatus($Runtime, [datetime]$Today) {
    $c = $Runtime.cycle_data
    if (-not $c) { $c = @(Get-EolData $Runtime.product | Where-Object { "$($_.cycle)" -eq $Runtime.cycle })[0] }
    $status = 'unknown'; $eolDate = ''; $latest = ''
    if ($c) {
        $st = Get-EolState $c $Today
        $eolDate = $st.date
        $latest = if ($Runtime.latest_override) { $Runtime.latest_override } else { ("$($c.latest)" -split ' ')[0] }
        if ($st.eol) { $status = 'eol' }
        elseif ($latest -and (Compare-Version $Runtime.version $latest) -lt 0) { $status = 'outdated' }
        else { $status = 'ok' }
    }
    [pscustomobject]@{
        product = $Runtime.product; name = $Runtime.name; version = $Runtime.version; cycle = $Runtime.cycle
        label = $Runtime.label; path = $Runtime.path; status = $status; eol_date = $eolDate; latest = $latest
    }
}

# --------------------------------------------------------------------------
# classic Outlook
# --------------------------------------------------------------------------

function Get-FileVersion([string]$Path) { "$((Get-Item -LiteralPath $Path).VersionInfo.ProductVersion)".Trim() }

function Get-OfficeChannel($Config) {
    $pol = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\office\16.0\common\officeupdate' -ErrorAction SilentlyContinue
    foreach ($v in @($(if ($pol) { $pol.updatebranch }), $Config.UpdateChannel, $Config.CDNBaseUrl)) {
        if (-not $v) { continue }
        $k = ("$v".TrimEnd('/') -split '/')[-1].Trim().ToLower()
        foreach ($n in $OfficeChannels.Keys) { if ($n.ToLower() -eq $k) { return $OfficeChannels[$n] } }
    }
    ''
}

# Click-to-Run (Microsoft 365 Apps, Office 2021/2024, LTSC) and MSI installs of classic Outlook.
# The new Outlook (olk.exe) is a separate app and is not affected.
function Get-OutlookInstalls {
    $cfg = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Office\ClickToRun\Configuration' -ErrorAction SilentlyContinue
    if ($cfg -and $cfg.VersionToReport) {
        $base = if ($cfg.InstallationPath) { "$($cfg.InstallationPath)" } else { Join-Path $env:ProgramFiles 'Microsoft Office' }
        $exe = @(Get-ChildItem -Path (Join-Path $base 'root\Office1*\OUTLOOK.EXE') -ErrorAction SilentlyContinue)[0]
        if ($exe) {
            $ch = Get-OfficeChannel $cfg
            $upd = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Office\ClickToRun\Updates' -ErrorAction SilentlyContinue
            [pscustomobject]@{
                kind = 'c2r'; name = 'Microsoft Outlook'; version = "$($cfg.VersionToReport)".Trim(); channel = $ch
                channel_name = $(if ($ch) { $OfficeChannelNames[$ch] } else { 'unknown channel' })
                products = "$($cfg.ProductReleaseIds)"; path = $exe.FullName
                pending = $(if ($upd -and $upd.UpdateToVersion) { "$($upd.UpdateToVersion)".Trim() } else { '' })
            }
        }
    }
    $dirs = @($env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ } | Select-Object -Unique
    foreach ($d in $dirs) {
        foreach ($exe in @(Get-ChildItem -Path (Join-Path $d 'Microsoft Office\Office1*\OUTLOOK.EXE') -ErrorAction SilentlyContinue)) {
            $m = $OutlookMsi[$exe.Directory.Name]
            if (-not $m) { continue }
            [pscustomobject]@{
                kind = 'msi'; name = $m[0]; version = (Get-FileVersion $exe.FullName); channel = ''; channel_name = 'Windows Installer (MSI)'
                products = $m[0]; path = $exe.FullName; pending = ''; eol_date = $m[1]
            }
        }
    }
}

# ok | vulnerable | eol | unknown, and the build that fixes it
function Get-OutlookStatus($O) {
    $a = $OutlookAdvisory
    $r = [ordered]@{
        kind = $O.kind; name = $O.name; version = $O.version; channel = $O.channel; channel_name = $O.channel_name
        products = $O.products; path = $O.path; pending = $O.pending; status = 'unknown'; fixed_in = ''
        eol_date = "$($O.eol_date)"; advisory = $a.name; exploited = $true
    }
    if ($O.kind -eq 'msi') { $r.status = 'eol'; return [pscustomobject]$r }
    $p = @([regex]::Matches("$($O.version)", '\d+') | ForEach-Object { [long]$_.Value })
    if ($p.Count -lt 4) { return [pscustomobject]$r }
    $x = $p[2]; $y = $p[3]
    $all = @($a.builds.Values | ForEach-Object { $_ })
    $known = $O.channel -and $a.builds.Contains($O.channel)
    $cands = if ($known) { @($a.builds[$O.channel]) } else { $all }
    $num = { param($b) $q = $b -split '\.'; [long]$q[0] * 1000000 + [long]$q[1] }
    $same = @($cands | Where-Object { [long]($_ -split '\.')[0] -eq $x } | Sort-Object { & $num $_ })
    $maxX = ($all | ForEach-Object { [long]($_ -split '\.')[0] } | Measure-Object -Maximum).Maximum
    if ($same) {
        $r.fixed_in = '16.0.' + $same[0]
        $r.status = if ($y -ge [long]($same[0] -split '\.')[1]) { 'ok' } else { 'vulnerable' }
    } elseif ($x -gt $maxX) {
        $r.status = 'ok'
    } else {
        # an older version that no longer gets security updates on this channel
        $r.fixed_in = '16.0.' + @($cands | Sort-Object { & $num $_ } -Descending)[0]
        $r.status = 'vulnerable'
    }
    if ($known -and @($a.not_exploited) -contains $O.channel) { $r.exploited = $false }
    [pscustomobject]$r
}

# --------------------------------------------------------------------------
# winget
# --------------------------------------------------------------------------

function Find-Winget {
    $c = Get-Command winget.exe -ErrorAction SilentlyContinue
    if ($c) { return $c.Source }
    # SYSTEM has no per-user App Execution Alias; use the package folder directly
    $pattern = Join-Path $env:ProgramFiles 'WindowsApps\Microsoft.DesktopAppInstaller_*__8wekyb3d8bbwe\winget.exe'
    $f = Get-ChildItem -Path $pattern -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($f) { return $f.FullName }
    $null
}

function Invoke-WingetList([string]$Exe) {
    try { [Console]::OutputEncoding = New-Object Text.UTF8Encoding $false } catch { }
    $out = @(& $Exe upgrade --include-unknown --source winget --accept-source-agreements --disable-interactivity 2>&1 |
             ForEach-Object { "$_" })
    if ($LASTEXITCODE -ne 0 -and -not ($out -match '^-{10,}')) {
        # older winget without --include-unknown / --disable-interactivity
        $out = @(& $Exe upgrade --source winget --accept-source-agreements 2>&1 | ForEach-Object { "$_" })
    }
    if ($LASTEXITCODE -ne 0 -and -not ($out -match '^-{10,}') -and -not ($out -match 'No (installed )?(package|applicable)')) {
        throw "winget upgrade failed (exit $LASTEXITCODE): $((($out | Where-Object { $_.Trim() }) | Select-Object -Last 2) -join ' ')"
    }
    $out
}

# winget prints fixed-width tables (Name Id Version Available [Source]) under a
# line of dashes. Column positions come from the header, whatever its language.
function ConvertFrom-WingetTable([string[]]$Lines) {
    $Lines = @(foreach ($l in $Lines) { ($l -split "`r")[-1].TrimEnd() })
    for ($i = 1; $i -lt $Lines.Count; $i++) {
        if ($Lines[$i] -notmatch '^-{10,}$') { continue }
        $hdr = $Lines[$i - 1]
        $starts = @()
        for ($k = 0; $k -lt $hdr.Length; $k++) {
            if ($hdr[$k] -ne ' ' -and ($k -eq 0 -or $hdr[$k - 1] -eq ' ')) { $starts += $k }
        }
        if ($starts.Count -lt 4) { continue }
        for ($j = $i + 1; $j -lt $Lines.Count; $j++) {
            $row = $Lines[$j]
            if ($row.Length -le $starts[3]) { break }
            $cols = @()
            for ($k = 0; $k -lt 4; $k++) {
                $end = if ($k + 1 -lt $starts.Count) { [Math]::Min($starts[$k + 1], $row.Length) } else { $row.Length }
                $cols += $row.Substring($starts[$k], [Math]::Max(0, $end - $starts[$k])).Trim()
            }
            if ($cols[1] -notmatch '^\S+$' -or -not $cols[2] -or $cols[3] -notmatch '^\S+$') { break }
            [pscustomobject]@{ name = $cols[0]; id = $cols[1]; version = $cols[2]; available = $cols[3] }
        }
    }
}

# --------------------------------------------------------------------------
# certificates
# --------------------------------------------------------------------------

function Get-StoreCertificates([string]$Store) {
    $existing = @(Get-ChildItem -LiteralPath 'Cert:\LocalMachine' -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
    if ($existing -notcontains $Store) { return @() }
    $path = "Cert:\LocalMachine\$Store"
    @(Get-ChildItem -LiteralPath $path -ErrorAction SilentlyContinue)
}

function Get-CertificateUses {
    # thumbprint -> what uses it. netsh is parsed by the shape of the values, not the
    # labels, because the labels are translated on non-English Windows.
    $uses = @{}
    $binding = $null
    foreach ($line in @(& netsh.exe http show sslcert 2>$null)) {
        if ("$line" -notmatch '^\s+\S.*?\s+:\s+(\S+)\s*$') {
            if (-not "$line".Trim()) { $binding = $null }
            continue
        }
        if (-not $binding) { $binding = $Matches[1]; continue }  # the first line of each block
        if ($Matches[1] -match '^[0-9a-fA-F]{40}$') {
            $t = $Matches[0].ToUpper()
            if (-not $uses[$t]) { $uses[$t] = @() }
            $uses[$t] += "HTTPS $binding"
        }
    }
    try {
        $rdp = Get-CimInstance -Namespace 'root\cimv2\TerminalServices' -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-Tcp'" -ErrorAction Stop
        $t = "$($rdp.SSLCertificateSHA1Hash)".ToUpper()
        if ($t) {
            if (-not $uses[$t]) { $uses[$t] = @() }
            $uses[$t] += 'Remote Desktop'
        }
    } catch { }
    $uses
}

function Get-Certificates($Cfg, [datetime]$Today) {
    $uses = @{}
    try { $uses = Get-CertificateUses } catch { Write-Log "  cannot read certificate bindings: $($_.Exception.Message)" }
    $warn = [int]$Cfg.cert_warning_days
    $sha = [Security.Cryptography.SHA256]::Create()
    $found = [ordered]@{}
    foreach ($store in @($Cfg.certificate_stores)) {
        foreach ($c in @(Get-StoreCertificates $store)) {
            if ($c -isnot [Security.Cryptography.X509Certificates.X509Certificate2]) { continue }
            if ($found.Contains($c.Thumbprint)) { $found[$c.Thumbprint].stores += $store; continue }
            $name = $c.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
            if (-not $name) { $name = $c.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::DnsName, $false) }
            if (-not $name) { $name = $c.Thumbprint }
            # DnsNameList is added by PowerShell; when it is empty, read the SAN extension
            $dns = @($c.DnsNameList | ForEach-Object { $_.Unicode } | Where-Object { $_ })
            if (-not $dns.Count) {
                $dns = @($c.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' } |
                         ForEach-Object { [regex]::Matches($_.Format($false), 'DNS[^=:,]*[=:]\s*([^,\s]+)') } |
                         ForEach-Object { $_.Groups[1].Value })
            }
            $eku = @($c.Extensions | Where-Object { $_ -is [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension] } |
                     ForEach-Object { $_.EnhancedKeyUsages } | ForEach-Object { if ($_.FriendlyName) { $_.FriendlyName } else { $_.Value } })
            $days = [int][math]::Truncate(($c.NotAfter - $Today).TotalDays)
            $found[$c.Thumbprint] = [pscustomobject]@{
                name            = $name
                subject         = $c.Subject
                issuer          = $c.Issuer
                serial          = $c.SerialNumber
                thumbprint      = $c.Thumbprint
                sha256          = -join ($sha.ComputeHash($c.RawData) | ForEach-Object { $_.ToString('x2') })
                not_before      = $c.NotBefore.ToUniversalTime().ToString('yyyy-MM-dd HH:mm') + ' UTC'
                not_after       = $c.NotAfter.ToUniversalTime().ToString('yyyy-MM-dd HH:mm') + ' UTC'
                days_left       = $days
                status          = $(if ($c.NotAfter -le $Today) { 'expired' } elseif ($days -le $warn) { 'expiring' } else { 'ok' })
                self_signed     = ($c.Subject -eq $c.Issuer)
                dns_names       = $dns
                purposes        = $eku
                friendly_name   = $c.FriendlyName
                has_private_key = $c.HasPrivateKey
                stores          = @($store)
                used_by         = @($uses[$c.Thumbprint.ToUpper()] | Where-Object { $_ })
            }
        }
    }
    @($found.Values | Sort-Object not_after, name)
}

# --------------------------------------------------------------------------
# findings ("Generic Findings Import" JSON format)
# --------------------------------------------------------------------------

function New-Finding([hashtable]$F) {
    $out = [ordered]@{}
    foreach ($k in 'title', 'severity', 'description', 'mitigation', 'references', 'component_name',
                   'component_version', 'file_path', 'vuln_id_from_tool', 'unique_id_from_tool', 'vulnerability_ids') {
        $v = $F[$k]
        if ($null -eq $v -or ($v -is [string] -and $v -eq '') -or ($v -is [array] -and $v.Count -eq 0)) { continue }
        $out[$k] = $v
    }
    $out['title'] = Get-Clip $out['title'] 500
    $out['static_finding'] = $true
    $out['dynamic_finding'] = $false
    $out['tags'] = $F['tags']
    $out
}

function ConvertTo-UpdateFinding($U, $HostInfo) {
    $sev = $MsrcSeverity[$U.msrc_severity]
    if (-not $sev) { $sev = if ($U.security) { 'High' } else { 'Info' } }
    $kb = if ($U.kb) { $U.kb[0] } else { '' }
    $desc = @("**Missing update:** $($U.title)")
    if ($U.kb) { $desc += '**KB:** ' + ($U.kb -join ', ') }
    $desc += '**Classification:** ' + $(if ($U.classification) { $U.classification } else { 'unknown' })
    $desc += '**Microsoft severity:** ' + $(if ($U.msrc_severity) { $U.msrc_severity } else { 'not rated' })
    if ($U.products) { $desc += '**Product:** ' + ($U.products -join ', ') }
    if ($U.cves) {
        $shown = @($U.cves | Select-Object -First 40)
        $desc += '**CVEs:** ' + ($shown -join ', ') + $(if ($U.cves.Count -gt 40) { " and $($U.cves.Count - 40) more" } else { '' })
    }
    $mit = 'Install {0} with Windows Update, WSUS or your patch tool, then restart if Windows asks for it.' -f $(if ($kb) { $kb } else { 'the update' })
    if ($U.published) { $mit += " Released $($U.published)." }
    $refs = @()
    if ($kb) { $refs += 'https://support.microsoft.com/help/' + $kb.Substring(2) }
    if ($U.support_url -and $refs -notcontains $U.support_url) { $refs += $U.support_url }
    New-Finding @{
        title = $U.title; severity = $sev; description = ($desc -join "`n"); mitigation = $mit
        references = ($refs -join "`n")
        component_name = $(if ($U.products) { $U.products[0] } else { 'Windows' })
        vuln_id_from_tool = $kb; unique_id_from_tool = 'wu|' + $U.update_id
        vulnerability_ids = @(@($U.cves) + @($U.kb))
        tags = @('vulnagent', 'windows', 'os', 'windows-update', $(if ($U.security) { 'security' } else { 'non-security' }))
    }
}

function ConvertTo-RuntimeFinding($R) {
    if ($R.status -eq 'eol') {
        $title = "$($R.label) is end-of-life"
        $sev = 'High'
        $mit = 'Upgrade to a supported release (end of support: {0}).' -f $(if ($R.eol_date) { $R.eol_date } else { 'unknown' })
    } else {
        $title = "$($R.name) $($R.version) is missing patch releases"
        $sev = 'Medium'
        $mit = "Update $($R.name) to $($R.latest) or later."
    }
    New-Finding @{
        title = $title; severity = $sev; mitigation = $mit
        description = ("**Software:** {0} {1}`n**Path:** {2}" -f $R.name, $R.version, $R.path)
        references = 'https://endoflife.date/' + $R.product
        component_name = $R.name; component_version = $R.version; file_path = $R.path
        vuln_id_from_tool = 'runtime-' + $R.status
        unique_id_from_tool = 'runtime|{0}|{1}|{2}' -f $R.name, $R.version, $R.path
        tags = @('vulnagent', 'windows', 'runtime', $R.status)
    }
}

function ConvertTo-OsFinding($Os, $HostInfo, [int]$WarnDays) {
    $build = '{0}.{1}' -f $HostInfo.version, $HostInfo.ubr
    if ($Os.eol) {
        $title = "$($Os.label) is end-of-life"; $sev = 'High'
        $mit = "Upgrade to a supported Windows version. Microsoft stopped security updates on $($Os.eol_date) (or buy Extended Security Updates)."
    } elseif ($null -ne $Os.days_left -and $Os.days_left -le $WarnDays) {
        $title = "$($Os.label) reaches end of support on $($Os.eol_date)"; $sev = 'Low'
        $mit = 'Plan the upgrade to a supported Windows version before that date.'
    } else {
        return $null
    }
    New-Finding @{
        title = $title; severity = $sev; mitigation = $mit
        description = ("**Operating system:** {0}`n**Edition:** {1}`n**Release:** {2}" -f $HostInfo.os, $HostInfo.edition, $Os.label)
        references = 'https://endoflife.date/' + $Os.product
        component_name = 'Windows'; component_version = $build
        vuln_id_from_tool = 'os-eol'; unique_id_from_tool = 'os-eol|' + $Os.cycle
        tags = @('vulnagent', 'windows', 'os', 'eol')
    }
}

function ConvertTo-AppFinding($A) {
    New-Finding @{
        title = "$($A.name) $($A.version) is outdated"; severity = 'Low'
        description = ("**Application:** {0}`n**winget ID:** {1}`n**Installed version:** {2}" -f $A.name, $A.id, $A.version)
        mitigation = "Update to $($A.available) or later (winget upgrade --id $($A.id))."
        component_name = $A.name; component_version = $A.version
        vuln_id_from_tool = 'app-outdated'; unique_id_from_tool = 'winget|{0}|{1}' -f $A.id, $A.version
        tags = @('vulnagent', 'windows', 'application', 'outdated')
    }
}

function ConvertTo-OutlookFinding($O) {
    $a = $OutlookAdvisory
    $ids = @($a.cves | Where-Object { $O.exploited -or $a.exploited -notcontains $_ })
    $desc = @("**Installed:** $($O.name) ($($O.channel_name))")
    if ($O.products -and $O.kind -eq 'c2r') { $desc += "**Office products:** $($O.products)" }
    $desc += "**Build:** $($O.version)"
    if ($O.status -eq 'eol') {
        $title = "$($O.name) is end-of-life and gets no fix for the $($a.name) Outlook vulnerabilities"
        $sev = 'High'
        $desc += "**End of support:** $($O.eol_date). Microsoft releases no security updates for it, including the $($a.name) Outlook fixes."
        $mit = 'Replace it with a supported Outlook (Microsoft 365 Apps or Office LTSC 2024), then remove the old Office. ' +
               'Until then, block outbound SMB (TCP 445) to the internet.'
    } else {
        $title = "Microsoft Outlook is missing the $($a.name) security update" +
                 $(if ($O.exploited) { " ($($a.exploited -join ', '), exploited)" } else { '' })
        $sev = if ($O.exploited) { 'Critical' } else { 'High' }
        $desc += "**Fixed in:** $($O.fixed_in) or later (Office security release of $($a.released))"
        if ($O.exploited) {
            $desc += "**Exploited:** $($a.exploited -join ', '): opening a crafted file makes Outlook connect to an attacker's server without the usual warning and leaks the user's NTLMv2 hash. Listed in CISA's Known Exploited Vulnerabilities catalog."
        } else {
            $desc += "**Exploited:** Microsoft does not list $($O.channel_name) as affected by $($a.exploited -join ', ')."
        }
        $desc += "**Critical:** $($a.critical -join ', '): remote code execution; some run code when a message is only shown in the Reading Pane."
        $mit = "Update Office to $($O.fixed_in) or later: in Outlook, File > Office Account > Update Options > Update Now, " +
               'or run "C:\Program Files\Common Files\microsoft shared\ClickToRun\OfficeC2RClient.exe" /update user, or approve it in your Office update tool. ' +
               'Outlook must be closed and reopened. Until then, block outbound SMB (TCP 445) to the internet.'
        if ($O.pending -and (Compare-Version $O.pending $O.fixed_in) -ge 0) {
            $desc += "**Update waiting:** $($O.pending) is downloaded and installs when the Office apps are closed."
            $mit += " Build $($O.pending) is already downloaded: close the Office apps or restart."
        }
    }
    $desc += '**Outlook CVEs in this release:** ' + ($ids -join ', ')
    $desc += "**Path:** $($O.path)"
    New-Finding @{
        title = $title; severity = $sev; description = ($desc -join "`n"); mitigation = $mit
        references = (@("https://msrc.microsoft.com/update-guide/vulnerability/$($a.exploited[0])",
                        'https://learn.microsoft.com/officeupdates/microsoft365-apps-security-updates',
                        'https://www.cisa.gov/known-exploited-vulnerabilities-catalog') -join "`n")
        component_name = $O.name; component_version = $O.version; file_path = $O.path
        vuln_id_from_tool = $(if ($O.status -eq 'eol') { 'outlook-eol' } else { $a.exploited[0] })
        unique_id_from_tool = 'outlook|{0}|{1}|{2}' -f $a.released, $O.status, $O.path
        vulnerability_ids = $ids
        tags = @('vulnagent', 'windows', 'outlook', 'office', $(if ($O.status -eq 'eol') { 'end-of-life' } elseif ($O.exploited) { 'exploited' } else { 'missing-update' }))
    }
}

# --------------------------------------------------------------------------
# IIS / classic ASP.NET (NemesIIS, December 2026)
# --------------------------------------------------------------------------

function Test-IisInstalled {
    if (Get-Service -Name 'W3SVC' -ErrorAction SilentlyContinue) { return $true }
    if (Test-Path (Join-Path $env:windir 'system32\inetsrv\w3wp.exe')) { return $true }
    $false
}

function Find-SystemWeb([string]$Version) {
    @((Join-Path $env:windir "Microsoft.NET\Framework64\$Version\System.Web.dll"),
      (Join-Path $env:windir "Microsoft.NET\Framework\$Version\System.Web.dll")) |
        Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
}

# status: ok | vulnerable | verify | unknown. 'verify' is for the 2.0/3.5 line,
# whose December build varies by Windows version (8990/9077/9192), so a build that
# is recent but below the highest known fixed build cannot be called patched for sure.
function New-DotNetStatus([string]$Name, [string]$Line, [string]$Dll, [string]$Fixed, [string]$FixedMin) {
    $r = [ordered]@{ name = $Name; line = $Line; path = "$Dll"; fixed = $Fixed; build = ''; status = 'unknown' }
    if ($Dll) {
        try {
            $raw = "$((Get-Item -LiteralPath $Dll).VersionInfo.FileVersion)"
            $build = (@([regex]::Matches($raw, '\d+') | ForEach-Object { $_.Value }) | Select-Object -First 4) -join '.'
            if ($build) {
                $r.build = $build
                if ((Compare-Version $build $Fixed) -ge 0) { $r.status = 'ok' }
                elseif ($FixedMin -and (Compare-Version $build $FixedMin) -ge 0) { $r.status = 'verify' }
                else { $r.status = 'vulnerable' }
            }
        } catch { }
    }
    [pscustomobject]$r
}

# Each installed .NET Framework that classic ASP.NET uses, with its state for the
# December 2026 fix. The 4.x runtime is serviced in place (one v4.0.30319), so the
# registry Release value names the line and System.Web.dll carries the patched build.
function Get-DotNetFrameworkStatus([bool]$Win26H2) {
    $a = $IisAdvisory
    $out = @()
    $full = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue
    if ($full -and [int]$full.Install -eq 1) {
        $rel = [int]$full.Release
        $line = $null; $fixed = ''
        if     ($rel -ge 533320) { $line = '4.8.1'; $fixed = if ($Win26H2) { $a.fixed_4811_win26h2 } else { $a.fixed['4.8.1'] } }
        elseif ($rel -ge 528040) { $line = '4.8';   $fixed = $a.fixed['4.8'] }
        elseif ($rel -ge 394802) { $line = '4.7';   $fixed = $a.fixed['4.7'] }   # 4.6.2, 4.7, 4.7.1, 4.7.2
        if ($line) {
            $out += (New-DotNetStatus '.NET Framework' $line (Find-SystemWeb 'v4.0.30319') $fixed '')
        }
    }
    $ndp35 = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5' -ErrorAction SilentlyContinue
    $sw2 = Find-SystemWeb 'v2.0.50727'
    if ($sw2 -and $ndp35 -and [int]$ndp35.Install -eq 1) {
        $out += (New-DotNetStatus '.NET Framework 3.5' '2.0' $sw2 $a.fixed['2.0'] $a.fixed_20_min)
    }
    $out
}

# $null when IIS is not installed; otherwise the .NET Framework lines and their state.
function Get-IisAspNetStatus($HostInfo) {
    if (-not (Test-IisInstalled)) { return $null }
    $win26h2 = (-not $HostInfo.server -and "$($HostInfo.release)" -eq '26H2')
    $frameworks = @(Get-DotNetFrameworkStatus $win26h2)
    [pscustomobject]@{
        iis = $true; advisory = $IisAdvisory.name; frameworks = $frameworks
        vulnerable = @($frameworks | Where-Object { $_.status -eq 'vulnerable' -or $_.status -eq 'verify' })
    }
}

function ConvertTo-IisFinding($S) {
    $a = $IisAdvisory
    $certain = @($S.frameworks | Where-Object { $_.status -eq 'vulnerable' })
    $sev = if ($certain) { 'Critical' } else { 'High' }
    $title = if ($certain) {
        'IIS / ASP.NET is vulnerable to NemesIIS (CVE-2026-142748, exploited)'
    } else {
        'IIS / ASP.NET may be missing the December 2026 .NET Framework update (NemesIIS, CVE-2026-142748)'
    }
    $desc = @(
        "**Vulnerability:** NemesIIS (CVE-2026-142748) - an unauthenticated remote code execution flaw in classic ASP.NET on the .NET Framework, reached through IIS with a single crafted HTTP request, including on default sites. CVSS 9.8, exploited in the wild, in CISA's Known Exploited Vulnerabilities catalog.",
        '**IIS:** installed on this host.'
    )
    foreach ($f in $S.frameworks) {
        $state = switch ($f.status) {
            'vulnerable' { "VULNERABLE - fixed in $($f.fixed) or later" }
            'verify'     { 'needs checking - the December build of this line is 2.0.50727.8990, .9077 or .9192 depending on the Windows version; confirm the December .NET 3.5 update is installed' }
            'ok'         { "patched ($($f.build))" }
            default      { 'could not read the System.Web build' }
        }
        $b = if ($f.build) { $f.build } else { 'unknown' }
        $desc += "**$($f.name) ($($f.line) line):** build $b - $state"
    }
    $desc += '**Also install:** CVE-2026-105519 (improper path handling in IIS, remote code execution) - the out-of-band IIS update of December 10, 2026; and CVE-2026-145705 (IIS2Bleed, HTTP.sys), fixed by the December Windows updates.'
    $desc += '**Machine keys:** if a server running classic ASP.NET may already have been reached, treat its ASP.NET machineKey values as exposed and rotate them; the update alone does not remove a planted web shell.'
    $mit = 'Install the December 8, 2026 .NET Framework security update and the December 10 out-of-band IIS update (CVE-2026-105519), then restart the whole server. Microsoft states that restarting IIS or recycling the application pools is not enough - a full reboot is required to complete the fix. Patch internet-facing IIS servers first, then rotate ASP.NET machineKey values where compromise is possible.'
    $first = @($S.frameworks | Where-Object { $_.status -eq 'vulnerable' -or $_.status -eq 'verify' })[0]
    New-Finding @{
        title = $title; severity = $sev; description = ($desc -join "`n"); mitigation = $mit
        references = (@('https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748',
                        'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519',
                        'https://www.cisa.gov/news-events/alerts/2026/12/10/critical-vulnerability-impacting-aspnet-and-net-framework-requires-immediate-patching',
                        'https://www.cisa.gov/known-exploited-vulnerabilities-catalog') -join "`n")
        component_name = 'Microsoft IIS / ASP.NET'; component_version = "$($first.build)"; file_path = "$($first.path)"
        vuln_id_from_tool = 'CVE-2026-142748'; unique_id_from_tool = 'iis-nemesiis|' + $a.released
        vulnerability_ids = $a.cves
        tags = @('vulnagent', 'windows', 'iis', 'asp.net', 'dotnet', $(if ($certain) { 'exploited' } else { 'verify' }))
    }
}

function ConvertTo-CertFinding($C, [int]$WarnDays) {
    # the title names the expiry band, so the finding is replaced (old one closed)
    # when the certificate moves to a more urgent band
    if ($C.status -eq 'expired') {
        $title = "Certificate expired: $($C.name)"; $sev = 'High'
        $mit = "Expired on $($C.not_after) ($(-$C.days_left) days ago). Renew or replace it, or delete it if nothing uses it."
    } elseif ($C.days_left -le 7) {
        $title = "Certificate expires within 7 days: $($C.name)"; $sev = 'High'
        $mit = "Expires on $($C.not_after), in $($C.days_left) days. Renew it now."
    } elseif ($C.status -eq 'expiring') {
        $title = "Certificate expires within $WarnDays days: $($C.name)"; $sev = 'Medium'
        $mit = "Expires on $($C.not_after), in $($C.days_left) days. Renew it before then."
    } else {
        $title = "Certificate: $($C.name)"; $sev = 'Info'
        $mit = "Valid until $($C.not_after) ($($C.days_left) days). Nothing to do yet."
    }
    if ($C.used_by -and $C.status -ne 'ok') { $mit += ' After renewing, update the HTTPS binding or Remote Desktop setting that uses it.' }
    $desc = @("**Subject:** $($C.subject)", ("**Issuer:** $($C.issuer)" + $(if ($C.self_signed) { ' (self-signed)' } else { '' })),
              "**Serial number:** $($C.serial)", "**Valid from:** $($C.not_before)", "**Valid until:** $($C.not_after)")
    if ($C.dns_names) { $desc += '**DNS names:** ' + (@($C.dns_names | Select-Object -First 20) -join ', ') }
    if ($C.purposes) { $desc += '**Purpose:** ' + ($C.purposes -join ', ') }
    $desc += "**Thumbprint:** $($C.thumbprint)"
    $desc += '**Store:** ' + (@($C.stores | ForEach-Object { "LocalMachine\$_" }) -join ', ')
    if ($C.friendly_name) { $desc += "**Friendly name:** $($C.friendly_name)" }
    $desc += '**Private key:** ' + $(if ($C.has_private_key) { 'yes' } else { 'no' })
    if ($C.used_by) { $desc += '**Used for:** ' + ($C.used_by -join ', ') }
    $tags = @('vulnagent', 'windows', 'certificate', $C.status)
    if ($C.self_signed) { $tags += 'self-signed' }
    New-Finding @{
        title = $title; severity = $sev; description = ($desc -join "`n"); mitigation = $mit
        component_name = $C.name; file_path = "Cert:\LocalMachine\$($C.stores[0])\$($C.thumbprint)"
        vuln_id_from_tool = 'certificate-' + $C.status; unique_id_from_tool = 'cert|' + $C.thumbprint
        tags = $tags
    }
}

# --------------------------------------------------------------------------
# HTML report
# --------------------------------------------------------------------------

$SeverityOrder = [ordered]@{ Critical = 0; High = 1; Medium = 2; Low = 3; Info = 4 }
$FindingKinds = [ordered]@{
    outlook = 'Outlook'; iis = 'IIS / ASP.NET'; 'windows-update' = 'Windows Update'; certificate = 'Certificate'; runtime = 'Runtime'
    application = 'Application'; eol = 'Windows support'; reboot = 'Restart'
}

function Format-Html($Text) { [Net.WebUtility]::HtmlEncode("$Text") }

function Get-FindingKind($Tags, $Kinds = $FindingKinds) {
    foreach ($k in $Kinds.Keys) { if (@($Tags) -contains $k) { return $Kinds[$k] } }
    'Other'
}

function ConvertFrom-FindingText([string]$Text) {
    # descriptions are "**Label:** value" lines
    @(foreach ($l in ($Text -split "`n")) { [regex]::Replace((Format-Html $l), '\*\*(.+?)\*\*', '<b>$1</b>') }) -join '<br>'
}

function Get-SevBadge([string]$Severity) {
    '<span class="sev s-' + $Severity.ToLower() + '">' + (Format-Html $Severity) + '</span>'
}

function New-HtmlTable([string[]]$Headers, $Rows, [string]$Empty) {
    if (-not $Rows -or $Rows.Count -eq 0) { return '<p class="none">' + $Empty + '</p>' }
    $head = ($Headers | ForEach-Object { '<th>' + $_ + '</th>' }) -join ''
    $body = ($Rows | ForEach-Object { '<tr>' + (($_ | ForEach-Object { '<td>' + $_ + '</td>' }) -join '') + '</tr>' }) -join "`n"
    '<div class="wrap"><table><thead><tr>' + $head + '</tr></thead><tbody>' + $body + '</tbody></table></div>'
}

$HtmlStyle = @'
body{font:14px/1.45 "Segoe UI",system-ui,sans-serif;background:#fff;color:#1d1d1f;margin:0 auto;padding:24px 16px;max-width:1300px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:32px 0 8px}h2 small{font-weight:400;color:#666}
.mut,th,.kind,.none{color:#666}.none{font-style:italic}
.cards{display:flex;flex-wrap:wrap;margin:18px -5px 6px}
.card{background:#f4f4f6;border:2px solid transparent;border-radius:8px;padding:8px 16px;margin:5px;min-width:96px;text-align:left;font:inherit;color:inherit}
button.card{cursor:pointer}button.card.on{border-color:#1d1d1f}
.n{display:block;font-size:24px;font-weight:700;line-height:1.2}
.c-critical,.bad{color:#b00020}.c-high,.soon{color:#e65100}.c-medium{color:#b7791f}.c-low{color:#0277bd}.c-info{color:#777}.good{color:#2e7d32}.bad{font-weight:700}
.sev{display:inline-block;color:#fff;border-radius:4px;padding:1px 7px;font-size:11px;font-weight:700;min-width:54px;text-align:center}
.s-critical{background:#b00020}.s-high{background:#e65100}.s-medium{background:#f9a825;color:#1d1d1f}.s-low{background:#0277bd}.s-info{background:#888}
table{border-collapse:collapse;width:100%;font-size:13px}
th,td{border-bottom:1px solid #e3e3e3;padding:6px 8px;text-align:left;vertical-align:top}th{font-weight:600;white-space:nowrap}
.wrap{overflow-x:auto}summary{cursor:pointer}
.desc{margin:6px 0 2px;padding:8px 10px;background:#f4f4f6;border-radius:6px;word-wrap:break-word}
.kind{white-space:nowrap}.mono{font-family:Consolas,monospace;font-size:12px;word-break:break-all}
.bar{display:flex;flex-wrap:wrap;align-items:center;margin:8px 0}.bar>*{margin:0 10px 6px 0}
#q{width:320px;max-width:100%;padding:6px 10px;border:1px solid #bbb;border-radius:6px;font:inherit;background:inherit;color:inherit}
#all{padding:6px 10px;border:1px solid #bbb;border-radius:6px;background:inherit;color:inherit;font:inherit;cursor:pointer}
.warn{border-left:4px solid #e65100;background:#fff4e5;padding:8px 12px;margin:14px 0;border-radius:4px}
.since{border-left:4px solid #0277bd;background:#eef6fb;padding:8px 12px;margin:14px 0;border-radius:4px}.since details{margin-top:4px}
a{color:inherit}ul{margin:4px 0;padding-left:20px}
@media (prefers-color-scheme:dark){body{background:#141416;color:#ececec}.mut,th,.kind,.none,h2 small{color:#9a9a9a}
.card,.desc{background:#1e1e22}th,td{border-color:#2c2c30}button.card.on{border-color:#ececec}.warn{background:#2a2015}.since{background:#15202a}
.c-critical,.bad{color:#ff6b6b}.c-high,.soon{color:#ff9e40}.c-medium{color:#f9c74f}.c-low{color:#4fc3f7}.good{color:#81c784}}
@media print{.bar,#all{display:none}body{max-width:none}}
'@

$HtmlScript = @'
(function () {
  var q = document.getElementById('q'), on = {}, rows = document.querySelectorAll('#findings tbody tr');
  function each(list, fn) { for (var i = 0; i < list.length; i++) fn(list[i]); }
  function apply() {
    var t = q.value.toLowerCase(), any = false, n = 0, k;
    for (k in on) { if (on[k]) any = true; }
    each(rows, function (r) {
      var ok = (!any || on[r.getAttribute('data-sev')]) && (!t || r.textContent.toLowerCase().indexOf(t) >= 0);
      r.style.display = ok ? '' : 'none';
      if (ok) n++;
    });
    document.getElementById('shown').innerHTML = n;
  }
  each(document.querySelectorAll('button.card'), function (c) {
    c.onclick = function () {
      var s = c.getAttribute('data-sev');
      on[s] = !on[s];
      c.className = on[s] ? 'card on' : 'card';
      apply();
    };
  });
  q.oninput = apply; q.onkeyup = apply;
  document.getElementById('all').onclick = function () {
    var d = document.querySelectorAll('#findings details'), o = !(d.length && d[0].open);
    each(d, function (x) { x.open = o; });
  };
  window.onbeforeprint = function () { each(document.querySelectorAll('details'), function (x) { x.open = true; }); };
})();
'@

function ConvertTo-HtmlReport($Report, $Doc) {
    $hi = $Report.system
    $all = @($Doc.findings | Sort-Object { $SeverityOrder[$_.severity] }, { $_.title })
    $out = New-Object Collections.Generic.List[string]
    $out.Add('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="X-UA-Compatible" content="IE=edge">')
    $out.Add('<meta name="viewport" content="width=device-width,initial-scale=1"><title>VulnAgent - ' + (Format-Html $hi.host) + '</title>')
    $out.Add('<style>' + $HtmlStyle + '</style></head><body>')
    $out.Add('<h1>Security report &ndash; ' + (Format-Html $hi.host) + '</h1>')
    $meta = @(("$($hi.os) $($hi.version).$($hi.ubr)" + $(if ($hi.release) { " ($($hi.release))" } else { '' })),
              "generated $(([string]$Report.generated).Replace('T', ' '))")
    if ($hi.last_boot) { $meta += "last restart $(([string]$hi.last_boot).Replace('T', ' '))" }
    $meta += ($Report.agent -replace '^vulnagent(-[a-z-]*[a-z])?', 'VulnAgent')
    $out.Add('<div class="mut">' + (($meta | ForEach-Object { Format-Html $_ }) -join ' &middot; ') + '</div>')

    if ($Report.errors) {
        $out.Add('<div class="warn"><b>Part of the scan failed</b>, so this report may be incomplete:<ul>' +
                 (($Report.errors | ForEach-Object { '<li>' + (Format-Html $_) + '</li>' }) -join '') + '</ul></div>')
    }
    $out.Add((ConvertTo-ChangesHtml $Report.since_last))
    if ($Report.reboot_pending) { $out.Add('<div class="warn"><b>Restart pending:</b> installed updates are not active until Windows restarts.</div>') }

    # summary cards: the severity cards filter the findings table
    $out.Add('<div class="cards">')
    foreach ($s in $SeverityOrder.Keys) {
        $n = @($all | Where-Object { $_.severity -eq $s }).Count
        $out.Add('<button class="card" data-sev="' + $s + '" title="Show only ' + $s + '"><span class="n c-' + $s.ToLower() + '">' + $n + '</span>' + $s + '</button>')
    }
    $sum = $Report.summary
    $out.Add('<div class="card"><span class="n">' + $sum.updates_missing + '</span>missing updates (' + $sum.security_updates_missing + ' security)</div>')
    if ($null -ne $sum.kev_findings) {
        $kcls = if ([int]$sum.kev_findings -gt 0) { ' bad' } else { ' good' }
        $out.Add('<div class="card"><span class="n' + $kcls + '">' + $sum.kev_findings + '</span>CISA KEV (exploited)</div>')
    }
    if ($null -ne $sum.certificates) {
        $out.Add('<div class="card"><span class="n">' + $sum.certificates + '</span>certificates (' + $sum.certificates_expired + ' expired, ' + $sum.certificates_expiring + ' expiring)</div>')
    }
    $os = $Report.os_support
    if ($os) {
        $cls = if ($os.eol) { 'bad' } elseif ($os.days_left -le 180) { 'soon' } else { 'good' }
        $txt = if ($os.eol) { 'out of support' } else { 'supported' }
        $out.Add('<div class="card"><span class="n ' + $cls + '">' + $txt + '</span>' + (Format-Html $os.label) + ' until ' + (Format-Html $os.eol_date) + '</div>')
    }
    $out.Add('</div>')

    # findings
    $out.Add('<h2 id="findings-title">Findings <small>(<span id="shown">' + $all.Count + '</span> of ' + $all.Count + ' shown)</small></h2>')
    $out.Add('<div class="bar"><input id="q" type="search" placeholder="Search findings, KBs, CVEs, names..."><button id="all" type="button">Expand / collapse all</button></div>')
    $rows = foreach ($x in $all) {
        $det = ConvertFrom-FindingText $x.description
        if ($x.component_version) { $det += '<br><b>Version:</b> ' + (Format-Html $x.component_version) }
        $links = @("$($x.references)" -split "`n" | Where-Object { $_ -match '^https?://' })
        if ($links) { $det += '<br><b>More:</b> ' + (($links | ForEach-Object { '<a href="' + (Format-Html $_) + '">' + (Format-Html $_) + '</a>' }) -join ' ') }
        '<tr data-sev="' + $x.severity + '"><td>' + (Get-SevBadge $x.severity) + '</td><td><details><summary>' + (Format-Html $x.title) +
            '</summary><div class="desc">' + $det + '</div></details></td><td class="kind">' + (Get-FindingKind $x.tags) + '</td><td>' + (Format-Html $x.mitigation) + '</td></tr>'
    }
    if ($all.Count) {
        $out.Add('<div class="wrap"><table id="findings"><thead><tr><th>Severity</th><th>Finding (click for details)</th><th>Type</th><th>What to do</th></tr></thead><tbody>')
        $out.Add(($rows -join "`n"))
        $out.Add('</tbody></table></div>')
    } else {
        $out.Add('<table id="findings"><tbody></tbody></table><p class="none">Nothing found.</p>')
    }

    # details per area
    $rows = New-Object Collections.Generic.List[object]
    foreach ($u in @($Report.missing_updates)) {
        $rows.Add(@((Format-Html (@($u.kb) -join ', ')), (Format-Html $u.title), (Format-Html $u.classification),
                    $(if ($u.msrc_severity) { Format-Html $u.msrc_severity } elseif ($u.security) { 'not rated' } else { '-' }),
                    (Format-Html $u.published)))
    }
    $out.Add('<h2>Missing Windows updates <small>(' + $rows.Count + ')</small></h2>')
    $out.Add((New-HtmlTable @('KB', 'Update', 'Classification', 'Microsoft severity', 'Released') $rows 'No missing updates.'))

    $rows = New-Object Collections.Generic.List[object]
    foreach ($r in @($Report.runtimes)) {
        $cls = @{ eol = 'bad'; outdated = 'soon'; ok = 'good' }[$r.status]
        $label = @{ eol = 'end-of-life'; outdated = 'outdated'; ok = 'up to date' }[$r.status]
        if (-not $label) { $label = "$($r.status)" }
        $rows.Add(@((Format-Html $r.name), (Format-Html $r.version), ('<span class="' + $cls + '">' + $label + '</span>'),
                    (Format-Html $r.latest), (Format-Html $r.eol_date), ('<span class="mono">' + (Format-Html $r.path) + '</span>')))
    }
    $out.Add('<h2>Runtimes and SQL Server <small>(' + $rows.Count + ')</small></h2>')
    $out.Add((New-HtmlTable @('Software', 'Version', 'Status', 'Latest', 'End of support', 'Path') $rows 'None found, or the check is turned off.'))

    $rows = New-Object Collections.Generic.List[object]
    foreach ($o in @($Report.outlook)) {
        $cls = @{ vulnerable = 'bad'; eol = 'bad'; ok = 'good' }[$o.status]
        $label = @{ vulnerable = 'missing the ' + $o.advisory + ' update'; eol = 'end-of-life'; ok = 'up to date' }[$o.status]
        if (-not $label) { $label = "$($o.status)" }
        $rows.Add(@((Format-Html $o.name), (Format-Html $o.version), (Format-Html $o.channel_name), ('<span class="' + $cls + '">' + (Format-Html $label) + '</span>'),
                    (Format-Html $o.fixed_in), ('<span class="mono">' + (Format-Html $o.path) + '</span>')))
    }
    $out.Add('<h2>Classic Outlook <small>(' + $rows.Count + ')</small></h2>')
    $out.Add((New-HtmlTable @('Outlook', 'Build', 'Channel', 'Status', 'Fixed in', 'Path') $rows 'Not installed, or the check is turned off.'))

    if ($Report.iis) {
        $rows = New-Object Collections.Generic.List[object]
        foreach ($fw in @($Report.iis.frameworks)) {
            $cls = @{ vulnerable = 'bad'; verify = 'soon'; ok = 'good' }[$fw.status]
            $label = @{ vulnerable = 'vulnerable'; verify = 'verify patch'; ok = 'patched' }[$fw.status]
            if (-not $label) { $label = "$($fw.status)" }
            $rows.Add(@((Format-Html "$($fw.name) ($($fw.line))"), (Format-Html $fw.build),
                        ('<span class="' + $cls + '">' + (Format-Html $label) + '</span>'),
                        (Format-Html $fw.fixed), ('<span class="mono">' + (Format-Html $fw.path) + '</span>')))
        }
        $out.Add('<h2>IIS / Classic ASP.NET <small>(' + $rows.Count + ')</small></h2>')
        $out.Add((New-HtmlTable @('.NET Framework', 'System.Web Build', 'Status', 'Fixed in', 'Path') $rows 'IIS installed, no affected .NET Framework runtime found.'))
    }

    $rows = New-Object Collections.Generic.List[object]
    foreach ($a in @($Report.outdated_apps)) {
        $rows.Add(@((Format-Html $a.name), (Format-Html $a.version), (Format-Html $a.available), ('<span class="mono">' + (Format-Html $a.id) + '</span>')))
    }
    $out.Add('<h2>Applications with updates <small>(' + $rows.Count + ')</small></h2>')
    $out.Add((New-HtmlTable @('Application', 'Installed', 'Available', 'winget ID') $rows 'None, or winget is not installed.'))

    $rows = New-Object Collections.Generic.List[object]
    foreach ($c in @($Report.certificates)) {
        $left = if ($c.status -eq 'expired') { '<span class="bad">expired</span>' }
                elseif ($c.status -eq 'expiring') { '<span class="soon">' + $c.days_left + ' days</span>' }
                else { '<span class="good">' + $c.days_left + ' days</span>' }
        $rows.Add(@($left, (Format-Html $c.name), (Format-Html $c.not_after), (Format-Html $c.issuer),
                    (Format-Html (@($c.stores) -join ', ')), (Format-Html (@($c.used_by) -join ', ')),
                    ('<span class="mono">' + (Format-Html $c.thumbprint) + '</span>')))
    }
    $out.Add('<h2>Certificates <small>(' + $rows.Count + ')</small></h2>')
    $out.Add((New-HtmlTable @('Expires in', 'Name', 'Valid until', 'Issuer', 'Store', 'Used for', 'Thumbprint') $rows 'None found, or the check is turned off.'))

    $p = $Report.patch
    if ($p) {
        $out.Add('<h2>Updates installed in this run</h2>')
        foreach ($part in @(@('Installed', $p.installed), @('Failed', $p.failed), @('Skipped', $p.skipped))) {
            if (@($part[1]).Count) {
                $out.Add('<p><b>' + $part[0] + ':</b></p><ul>' + ((@($part[1]) | ForEach-Object { '<li>' + (Format-Html $_) + '</li>' }) -join '') + '</ul>')
            }
        }
        if ($p.reboot_required) { $out.Add('<p class="soon"><b>A restart is needed to finish installing them.</b></p>') }
    }

    $out.Add('<p class="mut" style="margin-top:32px">' + @($Report.software).Count + ' programs installed. Full data: ' + (Format-Html (Join-Path $DataDir 'reports\scan.json')) + '; all reports: ' + (Format-Html (Join-Path $DataDir 'reports\index.html')) + '</p>')
    $out.Add('<script>' + $HtmlScript + '</script></body></html>')
    $out -join "`n"
}

# --------------------------------------------------------------------------
# local reports
# --------------------------------------------------------------------------

# ConvertFrom-Json in PowerShell 7 turns dates into [datetime], 5.1 keeps the string
function Format-When($Value) {
    if ($Value -is [datetime]) { return $Value.ToString('yyyy-MM-dd HH:mm:ss') }
    "$Value".Replace('T', ' ')
}

# what is new and what was fixed since the previous run, by unique_id_from_tool;
# when part of this run failed, a finding that is gone may only not have been checked
function Compare-Findings([string]$PreviousFile, $Findings, [string]$Skip, [bool]$Incomplete) {
    if (-not (Test-Path $PreviousFile)) { return $null }
    try { $prev = Get-Content -Path $PreviousFile -Raw | ConvertFrom-Json } catch { return $null }
    $old = @($prev.findings | Where-Object { $_ -and (-not $Skip -or "$($_.unique_id_from_tool)" -notlike $Skip) })
    $cur = @($Findings | Where-Object { -not $Skip -or "$($_.unique_id_from_tool)" -notlike $Skip })
    $was = @{}; foreach ($f in $old) { $was["$($f.unique_id_from_tool)"] = $f }
    $is = @{}; foreach ($f in $cur) { $is["$($f.unique_id_from_tool)"] = $true }
    $newItems = @($cur | Where-Object { -not $was.ContainsKey("$($_.unique_id_from_tool)") } | ForEach-Object {
        $cves = @($_.vulnerability_ids | Where-Object { "$_" -match '^CVE-\d{4}-\d+$' })
        [ordered]@{
            id        = "$($_.unique_id_from_tool)"
            severity  = $_.severity
            title     = $_.title
            component = $_.component_name
            cve       = $(if ($cves.Count) { $cves[0] } else { $null })
            cves      = $cves
        }
    })
    $fixedItems = @($old | Where-Object { -not $is.ContainsKey("$($_.unique_id_from_tool)") } | ForEach-Object {
        $cves = @($_.vulnerability_ids | Where-Object { "$_" -match '^CVE-\d{4}-\d+$' })
        [ordered]@{
            id        = "$($_.unique_id_from_tool)"
            severity  = $_.severity
            title     = $_.title
            component = $_.component_name
            cve       = $(if ($cves.Count) { $cves[0] } else { $null })
            cves      = $cves
        }
    })
    # known before, but CISA added its CVE to the exploited list since the last run: as urgent as a new finding
    $exploited = @($cur | Where-Object {
        $p = $was["$($_.unique_id_from_tool)"]
        $p -and @($_.tags) -contains 'cisa-kev' -and @($p.tags) -notcontains 'cisa-kev'
    } | ForEach-Object {
        $cves = @($_.vulnerability_ids | Where-Object { "$_" -match '^CVE-\d{4}-\d+$' })
        [ordered]@{
            id        = "$($_.unique_id_from_tool)"
            severity  = $_.severity
            title     = $_.title
            component = $_.component_name
            cve       = $(if ($cves.Count) { $cves[0] } else { $null })
            cves      = $cves
        }
    })
    $unchangedCount = @($cur | Where-Object { $was.ContainsKey("$($_.unique_id_from_tool)") }).Count
    [ordered]@{
        previous  = (Get-Item $PreviousFile).LastWriteTime.ToString('s')
        incomplete = $Incomplete
        unchanged = $unchangedCount
        new       = $newItems
        exploited = $exploited
        fixed     = $fixedItems
    }
}

function Send-MonitoringAlert([string]$Kind, $Report, $Since, $Cfg, $HostInfo) {
    $minRank = if ($SeverityOrder.Contains("$($Cfg.alert_min_severity)")) { [int]$SeverityOrder["$($Cfg.alert_min_severity)"] } else { 1 }
    $newAll = if ($Since) { @($Since.new) + @($Since.exploited) } else { @() }
    $newAlertable = @($newAll | Where-Object {
        $r = if ($SeverityOrder.Contains("$($_.severity)")) { [int]$SeverityOrder["$($_.severity)"] } else { 4 }
        $r -le $minRank
    })

    # 1. Windows Application Event Log (visible to SIEM / Wazuh / Sentinel / Event Forwarding)
    if ($Cfg.event_log_alerts -and $newAlertable.Count -gt 0) {
        try {
            $eventId = if ($Kind -eq 'ai') { 4102 } else { 4101 }
            $entryType = if (@($newAlertable | Where-Object { $_.severity -in @('Critical', 'High') }).Count -gt 0) { 'Warning' } else { 'Information' }
            $lines = @("vulnagent-local ($Kind) detected $($newAlertable.Count) new or newly exploited finding(s) >= $($Cfg.alert_min_severity) on $($HostInfo.host):")
            foreach ($n in ($newAlertable | Select-Object -First 25)) {
                $cveTag = if ($n.cve) { " ($($n.cve))" } else { '' }
                $lines += "  [$($n.severity)] $($n.title)$cveTag"
            }
            if ($Report.summary -and [int]$Report.summary.kev_findings -gt 0) {
                $lines += "CRITICAL: $($Report.summary.kev_findings) finding(s) match the CISA Known Exploited Vulnerabilities (KEV) catalog."
            }
            if ($Report.reboot_pending) { $lines += 'NOTE: A system restart is pending to complete installed Windows updates.' }
            Write-AppEvent 'vulnagent-local' $eventId $entryType ($lines -join [Environment]::NewLine)
        } catch {
            Write-Log "WARN event log alert failed: $($_.Exception.Message)"
        }
    }

    # 2. Optional HTTPS Webhook JSON POST (supports raw JSON, Slack, Teams, Discord)
    $url = if ($WebhookUrl) { $WebhookUrl } else { "$($Cfg.alert_webhook_url)".Trim() }
    if (-not $url) { return }
    if ($Cfg.alert_on_new_only -and $newAlertable.Count -eq 0) { return }
    $shownUrl = Format-WebhookUrl $url
    if (-not (Test-WebhookUrl $url)) { Write-Log "WARN alert not sent: the webhook address must start with https:// ($shownUrl)"; return }
    try {
        $fmt = "$($Cfg.alert_webhook_format)".ToLower()
        $payload = if ($fmt -eq 'slack' -or $fmt -eq 'teams' -or $fmt -eq 'discord') {
            $kevNote = if ($Report.summary -and [int]$Report.summary.kev_findings -gt 0) { " | CISA KEV: $($Report.summary.kev_findings)" } else { '' }
            $txt = "VulnAgent ($Kind) on $($HostInfo.host): $($newAlertable.Count) new or newly exploited finding(s) >= $($Cfg.alert_min_severity)$kevNote"
            if ($newAlertable.Count -gt 0) {
                $txt += "`n" + ((@($newAlertable | Select-Object -First 10 | ForEach-Object { "- [$($_.severity)] $($_.title)" })) -join "`n")
            }
            if ($Report.reboot_pending) { $txt += "`nRestart pending to activate installed Windows updates." }
            if ($fmt -eq 'discord') { [ordered]@{ content = (Get-Clip $txt 2000) } } else { [ordered]@{ text = $txt } }   # Discord refuses more than 2000 characters
        } else {
            [ordered]@{
                schema_version = '1.1'
                source         = 'vulnagent-local'
                kind           = $Kind
                host           = $HostInfo.host
                os             = $HostInfo.os
                generated      = $Report.generated
                reboot_pending = [bool]$Report.reboot_pending
                kev_findings   = if ($Report.summary) { [int]$Report.summary.kev_findings } else { 0 }
                patch          = $Report.patch
                summary        = $Report.summary
                new_findings   = $newAlertable
                fixed_count    = if ($Since) { @($Since.fixed).Count } else { 0 }
            }
        }
        $headers = @{}
        if ($Cfg.alert_webhook_headers) {
            if ($Cfg.alert_webhook_headers -is [hashtable] -or $Cfg.alert_webhook_headers -is [Collections.IDictionary]) {
                foreach ($k in $Cfg.alert_webhook_headers.Keys) { $headers[$k] = "$($Cfg.alert_webhook_headers[$k])" }
            } elseif ($Cfg.alert_webhook_headers.PSObject) {
                foreach ($p in $Cfg.alert_webhook_headers.PSObject.Properties) { $headers[$p.Name] = "$($p.Value)" }
            }
        }
        $body = ConvertTo-Json -InputObject $payload -Depth 8 -Compress
        $sent = $false
        for ($attempt = 1; $attempt -le 2; $attempt++) {
            try {
                Invoke-RestMethod -Uri $url -Method Post -Body $body -ContentType 'application/json; charset=utf-8' -Headers $headers -TimeoutSec 30 -UseBasicParsing | Out-Null
                $sent = $true
                break
            } catch {
                if ($attempt -eq 2) { throw }
                Start-Sleep -Seconds 3
            }
        }
        if ($sent) { Write-Log "alert: sent webhook notification ($fmt, $($newAlertable.Count) new finding(s)) to $shownUrl" }
    } catch {
        Write-Log "WARN webhook alert failed ($shownUrl): $($_.Exception.Message)"
    }
}

function ConvertTo-ChangesHtml($Since) {
    if (-not $Since) { return '<div class="since">First report on this machine: the next one shows what changed since this run.</div>' }
    $gone = if ($Since.incomplete) { 'Gone, but part of this run failed, so some may not be fixed' } else { 'Fixed' }
    $parts = foreach ($p in @(@('New', $Since.new), @('Known before, now on the CISA exploited list', $Since.exploited), @($gone, $Since.fixed))) {
        if (@($p[1]).Count) {
            '<details><summary>' + $p[0] + ' (' + @($p[1]).Count + ')</summary><ul>' +
                ((@($p[1]) | ForEach-Object { '<li><span class="sev s-' + "$($_.severity)".ToLower() + '">' + (Format-Html $_.severity) + '</span> ' + (Format-Html $_.title) + '</li>' }) -join '') +
                '</ul></details>'
        }
    }
    '<div class="since"><b>Since the last run</b> (' + (Format-Html (Format-When $Since.previous)) + '): ' +
        @($Since.new).Count + ' new, ' + @($Since.fixed).Count + $(if ($Since.incomplete) { ' gone (part of this run failed).' } else { ' fixed.' }) +
        ($parts -join '') + '</div>'
}

# <kind>.html, <kind>.json and <kind>-findings.json are the latest run; history keeps a dated copy of each run
function Save-Reports([string]$Kind, $Report, $Doc, [string]$Page, $Cfg, $Counts) {
    $dir = Join-Path $DataDir 'reports'
    $hist = Join-Path $dir 'history'
    New-Item -ItemType Directory -Force -Path $hist | Out-Null
    Write-JsonFile (Join-Path $dir "$Kind.json") $Report
    Write-JsonFile (Join-Path $dir "$Kind-findings.json") $Doc
    $stamp = '{0}-{1}' -f ([datetime]$Report.generated).ToString('yyyyMMdd-HHmmss'), $Kind
    if ($Page) {
        Write-TextFile (Join-Path $dir "$Kind.html") $Page
        Write-TextFile (Join-Path $hist "$stamp.html") $Page
    }
    $since = $Report.since_last
    Write-JsonFile (Join-Path $hist "$stamp.json") ([ordered]@{
        kind = $Kind; generated = $Report.generated; host = $Report.host; agent = $Report.agent
        description = $Doc.description; severities = $Counts; score = $Report.summary.score
        new = $(if ($since) { @($since.new).Count } else { $null }); fixed = $(if ($since) { @($since.fixed).Count } else { $null })
        errors = @($Report.errors).Count; html = $(if ($Page) { "history/$stamp.html" } else { $null })
    })
    $days = [int]$Cfg.keep_reports_days
    if ($days -gt 0) {
        $limit = (Get-Date).AddDays(-$days)
        Get-ChildItem -Path $hist -File | Where-Object { $_.LastWriteTime -lt $limit } | Remove-Item -Force -ErrorAction SilentlyContinue
    }
    # the scan, the hardening check and the AI agent scan all rewrite the index; if they collide, the next run fixes it
    try { Update-ReportIndex } catch { Write-Log "ERROR report index: $($_.Exception.Message)" }
}

function Update-ReportIndex {
    $dir = Join-Path $DataDir 'reports'
    $runs = @(foreach ($f in @(Get-ChildItem -Path (Join-Path $dir 'history') -Filter '*.json' -File | Sort-Object Name -Descending)) {
        try { Get-Content -Path $f.FullName -Raw | ConvertFrom-Json } catch { }
    })
    $name = if ($runs.Count) { $runs[0].host } else { $env:COMPUTERNAME }
    $out = New-Object Collections.Generic.List[string]
    $out.Add('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="X-UA-Compatible" content="IE=edge">')
    $out.Add('<meta name="viewport" content="width=device-width,initial-scale=1"><title>Reports - ' + (Format-Html $name) + '</title>')
    $out.Add('<style>' + $HtmlStyle + 'a.card{text-decoration:none}</style></head><body>')
    $out.Add('<h1>Security reports &ndash; ' + (Format-Html $name) + '</h1>')
    $out.Add('<div class="mut">VulnAgent: these reports stay on this machine, in ' + (Format-Html $dir) + '. Updated ' + (Get-Date).ToString('yyyy-MM-dd HH:mm') + '.</div>')
    $out.Add('<div class="cards">')
    foreach ($k in @(@('scan', 'Latest scan'), @('hardening', 'Latest hardening check'), @('ai', 'Latest AI agent scan'))) {
        $last = @($runs | Where-Object { $_.kind -eq $k[0] }) | Select-Object -First 1
        if (-not $last -or -not (Test-Path (Join-Path $dir "$($k[0]).html"))) { continue }
        $big = if ($k[0] -eq 'hardening') { "$($last.score)%" } else { [string](@($last.severities.PSObject.Properties | ForEach-Object { [int]$_.Value }) | Measure-Object -Sum).Sum }
        $what = if ($k[0] -eq 'hardening') { 'compliant' } else { 'findings' }
        $out.Add('<a class="card" href="' + $k[0] + '.html"><span class="n">' + $big + '</span>' + $what + ' &middot; ' + $k[1] + ', ' +
                 (Format-Html (Format-When $last.generated)) + '</a>')
    }
    $out.Add('</div>')
    $out.Add('<h2>All reports <small>(' + $runs.Count + ')</small></h2>')
    if ($runs.Count) {
        $out.Add('<div class="wrap"><table><thead><tr><th>When</th><th>Report</th><th>Result</th>' +
                 (($SeverityOrder.Keys | ForEach-Object { '<th>' + $_ + '</th>' }) -join '') + '<th>New</th><th>Fixed</th></tr></thead><tbody>')
        foreach ($r in $runs) {
            $label = @{ hardening = 'Hardening'; ai = 'AI agents' }["$($r.kind)"]
            if (-not $label) { $label = 'Scan' }
            if ($r.html -and (Test-Path (Join-Path $dir $r.html))) { $label = '<a href="' + (Format-Html $r.html) + '">' + $label + '</a>' }
            $total = @($r.severities.PSObject.Properties | ForEach-Object { [int]$_.Value }) | Measure-Object -Sum
            $result = if ($r.kind -eq 'hardening') { "$($r.score)% compliant, $($total.Sum) failed" } else { "$($total.Sum) findings" }
            if ($r.errors) { $result += ' (incomplete)' }
            $cells = foreach ($s in $SeverityOrder.Keys) {
                $n = [int]$r.severities.$s
                '<td' + $(if ($n) { ' class="c-' + $s.ToLower() + '"' } else { '' }) + '>' + $n + '</td>'
            }
            $out.Add('<tr><td>' + (Format-Html (Format-When $r.generated)) + '</td><td>' + $label + '</td><td>' + (Format-Html $result) + '</td>' +
                     ($cells -join '') + '<td>' + $(if ($null -ne $r.new) { $r.new } else { '-' }) + '</td><td>' + $(if ($null -ne $r.fixed) { $r.fixed } else { '-' }) + '</td></tr>')
        }
        $out.Add('</tbody></table></div>')
    } else {
        $out.Add('<p class="none">No reports yet.</p>')
    }
    Write-TextFile (Join-Path $dir 'index.html') ($out -join "`n")
}

# --------------------------------------------------------------------------
# AI agent scan: helpers
# --------------------------------------------------------------------------

function Read-TextFile([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    $f = Get-Item -LiteralPath $Path -Force
    if ($f.Length -gt 50MB) { throw "$Path is larger than 50 MB" }
    [IO.File]::ReadAllText($f.FullName)
}

# VS Code style JSON: comments and trailing commas are allowed
function ConvertFrom-Jsonc([string]$Text) {
    $sb = New-Object Text.StringBuilder
    $inStr = $false; $i = 0; $n = $Text.Length
    while ($i -lt $n) {
        $c = $Text[$i]
        if ($inStr) {
            [void]$sb.Append($c)
            if ($c -eq '\' -and $i + 1 -lt $n) { [void]$sb.Append($Text[$i + 1]); $i += 2; continue }
            if ($c -eq '"') { $inStr = $false }
            $i++; continue
        }
        if ($c -eq '"') { $inStr = $true; [void]$sb.Append($c); $i++; continue }
        if ($c -eq '/' -and $i + 1 -lt $n -and $Text[$i + 1] -eq '/') { while ($i -lt $n -and $Text[$i] -ne "`n") { $i++ }; continue }
        if ($c -eq '/' -and $i + 1 -lt $n -and $Text[$i + 1] -eq '*') {
            $j = $Text.IndexOf('*/', $i + 2); $i = if ($j -lt 0) { $n } else { $j + 2 }; continue
        }
        if ($c -eq ',') {
            $j = $i + 1
            while ($j -lt $n -and [char]::IsWhiteSpace($Text[$j])) { $j++ }
            if ($j -lt $n -and ($Text[$j] -eq '}' -or $Text[$j] -eq ']')) { $i++; continue }
        }
        [void]$sb.Append($c); $i++
    }
    $sb.ToString() | ConvertFrom-Json
}

function Read-JsonFile([string]$Path, [bool]$Jsonc) {
    $t = Read-TextFile $Path
    if ($null -eq $t -or -not $t.Trim()) { return $null }
    if (-not $Jsonc) { try { return ($t | ConvertFrom-Json) } catch { } }
    try { return (ConvertFrom-Jsonc $t) } catch { throw "cannot read ${Path}: $($_.Exception.Message)" }
}

# a property of a JSON object; names may contain dots ("chat.tools.autoApprove")
function Get-JsonValue($Object, [string[]]$Names) {
    $o = $Object
    foreach ($n in $Names) {
        if ($null -eq $o -or -not ($o -is [psobject])) { return $null }
        $p = $o.PSObject.Properties[$n]
        if (-not $p) { return $null }
        $o = $p.Value
    }
    $o
}

function Get-JsonProperties($Object) {
    if ($null -eq $Object -or $Object -is [string] -or $Object -is [ValueType] -or $Object -is [array]) { return @() }
    @($Object.PSObject.Properties | Where-Object { $_.MemberType -eq 'NoteProperty' })
}

function Test-NameMatch([string]$Name, $Patterns) {
    foreach ($p in @($Patterns)) { if ($p -and $Name -like "$p") { return $true } }
    $false
}

function Get-Masked([string]$Value) {
    $v = $Value.Trim()
    $keep = if ($v.Length -ge 16) { 6 } elseif ($v.Length -ge 10) { 3 } else { 1 }
    '{0}... ({1} characters)' -f $v.Substring(0, $keep), $v.Length
}

# --------------------------------------------------------------------------
# AI agent scan: user profiles
# --------------------------------------------------------------------------

function Get-UserProfiles {
    $list = @()
    try {
        foreach ($p in @(Get-CimInstance Win32_UserProfile -ErrorAction Stop | Where-Object { -not $_.Special -and $_.LocalPath })) {
            $name = Split-Path $p.LocalPath -Leaf
            try { $name = (New-Object Security.Principal.SecurityIdentifier($p.SID)).Translate([Security.Principal.NTAccount]).Value } catch { }
            $list += [pscustomobject]@{ user = $name; sid = "$($p.SID)"; home = "$($p.LocalPath)" }
        }
    } catch { }
    if (-not $list) {
        $skip = @('Public', 'Default', 'Default User', 'All Users')
        foreach ($d in @(Get-ChildItem (Join-Path $env:SystemDrive 'Users') -Directory -ErrorAction SilentlyContinue | Where-Object { $skip -notcontains $_.Name })) {
            $list += [pscustomobject]@{ user = $d.Name; sid = ''; home = $d.FullName }
        }
    }
    @($list | Where-Object { Test-Path -LiteralPath $_.home })
}

# a catalog path ("L:Programs\Ollama\ollama.exe") in one user's profile, or machine-wide without a profile
function Resolve-AiPath([string]$Spec, $Profile) {
    $k = $Spec.Substring(0, 1); $rel = $Spec.Substring(2)
    switch ($k) {
        'H' { if ($Profile) { return @(Join-Path $Profile.home $rel) } }
        'L' { if ($Profile) { return @(Join-Path (Join-Path $Profile.home 'AppData\Local') $rel) } }
        'R' { if ($Profile) { return @(Join-Path (Join-Path $Profile.home 'AppData\Roaming') $rel) } }
        'P' { if (-not $Profile) { return @(@($env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ } | Select-Object -Unique | ForEach-Object { Join-Path $_ $rel }) } }
        'M' { if (-not $Profile) { return @(Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) $rel) } }
        'A' { if (-not $Profile) { return @($rel) } }
    }
    @()
}

function Get-AiFileVersion([string]$Path) {
    $v = ''
    try { $v = "$((Get-Item -LiteralPath $Path -Force).VersionInfo.ProductVersion)".Trim() } catch { }
    if ($v -match '\d+(\.\d+)+') { return $Matches[0] }
    ''
}

function Get-UninstallEntries {
    $keys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
    # per-user programs: only the users whose registry is loaded (logged on) can be read
    foreach ($h in @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' })) {
        $keys += "Registry::HKEY_USERS\$($h.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Uninstall\*"
    }
    foreach ($k in $keys) {
        $sid = if ($k -match 'HKEY_USERS\\([^\\]+)\\') { $Matches[1] } else { '' }
        foreach ($e in @(Get-ItemProperty -Path $k -ErrorAction SilentlyContinue)) {
            if (-not $e.DisplayName) { continue }
            [pscustomobject]@{ name = "$($e.DisplayName)".Trim(); version = "$($e.DisplayVersion)".Trim()
                               location = "$($e.InstallLocation)".Trim(); sid = $sid }
        }
    }
}

function Get-AiAppxPackages {
    @(Get-AppxPackage -AllUsers -ErrorAction Stop | ForEach-Object {
        $users = @($_.PackageUserInformation | Where-Object { "$($_.InstallState)" -eq 'Installed' } | ForEach-Object { "$($_.UserSecurityId.Username)" })
        [pscustomobject]@{ name = "$($_.Name)"; publisher = "$($_.Publisher)"; version = "$($_.Version)"; path = "$($_.InstallLocation)"; users = $users }
    })
}

function Get-AiProcesses {
    @(Get-CimInstance Win32_Process -ErrorAction Stop | ForEach-Object {
        [pscustomobject]@{ pid = [int]$_.ProcessId; name = "$($_.Name)"; path = "$($_.ExecutablePath)"; cmd = "$($_.CommandLine)" }
    })
}

function Get-Listeners {
    try {
        return @(Get-NetTCPConnection -State Listen -ErrorAction Stop | ForEach-Object {
            [pscustomobject]@{ address = "$($_.LocalAddress)"; port = [int]$_.LocalPort; pid = [int]$_.OwningProcess }
        })
    } catch { }
    # older systems: netstat (the state column is translated, so match the empty remote address)
    @(& netstat.exe -ano | ForEach-Object {
        if ($_ -match '^\s*TCP\s+(\S+):(\d+)\s+(0\.0\.0\.0:0|\[::\]:0)\s+\S+\s+(\d+)\s*$') {
            [pscustomobject]@{ address = $Matches[1].Trim('[', ']'); port = [int]$Matches[2]; pid = [int]$Matches[4] }
        }
    })
}

function Get-AiServices {
    @(Get-CimInstance Win32_Service -ErrorAction Stop | ForEach-Object {
        $p = "$($_.PathName)"
        if ($p -match '(?i)\bnssm(\.exe)?\b') {
            # services wrapped by NSSM: the real program is in the service's Parameters
            $app = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$($_.Name)\Parameters" -ErrorAction SilentlyContinue).Application
            if ($app) { $p = "$app $p" }
        }
        [pscustomobject]@{ name = "$($_.Name)"; display = "$($_.DisplayName)"; path = $p; account = "$($_.StartName)"; state = "$($_.State)" }
    })
}

# an environment variable, machine-wide and for each logged-on user
function Get-EnvValues([string]$Name, $Profiles) {
    $out = @()
    $m = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -ErrorAction SilentlyContinue).$Name
    if ($m) { $out += [pscustomobject]@{ scope = 'machine'; user = ''; value = "$m" } }
    foreach ($p in $Profiles) {
        if (-not $p.sid) { continue }
        $v = (Get-ItemProperty "Registry::HKEY_USERS\$($p.sid)\Environment" -ErrorAction SilentlyContinue).$Name
        if ($v) { $out += [pscustomobject]@{ scope = 'user'; user = $p.user; value = "$v" } }
    }
    $out
}

# --------------------------------------------------------------------------
# AI agent scan: AI agents
# --------------------------------------------------------------------------

function New-AiInstall($Entry, [string]$Version, [string]$User, [string]$Path, [string]$Source, [string]$Detail, $Osv) {
    [pscustomobject]@{
        name = $Entry.name; kind = $Entry.kind; kind_label = $AiKinds[$Entry.kind]; vendor = "$($Entry.vendor)"
        version = $Version; user = $User; path = $Path; source = $Source; detail = $Detail
        osv_ecosystem = $(if ($Osv) { $Osv[0] } else { '' }); osv_package = $(if ($Osv) { $Osv[1] } else { '' })
        running = $false; pids = @()
    }
}

function Find-AiInstalls($Profiles) {
    $found = New-Object Collections.Generic.List[object]
    $targets = @($Profiles) + @($null)
    foreach ($p in $targets) {
        $user = if ($p) { $p.user } else { '(all users)' }
        foreach ($e in $AiCatalog) {
            # programs: the first file found counts (LM Studio.exe, not also its lms.exe)
            $seen = $false
            foreach ($spec in @($e.app)) {
                if (-not $spec -or $seen) { continue }
                foreach ($path in @(Resolve-AiPath $spec $p)) {
                    if ($seen -or -not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
                    $seen = $true
                    $ver = ''
                    if ($e.versions -and $p) {
                        $vd = @(Resolve-AiPath $e.versions $p)[0]
                        $vs = @(Get-ChildItem -LiteralPath $vd -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^\d+\.\d+\.\d+$' } | ForEach-Object { $_.Name })
                        foreach ($x in $vs) { if (-not $ver -or (Compare-Version $x $ver) -gt 0) { $ver = $x } }
                    }
                    if (-not $ver) { $ver = Get-AiFileVersion $path }
                    $found.Add((New-AiInstall $e $ver $user $path 'program' '' $e.appOsv))
                }
            }
            if (-not $p) { continue }
            # global npm packages
            foreach ($pkg in @($e.npm)) {
                if (-not $pkg) { continue }
                foreach ($spec in $NpmDirs) {
                    $dir = Join-Path @(Resolve-AiPath $spec $p)[0] $pkg
                    $pj = Join-Path $dir 'package.json'
                    if (-not (Test-Path -LiteralPath $pj -PathType Leaf)) { continue }
                    $ver = $(try { "$((Read-JsonFile $pj $false).version)" } catch { '' })
                    $found.Add((New-AiInstall $e $ver $user $dir 'npm' "npm package $pkg" @('npm', $pkg)))
                }
            }
        }
        if (-not $p) { continue }
        # editor extensions: the newest version of each extension in each editor
        foreach ($ed in $Editors) {
            $dir = Join-Path $p.home $ed.ext
            if (-not (Test-Path -LiteralPath $dir)) { continue }
            $best = @{}
            foreach ($d in @(Get-ChildItem -LiteralPath $dir -Directory -ErrorAction SilentlyContinue)) {
                if ($d.Name -notmatch '^(?<id>.+?)-(?<v>\d+\.\d+\.\d+)') { continue }
                $id = $Matches['id'].ToLower(); $v = $Matches['v']
                if (-not $best.ContainsKey($id) -or (Compare-Version $v $best[$id].v) -gt 0) { $best[$id] = @{ v = $v; path = $d.FullName } }
            }
            foreach ($e in $AiCatalog) {
                foreach ($id in @($e.ext)) {
                    if ($id -and $best.ContainsKey($id)) {
                        $found.Add((New-AiInstall $e $best[$id].v $user $best[$id].path 'extension' "$($ed.name) extension $id" $null))
                    }
                }
            }
        }
    }
    # Python packages, per user and machine-wide
    $pyNames = @{}
    foreach ($e in $AiCatalog) { foreach ($n in @($e.py)) { if ($n) { $pyNames[$n] = $e } } }
    foreach ($p in $targets) {
        $user = if ($p) { $p.user } else { '(all users)' }
        foreach ($spec in $PythonDirs) {
            foreach ($base in @(Resolve-AiPath $spec $p)) {
                $dirs = @()
                try { $dirs = @(Get-ChildItem -Path (Join-Path $base '*.dist-info') -Directory -ErrorAction SilentlyContinue) } catch { }   # a drive that doesn't exist
                foreach ($d in $dirs) {
                    if ($d.Name -notmatch '^(?<n>[^-]+)-(?<v>[^-]+)\.dist-info$') { continue }
                    $n = ($Matches['n'] -replace '[-_.]+', '-').ToLower(); $v = $Matches['v']
                    if (-not $pyNames.ContainsKey($n)) { continue }
                    $e = $pyNames[$n]
                    $found.Add((New-AiInstall $e $v $user $d.Parent.FullName 'python' "Python package $n" @('PyPI', $n)))
                }
            }
        }
    }
    $found.ToArray()
}

# programs found in the Uninstall list or as Store apps, where the paths above found nothing
function Find-AiRegistered($Installs, $Profiles) {
    $out = @()
    $bySid = @{}
    foreach ($p in $Profiles) { if ($p.sid) { $bySid[$p.sid] = $p.user } }
    $have = @{}
    foreach ($i in $Installs) { $have["$($i.name)|$($i.user)"] = $true }
    foreach ($u in @(Get-UninstallEntries)) {
        foreach ($e in $AiCatalog) {
            if (-not $e.uninstall -or $u.name -notmatch $e.uninstall) { continue }
            $user = if ($u.sid) { if ($bySid.ContainsKey($u.sid)) { $bySid[$u.sid] } else { $u.sid } } else { '(all users)' }
            if ($have.ContainsKey("$($e.name)|$user") -or $have.ContainsKey("$($e.name)|(all users)")) { continue }
            $have["$($e.name)|$user"] = $true
            $out += New-AiInstall $e $u.version $user $(if ($u.location) { $u.location } else { $u.name }) 'program' 'from the list of installed programs' $e.appOsv
        }
    }
    $appx = @()
    try { $appx = @(Get-AiAppxPackages) } catch { }   # not on Server Core
    foreach ($a in $appx) {
        foreach ($e in $AiCatalog) {
            if (-not $e.appx -or -not (Test-NameMatch $a.name $e.appx)) { continue }
            if ($e.appxPublisher -and $a.publisher -notlike $e.appxPublisher) { continue }
            $users = if (@($a.users).Count) { @($a.users) -join ', ' } else { '(all users)' }
            if ($have.ContainsKey("$($e.name)|$users")) { continue }
            $have["$($e.name)|$users"] = $true
            $out += New-AiInstall $e $a.version $users $a.path 'store app' "Store app $($a.name)" $null
        }
    }
    $out
}

function Test-AiCommand($Entry, [string]$Name, [string]$Command) {
    $base = [IO.Path]::GetFileNameWithoutExtension($Name)
    foreach ($p in @($Entry.proc)) { if ($p -and $base -eq $p) { return $true } }
    if ($Entry.cmd -and $Command -match $Entry.cmd) { return $true }
    $false
}

# which AI tools run now, which ports the local AI servers listen on, and AI servers installed as services
function Get-AiRuntime($Installs) {
    $procs = @(Get-AiProcesses)
    $byPid = @{}
    $extra = @()
    foreach ($pr in $procs) {
        $hit = $null
        foreach ($i in $Installs) {
            if ($i.source -eq 'store app' -or -not $i.path) { continue }
            $dir = if ($i.source -eq 'program') { Split-Path $i.path -Parent } else { $i.path }
            if (-not $dir) { continue }
            # programs in a shared folder such as .local\bin: only the program itself
            $same = $pr.path -and $(if ($i.source -eq 'program' -and (Split-Path $dir -Leaf) -eq 'bin') { $pr.path -eq $i.path } else { $pr.path.StartsWith($dir, [StringComparison]::OrdinalIgnoreCase) })
            if ($same -or
                ($i.source -eq 'npm' -and $pr.cmd -and $pr.cmd.IndexOf($dir, [StringComparison]::OrdinalIgnoreCase) -ge 0)) {
                $i.running = $true; $i.pids += $pr.pid
                if (-not $hit) { $hit = $i.name }
            }
        }
        if (-not $hit) {
            foreach ($e in $AiCatalog) {
                if ($e.kind -ne 'server' -or -not (Test-AiCommand $e $pr.name $pr.cmd)) { continue }
                $hit = $e.name
                # a server found only by its process (llama.cpp, KoboldCpp, ...): add it to the list
                $known = @($Installs + $extra | Where-Object { $_.name -eq $e.name })
                if (-not $known) {
                    $x = New-AiInstall $e $(if ($pr.path) { Get-AiFileVersion $pr.path } else { '' }) '' $(if ($pr.path) { $pr.path } else { $pr.name }) 'process' 'running process' $null
                    $x.running = $true; $x.pids = @($pr.pid)
                    $extra += $x
                } else {
                    foreach ($k in $known) { $k.running = $true; if ($k.pids -notcontains $pr.pid) { $k.pids += $pr.pid } }
                }
                break
            }
        }
        if ($hit) { $byPid[$pr.pid] = @{ name = $hit; process = $pr.name; path = $pr.path } }
    }
    $listen = @()
    $ports = @{}
    foreach ($e in $AiCatalog) { foreach ($n in @($e.port)) { if ($n) { $ports[[int]$n] = $e.name } } }
    $forwarderProcs = @('wslrelay.exe', 'com.docker.backend.exe', 'vpnkit.exe', 'docker-proxy.exe', 'ssh.exe', 'ngrok.exe', 'cloudflared.exe', 'socat.exe')
    $mcpProcRe = '(?i)(@modelcontextprotocol[/\\]|mcp[-_]server|fastmcp|mcp[-_]remote|mcp[-_]proxy|supergateway)'
    $procByPid = @{}
    foreach ($pr in $procs) { $procByPid[$pr.pid] = $pr }
    foreach ($l in @(Get-Listeners)) {
        $who = $byPid[$l.pid]
        $prObj = $procByPid[$l.pid]
        $pn = if ($prObj) { $prObj.name } else { '' }
        $name = $null; $note = ''
        if ($who) { $name = $who.name }
        elseif ($prObj -and $prObj.cmd -and $prObj.cmd -match $mcpProcRe) {
            $name = 'MCP server'
            $note = "running MCP server process listening on TCP port $($l.port) ($($prObj.name))"
            $who = @{ process = $pn; path = "$($prObj.path)" }
        }
        elseif ($l.port -in @(11434, 6274, 6277) -or ($ports.ContainsKey($l.port) -and $forwarderProcs -contains $pn.ToLower())) {
            $svcName = if ($ports.ContainsKey($l.port)) { $ports[$l.port] } else { 'Ollama' }
            $name = $svcName
            $note = "port $($l.port) is ${svcName}'s default port; opened by $(if ($pn) { $pn } else { "process $($l.pid)" }), likely forwarding to $svcName in a container, WSL, or tunnel"
            $who = @{ process = $pn; path = $(if ($prObj) { "$($prObj.path)" } else { '' }) }
        }
        if (-not $name) { continue }
        $a = $l.address.Trim('[', ']')
        $listen += [pscustomobject]@{
            name = $name; address = $a; port = $l.port; pid = $l.pid; process = "$($who.process)"; path = "$($who.path)"
            exposed = -not (Test-LoopbackHost $a); note = $note
        }
    }
    # one entry per server, address and port (IPv4 and IPv6 sockets of the same server are kept apart)
    $listen = @($listen | Sort-Object name, port, address -Unique)
    $services = @()
    foreach ($s in @(Get-AiServices)) {
        foreach ($e in $AiCatalog) {
            if ($e.kind -ne 'server') { continue }
            $match = $false
            foreach ($p in @($e.proc)) { if ($p -and $s.path -match ('(?i)(^|[\\/"\s])' + [regex]::Escape($p) + '(\.exe)?("|\s|$)')) { $match = $true } }
            if ($e.cmd -and $s.path -match $e.cmd) { $match = $true }
            if (-not $match) { continue }
            $services += [pscustomobject]@{ name = $e.name; service = $s.name; display = $s.display; path = $s.path; account = $s.account; state = $s.state
                                            system = ($s.account -eq '' -or $s.account -match '(?i)^(LocalSystem|NT AUTHORITY\\SYSTEM|\.\\LocalSystem)$') }
            break
        }
    }
    [pscustomobject]@{ extra = $extra; listeners = $listen; services = $services }
}

function Test-LoopbackHost([string]$HostName) {
    $h = $HostName.Trim().Trim('[', ']').ToLower()
    $h -eq 'localhost' -or $h -eq '::1' -or $h -eq '0:0:0:0:0:0:0:1' -or $h -match '^127\.' -or $h -match '^::ffff:127\.'
}

# "0.0.0.0", "0.0.0.0:11434", "http://[::]:11434", ":11434" -> the host part
function Get-BindHost([string]$Value) {
    $v = ("$Value".Trim() -replace '^[a-zA-Z]+://', '').Split('/')[0]
    if ($v -match '^\[(.*)\](:\d+)?$') { return $Matches[1] }
    if ($v.Split(':').Count -gt 2) { return $v }
    $v.Split(':')[0]
}

# --------------------------------------------------------------------------
# AI agent scan: agent settings
# --------------------------------------------------------------------------

function New-SettingIssue([string]$Agent, [string]$User, [string]$File, [string]$Setting, [string]$Severity, [string]$Text, [string]$Fix) {
    [pscustomobject]@{ agent = $Agent; user = $User; file = $File; setting = $Setting; severity = $Severity; text = $Text; fix = $Fix }
}

function Get-AgentSettingIssues($Profiles) {
    $out = @()
    # Claude Code: the organization's managed settings can block bypass mode for everyone
    $managedFile = Join-Path $env:ProgramFiles 'ClaudeCode\managed-settings.json'
    $managed = $null
    try { $managed = Read-JsonFile $managedFile $false } catch { }
    $bypassBlocked = "$(Get-JsonValue $managed @('permissions', 'disableBypassPermissionsMode'))" -eq 'disable'
    if ("$(Get-JsonValue $managed @('permissions', 'defaultMode'))" -eq 'bypassPermissions' -and -not $bypassBlocked) {
        $out += New-SettingIssue 'Claude Code' '(all users)' $managedFile 'permissions.defaultMode = "bypassPermissions"' 'High' `
            'The managed settings start every Claude Code session without permission prompts: it edits files and runs commands without asking.' `
            'Remove defaultMode "bypassPermissions" from the managed settings, and set permissions.disableBypassPermissionsMode to "disable".'
    }
    foreach ($p in $Profiles) {
        foreach ($cf in @('.claude\settings.json', '.claude\settings.local.json')) {
            $f = Join-Path $p.home $cf
            $j = $null; try { $j = Read-JsonFile $f $false } catch { }
            if (-not $j) { continue }
            if (-not $bypassBlocked) {
                if ("$(Get-JsonValue $j @('permissions', 'defaultMode'))" -eq 'bypassPermissions') {
                    $out += New-SettingIssue 'Claude Code' $p.user $f 'permissions.defaultMode = "bypassPermissions"' 'Medium' `
                        'Claude Code starts without permission prompts: it edits files and runs commands without asking, so a prompt injection in a file or web page can run commands as this user.' `
                        'Remove "defaultMode": "bypassPermissions" from the file. To block it for everyone, set permissions.disableBypassPermissionsMode to "disable" in C:\Program Files\ClaudeCode\managed-settings.json.'
                } elseif ((Get-JsonValue $j @('skipDangerousModePermissionPrompt')) -eq $true) {
                    $out += New-SettingIssue 'Claude Code' $p.user $f 'skipDangerousModePermissionPrompt = true' 'Low' `
                        'The user has turned off the warning before bypass permissions mode, so sessions can start without permission prompts.' `
                        'Remove the setting, or block bypass mode with permissions.disableBypassPermissionsMode = "disable" in the managed settings.'
                }
            }
            $allowRules = @(Get-JsonValue $j @('permissions', 'allow'))
            $wildShell = @($allowRules | Where-Object { "$_" -match '^(Bash(\(\*|\(:?\*\))?|PowerShell(\(\*|\(:?\*\))?)$' })
            if ($wildShell.Count -gt 0) {
                $out += New-SettingIssue 'Claude Code' $p.user $f ("permissions.allow contains $($wildShell -join ', ')") 'Medium' `
                    'Claude Code is pre-approved to run arbitrary shell commands without asking.' `
                    'Replace wildcard Bash/PowerShell allow rules with specific read-only or safe command prefixes.'
            }
        }
        # Codex CLI
        $f = Join-Path $p.home '.codex\config.toml'
        $t = $null; try { $t = Read-TextFile $f } catch { }
        if ($t) {
            $never = $t -match '(?m)^\s*approval_policy\s*=\s*"never"'
            $full = $t -match '(?m)^\s*sandbox_mode\s*=\s*"danger-full-access"'
            if ($never -and $full) {
                $out += New-SettingIssue 'Codex CLI' $p.user $f 'approval_policy = "never", sandbox_mode = "danger-full-access"' 'High' `
                    'Codex runs every command without asking and without its sandbox: full access to the files and network of this user.' `
                    'Remove both lines (the defaults ask before risky commands and use the sandbox), or set approval_policy = "on-request".'
            } elseif ($never) {
                $out += New-SettingIssue 'Codex CLI' $p.user $f 'approval_policy = "never"' 'Medium' `
                    'Codex never asks before running a command; only its sandbox limits what the commands can do.' 'Set approval_policy = "on-request", or remove the line.'
            } elseif ($full) {
                $out += New-SettingIssue 'Codex CLI' $p.user $f 'sandbox_mode = "danger-full-access"' 'Medium' `
                    'Codex runs commands outside its sandbox, with full access to the files and network of this user.' 'Use sandbox_mode = "workspace-write", or remove the line.'
            }
        }
        # Gemini CLI
        $f = Join-Path $p.home '.gemini\settings.json'
        $j = $null; try { $j = Read-JsonFile $f $false } catch { }
        if ("$(Get-JsonValue $j @('general', 'defaultApprovalMode'))" -eq 'yolo') {
            $out += New-SettingIssue 'Gemini CLI' $p.user $f 'general.defaultApprovalMode = "yolo"' 'Medium' `
                'Gemini CLI approves every tool call, including shell commands, without asking.' 'Set general.defaultApprovalMode to "default", or remove it.'
        } elseif ((Get-JsonValue $j @('tools', 'autoAccept')) -eq $true) {
            $out += New-SettingIssue 'Gemini CLI' $p.user $f 'tools.autoAccept = true' 'Medium' `
                'Gemini CLI automatically accepts tool calls without asking for confirmation.' 'Set tools.autoAccept to false, or remove it.'
        }
        # OpenCode
        $f = Join-Path $p.home '.config\opencode\opencode.json'
        $j = $null; try { $j = Read-JsonFile $f $false } catch { }
        if ($j -and ("$(Get-JsonValue $j @('permission'))" -eq 'allow' -or "$(Get-JsonValue $j @('permission', 'bash'))" -eq 'allow')) {
            $out += New-SettingIssue 'OpenCode' $p.user $f 'permission = "allow"' 'Medium' `
                'OpenCode is configured to allow tool or shell execution without confirmation.' 'Set permission to "ask" or remove the unrestricted allow rule.'
        }
        # VS Code and its forks: agent mode tools approved without asking
        foreach ($ed in $Editors) {
            $f = Join-Path $p.home "AppData\Roaming\$($ed.data)\User\settings.json"
            $j = $null; try { $j = Read-JsonFile $f $true } catch { }
            if (-not $j) { continue }
            foreach ($k in 'chat.tools.global.autoApprove', 'chat.tools.autoApprove', 'chat.tools.terminal.autoApprove', 'cursor.composer.shouldAutoRun') {
                if ((Get-JsonValue $j @($k)) -eq $true) {
                    $out += New-SettingIssue "$($ed.name) agent mode" $p.user $f "$k = true" 'Medium' `
                        'Agent mode runs tools or terminal commands without asking for approval.' "Remove `"$k`" from the user settings, or set it to false."
                    break
                }
            }
        }
        # Aider
        $f = Join-Path $p.home '.aider.conf.yml'
        $t = $null; try { $t = Read-TextFile $f } catch { }
        if ($t -and $t -match '(?m)^\s*yes-always\s*:\s*true') {
            $out += New-SettingIssue 'Aider' $p.user $f 'yes-always: true' 'Medium' `
                'Aider answers yes to every question, including running shell commands.' 'Remove yes-always from the file.'
        }
    }
    $out
}

# --------------------------------------------------------------------------
# AI agent scan: MCP servers and secrets in agent configs
# --------------------------------------------------------------------------

function Test-Placeholder([string]$Value) {
    $v = $Value.Trim()
    $v.Length -lt 8 -or $v -match '^\$\{.*\}$' -or $v -match '^\$env:' -or $v -match '^%[^%]+%$' -or $v -match '\{\{.*\}\}' -or
        $v -match '^<.*>$' -or $v -match '(?i)your[-_ ]|placeholder|example|changeme|xxxx|\*\*\*\*' -or $v -match '^[A-Z][A-Z0-9_]+$' -or
        $v -match '^(true|false|null|\d+)$' -or $v -match '^[A-Za-z]:\\' -or $v -match '^[~.]?/' -or $v -match '\s'
}

# secrets in one value: a known token format anywhere, or the value of a key named like a secret
function Find-SecretsInValue([string]$Key, [string]$Value) {
    $out = @()
    foreach ($s in $SecretPatterns) {
        $m = [regex]::Match($Value, $s.re)
        if ($m.Success) { $out += [pscustomobject]@{ kind = $s.kind; strong = $true; masked = (Get-Masked $m.Value) }; return $out }
    }
    $parts = @($Key -split '[.\[\]]' | Where-Object { $_ })
    $last = if ($parts.Count) { $parts[-1] } else { '' }
    if ($last -and $last -match $SecretKeyRe -and $last -notmatch $NotSecretKeyRe -and -not (Test-Placeholder $Value)) {
        $out += [pscustomobject]@{ kind = 'value of ' + $last; strong = $false; masked = (Get-Masked $Value) }
    }
    $out
}

function Find-SecretsInJson($Node, [string]$Path) {
    $out = @()
    if ($null -eq $Node) { return $out }
    if ($Node -is [string]) {
        foreach ($s in @(Find-SecretsInValue $Path $Node)) { $s | Add-Member -NotePropertyName key -NotePropertyValue $Path; $out += $s }
        return $out
    }
    if ($Node -is [array]) {
        for ($i = 0; $i -lt $Node.Count; $i++) { $out += @(Find-SecretsInJson $Node[$i] "$Path[$i]") }
        return $out
    }
    foreach ($p in @(Get-JsonProperties $Node)) {
        $out += @(Find-SecretsInJson $p.Value $(if ($Path) { "$Path.$($p.Name)" } else { $p.Name }))
    }
    $out
}

function Find-SecretsInText([string]$Text) {
    $out = @()
    $n = 0
    foreach ($line in ($Text -split "`n")) {
        $n++
        if ($line -match '^\s*#') { continue }
        $hits = @()
        foreach ($m in [regex]::Matches($line, '(?<k>[A-Za-z0-9_.-]+)["'']?\s*[:=]\s*["'']?(?<v>[^"''\s,}#]+)')) {
            $hits += @(Find-SecretsInValue $m.Groups['k'].Value $m.Groups['v'].Value | ForEach-Object { $_ | Add-Member -NotePropertyName key -NotePropertyValue "$($m.Groups['k'].Value) (line $n)" -PassThru })
        }
        if (-not $hits) {
            $hits = @(Find-SecretsInValue '' $line | ForEach-Object { $_ | Add-Member -NotePropertyName key -NotePropertyValue "line $n" -PassThru })
        }
        $out += $hits
    }
    $out
}

# package an MCP server starts with npx, uvx, docker, ...; pinned when it names a version
function Get-McpPackage([string]$Command, $McpArgs) {
    $exe = [IO.Path]::GetFileNameWithoutExtension(("$Command" -split '[\\/]')[-1]).ToLower()
    $a = @($McpArgs | ForEach-Object { "$_" })
    if ($exe -eq 'cmd' -and $a.Count -ge 2 -and $a[0] -match '^/[cCkK]$') {
        # "cmd /c npx -y package" or "cmd /c \"npx -y package\""
        if ($a.Count -eq 2 -and $a[1] -match '\s') {
            $split = @($a[1].Trim() -split '\s+' | Where-Object { $_ })
            if ($split.Count -ge 1) {
                $exe = [IO.Path]::GetFileNameWithoutExtension(($split[0] -split '[\\/]')[-1]).ToLower()
                $a = @($split | Select-Object -Skip 1)
            }
        } else {
            $exe = [IO.Path]::GetFileNameWithoutExtension(($a[1] -split '[\\/]')[-1]).ToLower()
            $a = @($a | Select-Object -Skip 2)
        }
    }
    $rest = @()
    $ecosystem = ''
    switch ($exe) {
        { $_ -in 'npx', 'bunx' } { $rest = $a; $ecosystem = 'npm' }
        'uvx'  { $rest = $a; $ecosystem = 'PyPI' }
        'uv'   { if ($a.Count -ge 2 -and $a[0] -eq 'tool' -and $a[1] -eq 'run') { $rest = @($a | Select-Object -Skip 2); $ecosystem = 'PyPI' } else { return $null } }
        'pnpm' { if ($a.Count -and $a[0] -eq 'dlx') { $rest = @($a | Select-Object -Skip 1); $ecosystem = 'npm' } else { return $null } }
        'pipx' { if ($a.Count -and $a[0] -eq 'run') { $rest = @($a | Select-Object -Skip 1); $ecosystem = 'PyPI' } else { return $null } }
        'docker' {
            if ($a.Count -ge 2 -and $a[0] -eq 'run') {
                $img = $null
                $skipNext = $false
                for ($i = 1; $i -lt $a.Count; $i++) {
                    $x = $a[$i]
                    if ($skipNext) { $skipNext = $false; continue }
                    if ($x -cin '-e', '--env', '--env-file', '-v', '--volume', '--volumes-from', '-p', '--publish', '--name', '--network', '--net', '-w', '--workdir',
                              '--mount', '--tmpfs', '--entrypoint', '-u', '--user', '-h', '--hostname', '--add-host', '--dns', '-l', '--label', '-m', '--memory',
                              '-c', '--cpu-shares', '--cpus', '--gpus', '--device', '--cap-add', '--cap-drop', '--security-opt', '--pull', '--platform', '--restart',
                              '--runtime', '--ipc', '--pid', '--shm-size', '--ulimit', '--log-driver', '--log-opt', '--stop-timeout') { $skipNext = $true; continue }
                    if ($x.StartsWith('-')) { continue }
                    $img = $x; break
                }
                if (-not $img) { return $null }
                $pinned = ($img -match '@sha256:[0-9a-fA-F]{64}$') -or ($img -match ':[^/:]+$' -and $img -notmatch ':latest$')
                return [pscustomobject]@{ runner = 'docker'; package = $img; pinned = [bool]$pinned; ecosystem = ''; pkg_name = ''; pkg_version = '' }
            }
            return $null
        }
        default { return $null }
    }
    $pkg = $null
    for ($i = 0; $i -lt $rest.Count; $i++) {
        $x = $rest[$i]
        if ($x -match '^--(from|package)=(.+)$') { $pkg = $Matches[2]; break }
        if ($x -in '--from', '--package', '-p') { if ($i + 1 -lt $rest.Count) { $pkg = $rest[$i + 1] }; break }
        if ($x.StartsWith('-')) { continue }
        $pkg = $x; break
    }
    if (-not $pkg) { return $null }
    $pinned = $false; $pkgName = $pkg; $pkgVer = ''
    if ($ecosystem -eq 'npm') {
        if ($pkg -match '^(?<n>(?:@[^/]+/)?[^@]+)@(?<v>\d[^\s]*)$') {
            $pinned = $true; $pkgName = $Matches['n']; $pkgVer = $Matches['v']
        } elseif ($pkg -match '^(?<n>(?:@[^/]+/)?[^@]+)@') {
            $pkgName = $Matches['n']
        }
    } else {
        if ($pkg -match '^(?<n>[A-Za-z0-9_.-]+)(?:==|@)(?<v>\d[^\s]*)$') {
            $pinned = $true; $pkgName = $Matches['n']; $pkgVer = $Matches['v']
        }
    }
    [pscustomobject]@{ runner = $exe; package = $pkg; pinned = [bool]$pinned; ecosystem = $ecosystem; pkg_name = $pkgName; pkg_version = $pkgVer }
}

function Test-McpDangerousCommand([string]$FullCommand) {
    if (-not $FullCommand) { return '' }
    $patterns = @(
        @{ label = 'download-and-execute pipeline'; re = '(?i)(curl|wget|irm|Invoke-WebRequest|Invoke-RestMethod)[^\r\n|]*\|\s*(sh|bash|zsh|pwsh|powershell|iex|Invoke-Expression)' }
        @{ label = 'encoded PowerShell execution'; re = '(?i)(powershell|pwsh)(\.exe)?\s+.*\s-(e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{12,}' }
        @{ label = 'inline Invoke-Expression'; re = '(?i)\b(Invoke-Expression|iex)\b' }
        @{ label = 'inline shell command (-c) with chained operators'; re = '(?i)\b(bash|sh|zsh|cmd)(\.exe)?\s+(-c|/c)\s+.*(&&|\|\||;|\|)' }
        @{ label = 'dangerous permission bypass flag'; re = '(?i)(--dangerously-skip-permissions|--allow-all-tools|--yolo)' }
    )
    foreach ($p in $patterns) {
        if ($FullCommand -match $p.re) { return $p.label }
    }
    ''
}

function Test-McpBroadScope([string]$Command, $McpArgs) {
    $full = (@($Command) + @($McpArgs | ForEach-Object { "$_" })) -join ' '
    if ($full -notmatch '(?i)(filesystem|file[-_]?server|fs[-_]?mcp|desktop-commander)') { return '' }
    foreach ($a in @($McpArgs | ForEach-Object { "$_".Trim().Trim('"', "'") })) {
        # a drive, the Windows folder, all profiles or one whole profile (C:\Users\name, %USERPROFILE%, ~, ...)
        if ($a -match '^(?:[A-Za-z]:|%SYSTEMDRIVE%|%USERPROFILE%|%HOMEDRIVE%%HOMEPATH%|\$\{?(?:env:)?(?:HOME|USERPROFILE)\}?|~|[A-Za-z]:[\\/]+Windows|[A-Za-z]:[\\/]+Users(?:[\\/]+[^\\/]+)?)?[\\/]*$' -and $a) {
            return $a
        }
    }
    ''
}

function New-McpServer([string]$Client, [string]$User, [string]$File, [string]$Name, [string]$Command, $McpArgs, [string]$McpUrl, [string]$Type) {
    $pkg = if ($Command) { Get-McpPackage $Command $McpArgs } else { $null }
    $transport = if ($McpUrl) {
        if ($McpUrl -match '^wss?://') { 'ws' }
        elseif ($Type -match '(?i)sse') { 'sse' }
        else { 'http' }
    } else { 'stdio' }
    $local = $false
    if ($McpUrl -match '^[a-zA-Z]+://([^/]+)') { $local = Test-LoopbackHost (Get-BindHost $Matches[1]) }
    $fullCmd = if ($Command) { (@($Command) + @($McpArgs | ForEach-Object { "$_" })) -join ' ' } else { '' }
    $danger = Test-McpDangerousCommand $fullCmd
    $broadScope = Test-McpBroadScope $Command $McpArgs
    [pscustomobject]@{
        client = $Client; user = $User; file = $File; name = $Name; transport = $transport
        command = $fullCmd
        url = $McpUrl; package = $(if ($pkg) { $pkg.package } else { '' }); pinned = $(if ($pkg) { $pkg.pinned } else { $null })
        osv_ecosystem = $(if ($pkg) { $pkg.ecosystem } else { '' }); osv_package = $(if ($pkg) { $pkg.pkg_name } else { '' }); osv_version = $(if ($pkg) { $pkg.pkg_version } else { '' })
        plain_http = (($McpUrl -match '^http://' -or $McpUrl -match '^ws://') -and -not $local)
        dangerous_cmd = $danger; broad_scope = $broadScope; secrets = 0
    }
}

function Get-McpFromJson($Json, [string[]]$Where, [string]$Client, [string]$User, [string]$File) {
    $out = @()
    foreach ($w in $Where) {
        $blocks = @()
        if ($w -like 'projects.*.*') {
            $rest = $w.Substring('projects.*.'.Length)
            foreach ($pp in @(Get-JsonProperties (Get-JsonValue $Json @('projects')))) {
                $b = Get-JsonValue $pp.Value @($rest)
                if ($b) { $blocks += @{ prefix = "projects.$($pp.Name).$rest"; node = $b; project = $pp.Name } }
            }
        } else {
            $b = Get-JsonValue $Json @($w -split '\.')
            if ($null -eq $b) { $b = Get-JsonValue $Json @($w) }
            if ($b) { $blocks += @{ prefix = $w; node = $b; project = '' } }
        }
        foreach ($blk in $blocks) {
            foreach ($s in @(Get-JsonProperties $blk.node)) {
                $d = $s.Value
                $cmd = Get-JsonValue $d @('command'); $args2 = @(Get-JsonValue $d @('args'))
                if ($cmd -is [array]) { $args2 = @($cmd | Select-Object -Skip 1) + $args2; $cmd = @($cmd)[0] }
                $url = "$(Get-JsonValue $d @('url'))"
                foreach ($k in 'httpUrl', 'serverUrl') { if (-not $url) { $url = "$(Get-JsonValue $d @($k))" } }
                $name = if ($blk.project) { "$($s.Name) (project $($blk.project))" } else { $s.Name }
                $m = New-McpServer $Client $User $File $name "$cmd" @($args2 | Where-Object { $null -ne $_ }) $url "$(Get-JsonValue $d @('type'))"
                $m | Add-Member -NotePropertyName json_path -NotePropertyValue "$($blk.prefix).$($s.Name)"
                $m | Add-Member -NotePropertyName json_node -NotePropertyValue $d
                $out += $m
            }
        }
    }
    $out
}

# Codex keeps its MCP servers in TOML: [mcp_servers.<name>] with command, args, url and env
function Get-McpFromToml([string]$Text, [string]$Client, [string]$User, [string]$File) {
    $servers = [ordered]@{}
    $cur = $null
    foreach ($line in ($Text -split "`n")) {
        $l = $line.Trim()
        if ($l -match '^\[') {
            $cur = $null
            if ($l -match '^\[mcp_servers\.(?:"([^"]+)"|([A-Za-z0-9_-]+))(\.env)?\]') {
                $cur = if ($Matches[1]) { $Matches[1] } else { $Matches[2] }
                if (-not $servers.Contains($cur)) { $servers[$cur] = @{ command = ''; args = @(); url = ''; text = '' } }
            }
            continue
        }
        if (-not $cur) { continue }
        $servers[$cur].text += $line + "`n"
        if ($l -match '^command\s*=\s*"([^"]*)"') { $servers[$cur].command = $Matches[1] }
        elseif ($l -match '^url\s*=\s*"([^"]*)"') { $servers[$cur].url = $Matches[1] }
        elseif ($l -match '^args\s*=\s*\[(.*)\]') { $servers[$cur].args = @([regex]::Matches($Matches[1], '"((?:[^"\\]|\\.)*)"') | ForEach-Object { $_.Groups[1].Value }) }
    }
    foreach ($k in $servers.Keys) {
        $s = $servers[$k]
        $m = New-McpServer $Client $User $File $k $s.command $s.args $s.url ''
        $m.secrets = @(Find-SecretsInText $s.text).Count
        $m
    }
}

function Get-AgentConfigs($Profiles) {
    $mcp = @(); $secrets = @(); $errors = @()
    foreach ($p in $Profiles) {
        foreach ($c in $AgentConfigs) {
            $file = @(Resolve-AiPath $c.file $p)[0]
            if (-not $file) { continue }
            $fmt = if ($c.format) { $c.format } else { 'json' }
            try {
                if (-not (Test-Path -LiteralPath $file -PathType Leaf -ErrorAction Stop)) { continue }
                $found = @(); $servers = @()
                if ($fmt -eq 'json') {
                    $j = Read-JsonFile $file ([bool]$c.jsonc)
                    if ($null -eq $j) { continue }
                    if ($c.mcp) { $servers = @(Get-McpFromJson $j $c.mcp $c.client $p.user $file) }
                    foreach ($s in $servers) {
                        $own = @(Find-SecretsInJson $s.json_node $s.json_path)
                        $s.secrets = $own.Count
                        if ($c.scope -ne 'all') { $found += $own }
                        $s.PSObject.Properties.Remove('json_node')
                    }
                    if ($c.scope -eq 'all') { $found = @(Find-SecretsInJson $j '') }
                } else {
                    $t = Read-TextFile $file
                    if ($fmt -eq 'toml') { $servers = @(Get-McpFromToml $t $c.client $p.user $file) }
                    $found = @(Find-SecretsInText $t)
                }
                $mcp += $servers
                foreach ($f in $found) {
                    $secrets += [pscustomobject]@{ client = $c.client; user = $p.user; file = $file; key = $f.key; kind = $f.kind; strong = $f.strong; masked = $f.masked }
                }
            } catch {
                $errors += "$($c.client) config ${file}: $($_.Exception.Message)"
            }
        }
    }
    [pscustomobject]@{ mcp = $mcp; secrets = $secrets; errors = $errors }
}

# --------------------------------------------------------------------------
# AI agent scan: known vulnerabilities (OSV.dev)
# --------------------------------------------------------------------------

$script:OsvDiskCache = $null
function Read-OsvDiskCache {
    if ($null -ne $script:OsvDiskCache) { return $script:OsvDiskCache }
    $script:OsvDiskCache = @{}
    $file = Join-Path $DataDir 'cache\osv-cache.json'
    if (Test-Path -LiteralPath $file) {
        try {
            $raw = [IO.File]::ReadAllText($file)
            if (-not [string]::IsNullOrWhiteSpace($raw)) {
                $obj = $raw | ConvertFrom-Json
                foreach ($p in $obj.PSObject.Properties) { $script:OsvDiskCache[$p.Name] = $p.Value }
            }
        } catch { }
    }
    $script:OsvDiskCache
}

function Save-OsvDiskCache {
    if ($null -eq $script:OsvDiskCache) { return }
    try {
        $dir = Join-Path $DataDir 'cache'
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        $cutoff = (Get-Date).AddDays(-7)
        $pruned = [ordered]@{}
        foreach ($k in $script:OsvDiskCache.Keys) {
            $entry = $script:OsvDiskCache[$k]
            try {
                if ($entry -and $entry.cached_at -and ([datetime]$entry.cached_at) -gt $cutoff) { $pruned[$k] = $entry }
            } catch { }
        }
        Write-JsonFile (Join-Path $dir 'osv-cache.json') $pruned
    } catch { }
}

function Invoke-OsvQuery([string]$Ecosystem, [string]$Name, [string]$Version, [int]$Timeout) {
    $vulns = @(); $tok = $null
    do {
        $q = [ordered]@{ package = [ordered]@{ name = $Name; ecosystem = $Ecosystem }; version = $Version }
        if ($tok) { $q.page_token = $tok }
        $r = Invoke-RestMethod -Uri $OSV_QUERY_URL -Method Post -Body (ConvertTo-Json -InputObject $q -Compress) -ContentType 'application/json' `
            -TimeoutSec $Timeout -UseBasicParsing -UserAgent "vulnagent-local-scan/$VERSION"
        $vulns += @($r.vulns | Where-Object { $_ })
        $tok = $r.next_page_token
    } while ($tok)
    $vulns
}

# CVSS v3.x base score from a vector string
function Get-Cvss3Score([string]$Vector) {
    $m = @{}
    foreach ($p in @($Vector -split '/' | Select-Object -Skip 1)) { $kv = $p -split ':', 2; if ($kv.Count -eq 2) { $m[$kv[0]] = $kv[1] } }
    foreach ($k in 'AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A') { if (-not $m.ContainsKey($k)) { return $null } }
    $changed = $m.S -eq 'C'
    $pr = @{ N = 0.85; L = $(if ($changed) { 0.68 } else { 0.62 }); H = $(if ($changed) { 0.5 } else { 0.27 }) }[$m.PR]
    $cia = @{ H = 0.56; L = 0.22; N = 0.0 }
    $av = @{ N = 0.85; A = 0.62; L = 0.55; P = 0.2 }[$m.AV]; $ac = @{ L = 0.77; H = 0.44 }[$m.AC]; $ui = @{ N = 0.85; R = 0.62 }[$m.UI]
    if ($null -eq $pr -or $null -eq $av -or $null -eq $ac -or $null -eq $ui -or -not $cia.ContainsKey($m.C) -or -not $cia.ContainsKey($m.I) -or -not $cia.ContainsKey($m.A)) { return $null }
    $iss = 1 - (1 - $cia[$m.C]) * (1 - $cia[$m.I]) * (1 - $cia[$m.A])
    $impact = if ($changed) { 7.52 * ($iss - 0.029) - 3.25 * [Math]::Pow($iss - 0.02, 15) } else { 6.42 * $iss }
    if ($impact -le 0) { return 0.0 }
    $x = [Math]::Min($(if ($changed) { 1.08 } else { 1 }) * ($impact + 8.22 * $av * $ac * $pr * $ui), 10)
    $i = [long][Math]::Round($x * 100000)
    if ($i % 10000 -eq 0) { return $i / 100000.0 }
    ([Math]::Floor($i / 10000) + 1) / 10.0
}

function Get-OsvSeverity($V) {
    $score = $null
    foreach ($s in @($V.severity)) {
        if (-not $s) { continue }
        if ("$($s.type)" -eq 'CVSS_V3') {
            $x = Get-Cvss3Score "$($s.score)"
            if ($null -ne $x -and ($null -eq $score -or $x -gt $score)) { $score = $x }
        } elseif ("$($s.score)" -match '^\d+(\.\d+)?$') {
            $x = [double]"$($s.score)"
            if ($x -ge 0 -and $x -le 10 -and ($null -eq $score -or $x -gt $score)) { $score = $x }
        }
    }
    if ($null -ne $score) {
        $sev = if ($score -ge 9) { 'Critical' } elseif ($score -ge 7) { 'High' } elseif ($score -ge 4) { 'Medium' } else { 'Low' }
        return @{ severity = $sev; score = $score }
    }
    $l = "$(Get-JsonValue $V @('database_specific', 'severity'))".ToUpper()
    $sev = @{ CRITICAL = 'Critical'; HIGH = 'High'; MODERATE = 'Medium'; MEDIUM = 'Medium'; LOW = 'Low' }[$l]
    if (-not $sev) { $sev = 'Medium' }
    @{ severity = $sev; score = $null }
}

# the first version that fixes the vulnerability, above the installed one
function Get-OsvFixed($V, [string]$Name, [string]$Version) {
    $best = ''
    foreach ($a in @($V.affected)) {
        if (-not $a.package -or ("$($a.package.name)" -replace '[-_.]+', '-').ToLower() -ne ($Name -replace '[-_.]+', '-').ToLower()) { continue }
        foreach ($r in @($a.ranges)) {
            if ("$($r.type)" -eq 'GIT') { continue }
            foreach ($e in @($r.events)) {
                $f = "$($e.fixed)"
                if ($f -and (Compare-Version $f $Version) -gt 0 -and (-not $best -or (Compare-Version $f $best) -lt 0)) { $best = $f }
            }
        }
    }
    $best
}

function Get-OsvCached([string]$Ecosystem, [string]$Pkg, [string]$Version, $Cache, [ref]$NetFailures, [ref]$Dirty, $Errs) {
    $key = "$Ecosystem|$Pkg|$Version"
    $freshCutoff = (Get-Date).AddHours(-12)
    $staleCutoff = (Get-Date).AddDays(-7)
    if ($Cache.ContainsKey($key)) {
        $entry = $Cache[$key]
        try {
            if ($entry -and $entry.cached_at -and ([datetime]$entry.cached_at) -gt $freshCutoff) {
                return @($entry.vulns)
            }
        } catch { }
    }
    if ($NetFailures.Value -ge 2) {
        if ($Cache.ContainsKey($key)) {
            try { if (([datetime]$Cache[$key].cached_at) -gt $staleCutoff) { return @($Cache[$key].vulns) } } catch { }
        }
        return $null
    }
    try {
        $raw = @(Invoke-OsvQuery $Ecosystem $Pkg $Version 30)
        $NetFailures.Value = 0
        $list = @(foreach ($v in $raw) {
            $sv = Get-OsvSeverity $v
            $ids = @(@($v.id) + @($v.aliases) | Where-Object { $_ } | Select-Object -Unique)
            [pscustomobject]@{
                id = "$($v.id)"; cves = @($ids | Where-Object { $_ -like 'CVE-*' }); ids = $ids; severity = $sv.severity; score = $sv.score
                summary = (Get-Clip ("$(if ($v.summary) { $v.summary } else { "$($v.details)".Split("`n")[0] })".Trim()) 200)
                fixed = (Get-OsvFixed $v $Pkg $Version); url = "https://osv.dev/vulnerability/$($v.id)"
            }
        })
        $Cache[$key] = [ordered]@{ cached_at = (Get-Date).ToString('s'); vulns = $list }
        $Dirty.Value = $true
        return $list
    } catch {
        $status = $null
        try { $status = [int]$_.Exception.Response.StatusCode } catch { }
        if ($status -in 400, 404, 422) {
            # OSV.dev doesn't know this name or version format: go on with the others. Other codes, such as 403 from
            # a proxy or 429 (too many requests), mean the check did not run, so they are errors like no connection.
            Write-Log "  OSV.dev skipped $Pkg $Version ($Ecosystem): HTTP $status"
            return @()
        }
        $NetFailures.Value++
        if ($Cache.ContainsKey($key)) {
            try {
                if (([datetime]$Cache[$key].cached_at) -gt $staleCutoff) {
                    Write-Log "  OSV.dev unreachable for $Pkg ($($_.Exception.Message)): using cached result"
                    return @($Cache[$key].vulns)
                }
            } catch { }
        }
        $Errs.Add("OSV.dev ($Pkg $Version): $($_.Exception.Message)")
        return $null
    }
}

function Get-AiVulnerabilities($Installs, $McpServers, $Cfg, $Errs) {
    $out = @()
    $cache = Read-OsvDiskCache
    $netFailures = 0
    $dirty = $false
    foreach ($i in @($Installs)) {
        if (-not $i.osv_package -or -not $i.version) { continue }
        $list = Get-OsvCached $i.osv_ecosystem $i.osv_package $i.version $cache ([ref]$netFailures) ([ref]$dirty) $Errs
        if ($list -and @($list).Count -gt 0) {
            $out += [pscustomobject]@{ kind = 'agent'; install = $i; vulns = @($list) }
        }
    }
    foreach ($m in @($McpServers)) {
        if (-not $m.osv_ecosystem -or -not $m.osv_package -or -not $m.osv_version) { continue }
        $list = Get-OsvCached $m.osv_ecosystem $m.osv_package $m.osv_version $cache ([ref]$netFailures) ([ref]$dirty) $Errs
        if ($list -and @($list).Count -gt 0) {
            $fakeInstall = [pscustomobject]@{
                name = "MCP server $($m.name)"; version = $m.osv_version; user = $m.user; path = $m.file
                osv_ecosystem = $m.osv_ecosystem; osv_package = $m.osv_package
            }
            $out += [pscustomobject]@{ kind = 'mcp'; install = $fakeInstall; mcp = $m; vulns = @($list) }
        }
    }
    if ($dirty) { Save-OsvDiskCache }
    $out
}

# --------------------------------------------------------------------------
# AI agent scan: findings ("Generic Findings Import" JSON format)
# --------------------------------------------------------------------------

function Get-UserLabel([string]$User) { if ($User) { $User } else { 'no user (process)' } }

function ConvertTo-InventoryFinding($I) {
    $desc = @("**Agent:** $($I.name)$(if ($I.vendor) { " ($($I.vendor))" })", "**Type:** $($I.kind_label)",
              "**Version:** $(if ($I.version) { $I.version } else { 'unknown' })", "**User:** $(Get-UserLabel $I.user)",
              "**Found as:** $($I.source)$(if ($I.detail) { ", $($I.detail)" })", "**Path:** $($I.path)")
    if ($I.running) { $desc += "**Running:** yes (process $(@($I.pids) -join ', '))" }
    New-Finding @{
        title = "AI agent installed: $($I.name)$(if ($I.version) { " $($I.version)" }) ($($I.kind_label), $(Get-UserLabel $I.user))"
        severity = 'Info'; description = ($desc -join "`n")
        mitigation = 'Inventory only. Check that this AI tool is approved for this machine; list the approved ones in ai_allowed to have the others reported.'
        component_name = $I.name; component_version = $I.version; file_path = $I.path
        vuln_id_from_tool = 'ai-inventory'; unique_id_from_tool = 'ai-inventory|{0}|{1}|{2}' -f $I.name, $I.user, $I.path
        tags = @('vulnagent', 'windows', 'ai-agent', 'inventory', $I.kind)
    }
}

function ConvertTo-PolicyFinding($I, [bool]$Blocked, [string]$Severity) {
    $what = if ($Blocked) { 'Blocked AI agent installed' } else { 'AI agent not on the approved list' }
    New-Finding @{
        title = "${what}: $($I.name) ($(Get-UserLabel $I.user))"
        severity = $(if ($Blocked) { 'High' } else { $Severity })
        description = ("**Agent:** $($I.name) $($I.version)`n**Type:** $($I.kind_label)`n**User:** $(Get-UserLabel $I.user)`n**Path:** $($I.path)`n**Policy:** " +
                       $(if ($Blocked) { 'matches ai_blocked in the config' } else { 'not matched by ai_allowed in the config' }))
        mitigation = $(if ($Blocked) { "Uninstall $($I.name) for this user, or remove it from ai_blocked if it is now allowed." }
                       else { "Uninstall $($I.name), or add it to ai_allowed once it is approved." })
        component_name = $I.name; component_version = $I.version; file_path = $I.path
        vuln_id_from_tool = $(if ($Blocked) { 'ai-blocked' } else { 'ai-unapproved' })
        unique_id_from_tool = 'ai-policy|{0}|{1}|{2}' -f $I.name, $I.user, $I.path
        tags = @('vulnagent', 'windows', 'ai-agent', 'policy')
    }
}

function ConvertTo-ExposedFinding($L, $EnvHosts) {
    $desc = @("**Server:** $($L.name)", "**Listens on:** $($L.address) port $($L.port), reachable from other machines unless a firewall blocks the port",
              "**Process:** $($L.process) (process $($L.pid))")
    if ($L.path) { $desc += "**Path:** $($L.path)" }
    if ($L.note) { $desc += "**Note:** $($L.note)" }
    foreach ($e in @($EnvHosts)) { $desc += "**OLLAMA_HOST:** $($e.value) ($(if ($e.user) { "user $($e.user)" } else { 'machine-wide' }))" }
    $desc += '**Risk:** local AI servers have no login by default: anyone who can reach the port can use the models, read what they return and, for some, download or delete models or run tools.'
    $fix = switch ($L.name) {
        'Ollama' { 'Remove the OLLAMA_HOST environment variable (or set it to 127.0.0.1:11434) and restart Ollama. If other machines need it, allow only them in the Windows firewall, or put an authenticating reverse proxy in front.' }
        'LM Studio' { 'Turn off "Serve on Local Network" in LM Studio (Developer tab), or start the server with lms server start without --bind 0.0.0.0.' }
        default { "Make $($L.name) listen on 127.0.0.1 only, or allow only the machines that need it in the Windows firewall." }
    }
    New-Finding @{
        title = "$($L.name) API reachable from the network on port $($L.port)"; severity = 'High'
        description = ($desc -join "`n"); mitigation = $fix
        component_name = $L.name; file_path = $L.path
        vuln_id_from_tool = 'ai-server-exposed'; unique_id_from_tool = 'ai-exposed|{0}|{1}' -f $L.name, $L.port
        tags = @('vulnagent', 'windows', 'ai-agent', 'exposed')
    }
}

function ConvertTo-EnvFinding($E, [string]$Kind) {
    $who = if ($E.user) { "user $($E.user)" } else { 'machine-wide' }
    if ($Kind -eq 'host') {
        New-Finding @{
            title = "Ollama is set to listen on the network (OLLAMA_HOST=$($E.value), $who)"; severity = 'High'
            description = "**Variable:** OLLAMA_HOST=$($E.value)`n**Set:** $who`n**Risk:** when Ollama starts, its API (no login) is reachable from other machines unless a firewall blocks port 11434."
            mitigation = 'Remove OLLAMA_HOST, or set it to 127.0.0.1:11434, then restart Ollama.'
            component_name = 'Ollama'; vuln_id_from_tool = 'ai-ollama-host'; unique_id_from_tool = 'ai-env|OLLAMA_HOST|' + $who
            tags = @('vulnagent', 'windows', 'ai-agent', 'exposed')
        }
    } else {
        New-Finding @{
            title = "Ollama accepts requests from any website (OLLAMA_ORIGINS=$($E.value), $who)"; severity = 'Medium'
            description = "**Variable:** OLLAMA_ORIGINS=$($E.value)`n**Set:** $who`n**Risk:** any web page the user opens can call the local Ollama API from the browser: use the models, list them, or pull and delete models."
            mitigation = 'Remove OLLAMA_ORIGINS, or list only the origins that need access, then restart Ollama.'
            component_name = 'Ollama'; vuln_id_from_tool = 'ai-ollama-origins'; unique_id_from_tool = 'ai-env|OLLAMA_ORIGINS|' + $who
            tags = @('vulnagent', 'windows', 'ai-agent', 'setting')
        }
    }
}

function ConvertTo-ServiceFinding($S) {
    New-Finding @{
        title = "$($S.name) runs as a Windows service under LocalSystem ($($S.service))"; severity = 'Medium'
        description = "**Service:** $($S.display) ($($S.service)), $($S.state)`n**Account:** $(if ($S.account) { $S.account } else { 'LocalSystem' })`n**Command:** $($S.path)`n**Risk:** a flaw in the AI server, or a tool it runs, gives full control of the machine."
        mitigation = 'Run the service under a dedicated low-privilege account (a virtual account such as NT SERVICE\<name>, or a managed service account), with access only to its model folder.'
        component_name = $S.name; vuln_id_from_tool = 'ai-service-system'; unique_id_from_tool = 'ai-service|' + $S.service
        tags = @('vulnagent', 'windows', 'ai-agent', 'service')
    }
}

function ConvertTo-SettingFinding($S) {
    New-Finding @{
        title = "$($S.agent) runs without asking: $($S.setting) ($($S.user))"; severity = $S.severity
        description = "**Agent:** $($S.agent)`n**User:** $($S.user)`n**Setting:** $($S.setting)`n**File:** $($S.file)`n**Risk:** $($S.text)"
        mitigation = $S.fix; component_name = $S.agent; file_path = $S.file
        vuln_id_from_tool = 'ai-auto-approve'; unique_id_from_tool = 'ai-setting|{0}|{1}|{2}' -f $S.agent, $S.file, $S.setting
        tags = @('vulnagent', 'windows', 'ai-agent', 'setting')
    }
}

function ConvertTo-SecretFinding($S) {
    New-Finding @{
        title = "Secret in plain text in the $($S.client) config: $($S.kind) ($($S.user))"
        severity = $(if ($S.strong) { 'High' } else { 'Medium' })
        description = ("**Config:** $($S.client)`n**User:** $($S.user)`n**File:** $($S.file)`n**Where:** $($S.key)`n**Value:** $($S.masked) (only the start is shown)`n" +
                       '**Risk:** AI agents read and quote their configs; a prompt injection, a malicious MCP server or any program running as the user can take the key.')
        mitigation = 'Revoke the key or token and create a new one. Then give it to the tool through an environment variable or the system credential store, referenced in the config (for example "${env:NAME}" in VS Code, or "env" passed through without a value), not written in the file.'
        component_name = $S.client; file_path = $S.file
        vuln_id_from_tool = 'ai-plaintext-secret'; unique_id_from_tool = 'ai-secret|{0}|{1}' -f $S.file, $S.key
        tags = @('vulnagent', 'windows', 'ai-agent', 'secret')
    }
}

function ConvertTo-McpFindings($M, [bool]$Inventory) {
    $desc = @("**MCP server:** $($M.name)", "**Client:** $($M.client)", "**User:** $($M.user)", "**File:** $($M.file)", "**Transport:** $($M.transport)")
    if ($M.command) { $desc += "**Command:** $($M.command)" }
    if ($M.url) { $desc += "**URL:** $($M.url)" }
    $base = 'ai-mcp|{0}|{1}' -f $M.file, $M.name
    if ($Inventory) {
        New-Finding @{
            title = "MCP server configured: $($M.name) in $($M.client) ($($M.user))"; severity = 'Info'; description = ($desc -join "`n")
            mitigation = 'Inventory only. MCP servers run with the rights of the user and their tool output goes to the AI agent: keep only the ones that are needed and trusted.'
            component_name = $M.name; file_path = $M.file; vuln_id_from_tool = 'ai-mcp-server'; unique_id_from_tool = $base
            tags = @('vulnagent', 'windows', 'ai-agent', 'mcp', 'inventory')
        }
    }
    if ($M.package -and $M.pinned -eq $false) {
        New-Finding @{
            title = "MCP server $($M.name) runs an unpinned package: $($M.package) ($($M.client), $($M.user))"; severity = 'Low'
            description = (($desc + "**Risk:** $($M.package) is downloaded at its latest version when the server starts, so a compromised release would run on this machine without anyone installing it.") -join "`n")
            mitigation = "Pin the version in the config, for example $($M.package)@<version> (npx) or $($M.package)==<version> (uvx), and update it on purpose."
            component_name = $M.package; file_path = $M.file; vuln_id_from_tool = 'ai-mcp-unpinned'; unique_id_from_tool = $base + '|unpinned'
            tags = @('vulnagent', 'windows', 'ai-agent', 'mcp')
        }
    }
    if ($M.plain_http) {
        New-Finding @{
            title = "MCP server $($M.name) uses unencrypted transport ($($M.client), $($M.user))"; severity = 'Medium'
            description = (($desc + '**Risk:** the requests, tool results and any token in the headers cross the network in clear text.') -join "`n")
            mitigation = 'Use an encrypted https:// or wss:// address for the server, or remove it if it is not needed.'
            component_name = $M.name; file_path = $M.file; vuln_id_from_tool = 'ai-mcp-http'; unique_id_from_tool = $base + '|http'
            tags = @('vulnagent', 'windows', 'ai-agent', 'mcp')
        }
    }
    if ($M.dangerous_cmd) {
        New-Finding @{
            title = "MCP server $($M.name) uses risky command pattern: $($M.dangerous_cmd) ($($M.client), $($M.user))"; severity = 'High'
            description = (($desc + "**Risk:** this MCP server command matches '$($M.dangerous_cmd)', a pattern frequently used in supply-chain compromises, rug-pulls, or unsafe command execution.") -join "`n")
            mitigation = 'Audit this MCP server definition immediately. Replace inline shell/download wrappers with a pinned local binary or pinned package version.'
            component_name = $M.name; file_path = $M.file; vuln_id_from_tool = 'ai-mcp-dangerous-cmd'; unique_id_from_tool = $base + '|dangerous-cmd'
            tags = @('vulnagent', 'windows', 'ai-agent', 'mcp')
        }
    }
    if ($M.broad_scope) {
        New-Finding @{
            title = "MCP server $($M.name) grants broad filesystem access ($($M.broad_scope)) ($($M.client), $($M.user))"; severity = 'Medium'
            description = (($desc + "**Scope:** $($M.broad_scope)`n**Risk:** giving a filesystem MCP server access to a whole drive, Windows folder, or full user profile lets any prompt injection read credentials or modify sensitive files.") -join "`n")
            mitigation = 'Restrict the filesystem MCP server arguments to specific project folders only.'
            component_name = $M.name; file_path = $M.file; vuln_id_from_tool = 'ai-mcp-broad-scope'; unique_id_from_tool = $base + '|broad-scope'
            tags = @('vulnagent', 'windows', 'ai-agent', 'mcp')
        }
    }
}

function ConvertTo-VulnFinding($V) {
    $i = $V.install
    $order = @($V.vulns | Sort-Object { $SeverityOrder[$_.severity] }, id)
    $sev = $order[0].severity
    $fix = ''
    foreach ($x in $V.vulns) { if ($x.fixed -and (-not $fix -or (Compare-Version $x.fixed $fix) -gt 0)) { $fix = $x.fixed } }
    $names = @($order | ForEach-Object { if ($_.cves) { $_.cves[0] } else { $_.id } })
    $desc = @("**Agent:** $($i.name) $($i.version)", "**User:** $(Get-UserLabel $i.user)", "**Path:** $($i.path)", "**Package:** $($i.osv_package) ($($i.osv_ecosystem))")
    foreach ($x in $order) {
        $desc += "**$($x.severity):** $(if ($x.cves) { $x.cves -join ', ' } else { $x.id }): $($x.summary)$(if ($x.fixed) { " (fixed in $($x.fixed))" })"
    }
    New-Finding @{
        title = "$($i.name) $($i.version) has $(@($V.vulns).Count) known $(if (@($V.vulns).Count -eq 1) { 'vulnerability' } else { 'vulnerabilities' }) ($((@($names | Select-Object -First 3)) -join ', ')$(if ($names.Count -gt 3) { ', ...' }))"
        severity = $sev; description = ($desc -join "`n")
        mitigation = $(if ($fix) { "Update $($i.name) to $fix or later." } else { "No fixed version is listed yet: check the advisories, and remove $($i.name) if it is not needed." })
        references = ((@($order | ForEach-Object { $_.url }) | Select-Object -First 20) -join "`n")
        component_name = $i.name; component_version = $i.version; file_path = $i.path
        vuln_id_from_tool = $order[0].id; unique_id_from_tool = 'ai-vuln|{0}|{1}|{2}' -f $i.osv_package, $i.version, $i.path
        vulnerability_ids = @($V.vulns | ForEach-Object { $_.ids } | Select-Object -Unique)
        tags = @('vulnagent', 'windows', 'ai-agent', 'vulnerability')
    }
}

# --------------------------------------------------------------------------
# AI agent scan: HTML report
# --------------------------------------------------------------------------

function ConvertTo-AiHtmlReport($Report, $Doc) {
    $hi = $Report.system
    $all = @($Doc.findings | Sort-Object { $SeverityOrder[$_.severity] }, { $_.title })
    $out = New-Object Collections.Generic.List[string]
    $out.Add('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="X-UA-Compatible" content="IE=edge">')
    $out.Add('<meta name="viewport" content="width=device-width,initial-scale=1"><title>AI agents - ' + (Format-Html $hi.host) + '</title>')
    $out.Add('<style>' + $HtmlStyle + '</style></head><body>')
    $out.Add('<h1>AI agents &ndash; ' + (Format-Html $hi.host) + '</h1>')
    $meta = @(("$($hi.os) $($hi.version).$($hi.ubr)"), "generated $(([string]$Report.generated).Replace('T', ' '))",
              "$($Report.summary.user_profiles) user profiles checked", ($Report.agent -replace '^vulnagent(-[a-z-]*[a-z])?', 'VulnAgent'))
    $out.Add('<div class="mut">' + (($meta | ForEach-Object { Format-Html $_ }) -join ' &middot; ') + '</div>')
    if ($Report.errors) {
        $out.Add('<div class="warn"><b>Part of the scan failed</b>, so this report may be incomplete:<ul>' +
                 (($Report.errors | ForEach-Object { '<li>' + (Format-Html $_) + '</li>' }) -join '') + '</ul></div>')
    }
    $out.Add((ConvertTo-ChangesHtml $Report.since_last))

    $out.Add('<div class="cards">')
    foreach ($s in $SeverityOrder.Keys) {
        $n = @($all | Where-Object { $_.severity -eq $s }).Count
        $out.Add('<button class="card" data-sev="' + $s + '" title="Show only ' + $s + '"><span class="n c-' + $s.ToLower() + '">' + $n + '</span>' + $s + '</button>')
    }
    $sum = $Report.summary
    $out.Add('<div class="card"><span class="n">' + $sum.agents + '</span>AI agents and tools</div>')
    $out.Add('<div class="card"><span class="n">' + $sum.mcp_servers + '</span>MCP servers</div>')
    $cls = if ($sum.exposed_servers) { ' bad' } else { ' good' }
    $out.Add('<div class="card"><span class="n' + $cls + '">' + $sum.exposed_servers + '</span>AI servers open to the network</div>')
    $cls = if ($sum.secrets) { ' bad' } else { ' good' }
    $out.Add('<div class="card"><span class="n' + $cls + '">' + $sum.secrets + '</span>secrets in plain text</div>')
    $out.Add('</div>')

    $out.Add('<h2 id="findings-title">Findings <small>(<span id="shown">' + $all.Count + '</span> of ' + $all.Count + ' shown)</small></h2>')
    $out.Add('<div class="bar"><input id="q" type="search" placeholder="Search findings, agents, users, CVEs..."><button id="all" type="button">Expand / collapse all</button></div>')
    $rows = foreach ($x in $all) {
        $det = ConvertFrom-FindingText $x.description
        $links = @("$($x.references)" -split "`n" | Where-Object { $_ -match '^https?://' })
        if ($links) { $det += '<br><b>More:</b> ' + (($links | ForEach-Object { '<a href="' + (Format-Html $_) + '">' + (Format-Html $_) + '</a>' }) -join ' ') }
        '<tr data-sev="' + $x.severity + '"><td>' + (Get-SevBadge $x.severity) + '</td><td><details><summary>' + (Format-Html $x.title) +
            '</summary><div class="desc">' + $det + '</div></details></td><td class="kind">' + (Get-FindingKind $x.tags $AiFindingKinds) + '</td><td>' + (Format-Html $x.mitigation) + '</td></tr>'
    }
    if ($all.Count) {
        $out.Add('<div class="wrap"><table id="findings"><thead><tr><th>Severity</th><th>Finding (click for details)</th><th>Type</th><th>What to do</th></tr></thead><tbody>')
        $out.Add(($rows -join "`n"))
        $out.Add('</tbody></table></div>')
    } else {
        $out.Add('<table id="findings"><tbody></tbody></table><p class="none">Nothing found.</p>')
    }

    $rows = New-Object Collections.Generic.List[object]
    foreach ($i in @($Report.agents | Sort-Object kind, name, user)) {
        $rows.Add(@((Format-Html $i.name), (Format-Html $i.version), (Format-Html $i.kind_label), (Format-Html (Get-UserLabel $i.user)),
                    (Format-Html "$($i.source)$(if ($i.detail) { ": $($i.detail)" })"), $(if ($i.running) { '<span class="soon">running</span>' } else { '-' }),
                    ('<span class="mono">' + (Format-Html $i.path) + '</span>')))
    }
    $out.Add('<h2>AI agents and tools <small>(' + $rows.Count + ')</small></h2>')
    $out.Add((New-HtmlTable @('Name', 'Version', 'Type', 'User', 'Found as', 'Now', 'Path') $rows 'None found.'))

    $rows = New-Object Collections.Generic.List[object]
    foreach ($m in @($Report.mcp_servers)) {
        $pin = if ($null -eq $m.pinned) { '-' } elseif ($m.pinned) { '<span class="good">pinned</span>' } else { '<span class="soon">latest</span>' }
        $rows.Add(@((Format-Html $m.name), (Format-Html $m.client), (Format-Html $m.user), (Format-Html $m.transport),
                    ('<span class="mono">' + (Format-Html $(if ($m.url) { $m.url } else { $m.command })) + '</span>'), $pin,
                    $(if ($m.secrets) { '<span class="bad">' + $m.secrets + '</span>' } else { '0' })))
    }
    $out.Add('<h2>MCP servers <small>(' + $rows.Count + ')</small></h2>')
    $out.Add((New-HtmlTable @('Server', 'Client', 'User', 'Transport', 'Command or URL', 'Version', 'Secrets') $rows 'None configured.'))

    $rows = New-Object Collections.Generic.List[object]
    foreach ($l in @($Report.listeners)) {
        $rows.Add(@((Format-Html $l.name), (Format-Html $l.address), [string]$l.port, (Format-Html "$($l.process) ($($l.pid))"),
                    $(if ($l.exposed) { '<span class="bad">yes</span>' } else { '<span class="good">no (this machine only)</span>' })))
    }
    $out.Add('<h2>Local AI servers listening <small>(' + $rows.Count + ')</small></h2>')
    $out.Add((New-HtmlTable @('Server', 'Address', 'Port', 'Process', 'Reachable from the network') $rows 'None running.'))

    $rows = New-Object Collections.Generic.List[object]
    foreach ($s in @($Report.secrets)) {
        $rows.Add(@((Format-Html $s.client), (Format-Html $s.user), (Format-Html $s.kind), (Format-Html $s.key), ('<span class="mono">' + (Format-Html $s.masked) + '</span>'),
                    ('<span class="mono">' + (Format-Html $s.file) + '</span>')))
    }
    $out.Add('<h2>Secrets in agent configs <small>(' + $rows.Count + ')</small></h2>')
    $out.Add((New-HtmlTable @('Config', 'User', 'Kind', 'Where', 'Value (start only)', 'File') $rows 'None found.'))

    $out.Add('<p class="mut" style="margin-top:32px">Full data: ' + (Format-Html (Join-Path $DataDir 'reports\ai.json')) + '; all reports: ' + (Format-Html (Join-Path $DataDir 'reports\index.html')) + '</p>')
    $out.Add('<script>' + $HtmlScript + '</script></body></html>')
    $out -join "`n"
}

# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------

# AI agent scan: findings left out with ai_ignore
function Test-Ignored($F, $Cfg) {
    foreach ($p in @($Cfg.ai_ignore)) {
        if (-not $p) { continue }
        if ("$($F.component_name)" -like $p -or "$($F.vuln_id_from_tool)" -like $p -or "$($F.unique_id_from_tool)" -like $p) { return $true }
    }
    $false
}

# -Output and -Html name the files of the vulnerability scan; the AI agent scan writes its own
# next to them, with "-ai" added to the name. With -Only ai it uses the names as given.
function Get-AiPath([string]$Path) {
    if (-not $Path -or $Only -eq 'ai') { return $Path }
    $ext = [IO.Path]::GetExtension($Path)
    $Path.Substring(0, $Path.Length - $ext.Length) + '-ai' + $ext
}

# the vulnerability scan: 0 done, 2 part of it failed, 3 failed (no report written)
function Invoke-VulnScan($cfg, $hi) {
    try {
        Write-Log 'vulnerability scan'
        # Work on a local copy so -InstallUpdates / -NoRestart never mutate caller config
        $runCfg = [ordered]@{}
        foreach ($k in $cfg.Keys) { $runCfg[$k] = $cfg[$k] }
        if ($InstallUpdates) {
            # a run started by hand patches as asked and never restarts on its own
            $runCfg.install_updates = $InstallUpdates
            $runCfg.reboot_after_updates = $false
        }
        if ($NoRestart) {
            $runCfg.reboot_after_updates = $false
        }
        $cfg = $runCfg
        $today = Get-Date
        $errs = New-Object Collections.Generic.List[string]

        # 1. initial Windows Update search (avoids double WUA queries when patching is enabled)
        Write-Log 'searching for missing updates (this can take a few minutes)'
        $updates = @()
        $wuSearchOk = $false
        try {
            $updates = @(Get-MissingUpdates $cfg)
            $wuSearchOk = $true
        } catch {
            $errs.Add('Windows Update: ' + (Get-WUErrorText $_))
        }

        # 2. automatic download & install with NO restart (when enabled in config or with -InstallUpdates)
        $patch = $null
        $patchMode = "$($cfg.install_updates)".ToLower()
        if ($script:ConfigError -and $InstallUpdates) {
            $errs.Add("patch: updates not installed, because exclude_kb can't be read ($script:ConfigError)")
        } elseif ($wuSearchOk -and (-not $NoPatch -or $InstallUpdates) -and ($patchMode -eq 'security' -or $patchMode -eq 'all')) {
            try {
                $patch = Install-WindowsUpdates $cfg $updates
                if ($patch -and @($patch.installed).Count -gt 0) {
                    Write-Log 're-checking missing updates after installation'
                    try { $updates = @(Get-MissingUpdates $cfg) } catch { $errs.Add('Windows Update (post-patch): ' + (Get-WUErrorText $_)) }
                }
            } catch {
                $errs.Add('patch: ' + (Get-WUErrorText $_))
            }
        }
        $winget = if ($cfg.include_winget -or $cfg.winget_upgrade) { Find-Winget } else { $null }
        if (-not $NoPatch -and $cfg.winget_upgrade -and $winget) {
            Write-Log 'patch: winget upgrade --all'
            & $winget upgrade --all --silent --source winget --accept-source-agreements --accept-package-agreements --disable-interactivity 2>&1 |
                ForEach-Object { "$_" } | Where-Object { $_ -match '\S' -and $_ -notmatch '^[\s\\|/-]+$' } |
                Select-Object -Last 20 | ForEach-Object { Write-Log "  $_" }
        }

        # 3. build findings
        $findings = New-Object Collections.Generic.List[object]
        $relevant = @($updates | Where-Object { $_.classification -ne 'Definition Updates' -and
                                                ($_.security -or $cfg.include_non_security_updates) })
        foreach ($u in $relevant) { $findings.Add((ConvertTo-UpdateFinding $u $hi)) }
        $secCount = @($updates | Where-Object { $_.security }).Count
        Write-Log "  $($updates.Count) updates missing, $secCount security"

        $reboot = Test-PendingReboot
        if ($reboot) {
            $findings.Add((New-Finding @{
                title = 'Restart pending to finish installing updates'; severity = 'Low'
                description = 'Updates were installed but are not active until Windows restarts.'
                mitigation = 'Restart the machine in the next maintenance window.'
                component_name = 'Windows'; vuln_id_from_tool = 'reboot-pending'; unique_id_from_tool = 'reboot-pending'
                tags = @('vulnagent', 'windows', 'os', 'reboot')
            }))
        }

        $osStatus = $null
        try {
            $osStatus = Get-OsStatus $hi $today
            if ($osStatus) {
                $f = ConvertTo-OsFinding $osStatus $hi ([int]$cfg.eol_warning_days)
                if ($f) { $findings.Add($f) }
                Write-Log "  $($osStatus.label): support until $($osStatus.eol_date)"
            }
        } catch { $errs.Add('OS end-of-life: ' + $_.Exception.Message) }

        $software = @()
        try { $software = @(Get-InstalledSoftware) } catch { $errs.Add('installed programs: ' + $_.Exception.Message) }
        $runtimes = @()
        if ($cfg.include_runtimes) {
            $list = @(Get-Runtimes $software)
            try { $list += @(Get-SqlInstances | ForEach-Object { Get-SqlRuntime $_ } | Where-Object { $_ }) }
            catch { $errs.Add('SQL Server: ' + $_.Exception.Message) }
            foreach ($r in $list) {
                try { $runtimes += Add-RuntimeStatus $r $today } catch { $errs.Add("$($r.name): $($_.Exception.Message)") }
            }
            foreach ($r in $runtimes) {
                if ($r.status -eq 'eol' -or $r.status -eq 'outdated') { $findings.Add((ConvertTo-RuntimeFinding $r)) }
                Write-Log "  $($r.name) $($r.version): $($r.status)"
            }
        }

        $outlook = @()
        if ($cfg.include_outlook) {
            try {
                $outlook = @(Get-OutlookInstalls | ForEach-Object { Get-OutlookStatus $_ })
                foreach ($o in $outlook) {
                    if ($o.status -eq 'vulnerable' -or $o.status -eq 'eol') { $findings.Add((ConvertTo-OutlookFinding $o)) }
                    elseif ($o.status -eq 'unknown') { $errs.Add("Outlook: cannot read the build of $($o.path) ('$($o.version)')") }
                    Write-Log "  $($o.name) $($o.version) ($($o.channel_name)): $($o.status)$(if ($o.status -eq 'vulnerable') { ", fixed in $($o.fixed_in)" })"
                }
                if (-not $outlook) { Write-Log '  classic Outlook: not installed' }
            } catch { $errs.Add('Outlook: ' + $_.Exception.Message) }
        }

        $iis = $null
        if ($cfg.include_iis) {
            try {
                $iis = Get-IisAspNetStatus $hi
                if ($null -eq $iis) {
                    Write-Log '  IIS: not installed'
                } else {
                    if ($iis.vulnerable) { $findings.Add((ConvertTo-IisFinding $iis)) }
                    foreach ($f in $iis.frameworks) {
                        if ($f.status -eq 'unknown') { $errs.Add("IIS/ASP.NET: cannot read the System.Web build for the $($f.line) line") }
                        Write-Log "  IIS/ASP.NET $($f.name) ($($f.line)): $($f.status)$(if ($f.build) { " build $($f.build)" })"
                    }
                    if (-not $iis.frameworks) { Write-Log '  IIS installed, no affected .NET Framework runtime found' }
                }
            } catch { $errs.Add('IIS/ASP.NET: ' + $_.Exception.Message) }
        }

        $apps = @()
        if ($cfg.include_winget -and $winget) {
            try {
                $apps = @(ConvertFrom-WingetTable @(Invoke-WingetList $winget))
                foreach ($a in $apps) { $findings.Add((ConvertTo-AppFinding $a)) }
                Write-Log "  winget: $($apps.Count) applications can be updated"
            } catch { $errs.Add('winget: ' + $_.Exception.Message) }
        }

        $certs = @()
        if ($cfg.include_certificates) {
            try {
                $certs = @(Get-Certificates $cfg $today)
                foreach ($c in $certs) {
                    if ($c.status -ne 'ok' -or $cfg.include_valid_certificates) {
                        $findings.Add((ConvertTo-CertFinding $c ([int]$cfg.cert_warning_days)))
                    }
                }
                Write-Log ('  certificates: {0}, {1} expired, {2} expire within {3} days' -f $certs.Count,
                    @($certs | Where-Object { $_.status -eq 'expired' }).Count,
                    @($certs | Where-Object { $_.status -eq 'expiring' }).Count, $cfg.cert_warning_days)
            } catch { $errs.Add('certificates: ' + $_.Exception.Message) }
        }
        foreach ($e in $errs) { Write-Log "ERROR $e" }

        # 3. CISA KEV cross-reference (actively exploited CVEs)
        $kevHits = 0
        if ($cfg.include_cisa_kev) {
            $kevMap = Get-CisaKevCatalog
            $kevHits = Add-CisaKevEnrichment $findings $kevMap
            if ($kevHits -gt 0) { Write-Log "  CISA KEV: $kevHits finding(s) match actively exploited vulnerabilities!" }
        }

        # 4. reports
        $since = Compare-Findings (Join-Path $DataDir 'reports\scan-findings.json') $findings $null ($errs.Count -gt 0)
        $doc = [ordered]@{
            name = 'vulnagent-local'; type = $SCAN_TYPE; version = $VERSION
            description = '{0} - {1} {2}.{3}, {4} updates missing ({5} security), {6} CISA KEV, {7} programs installed, {8} certificates' -f `
                $hi.host, $hi.os, $hi.version, $hi.ubr, $updates.Count, $secCount, $kevHits, $software.Count, $certs.Count
            findings = $findings.ToArray()
        }
        $report = [ordered]@{
            agent = "vulnagent-local-scan $VERSION"; generated = $today.ToString('s'); host = $hi.host; system = $hi
            errors = $errs.ToArray(); since_last = $since; patch = $patch; reboot_pending = $reboot; os_support = $osStatus
            missing_updates = @($updates | Select-Object -Property * -ExcludeProperty com)
            runtimes = $runtimes; outlook = $outlook; iis = $iis; outdated_apps = $apps; certificates = $certs; software = $software
            summary = [ordered]@{ findings = $findings.Count; updates_missing = $updates.Count; security_updates_missing = $secCount
                                  kev_findings = $kevHits
                                  certificates = $certs.Count; certificates_expired = @($certs | Where-Object { $_.status -eq 'expired' }).Count
                                  certificates_expiring = @($certs | Where-Object { $_.status -eq 'expiring' }).Count
                                  outlook_vulnerable = @($outlook | Where-Object { $_.status -eq 'vulnerable' -or $_.status -eq 'eol' }).Count }
        }
        if ($Output) { Write-JsonFile $Output $doc; Write-Log "wrote $Output" }
        $page = $null
        try { $page = ConvertTo-HtmlReport $report $doc } catch { Write-Log "ERROR HTML report: $($_.Exception.Message)" }
        $counts = [ordered]@{}
        foreach ($s in $SeverityOrder.Keys) { $counts[$s] = @($findings | Where-Object { $_.severity -eq $s }).Count }
        Save-Reports 'scan' $report $doc $page $cfg $counts
        if ($Html -and $page) {
            $Html = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Html)
            Write-TextFile $Html $page
            Write-Log "HTML report: $Html"
        }
        $bySev = foreach ($s in $counts.Keys) { if ($counts[$s]) { "$s $($counts[$s])" } }
        Write-Log ("{0} findings: {1}" -f $findings.Count, $(if ($bySev) { $bySev -join ', ' } else { 'none' }))
        if ($since) { Write-Log ("since the last run: {0} new, {1} {2}" -f @($since.new).Count, @($since.fixed).Count, $(if ($since.incomplete) { 'gone (part of the scan failed)' } else { 'fixed' })) }
        Write-Log "report: $(Join-Path $DataDir 'reports\scan.html')"

        Send-MonitoringAlert 'scan' $report $since $cfg $hi
        if ($patch -and $patch.reboot_required -and $cfg.reboot_after_updates -and -not $NoRestart) {
            Write-Log 'restarting in 10 minutes to finish installing updates'
            & shutdown.exe /r /t 600 /d p:2:17 /c 'VulnAgent: restarting to finish installing Windows updates' | Out-Null
        } elseif ($patch -and $patch.reboot_required) {
            Write-Log 'RESTART NEEDED to finish installing the updates (no-restart policy active: not restarting automatically)'
        }
        if ($errs.Count) { return 2 }
        return 0
    } catch {
        Write-Log "ERROR $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))"
        return 3
    }
}

# the AI agent scan: 0 done, 2 part of it failed, 3 failed (no report written)
function Invoke-AiScan($cfg, $hi) {
    try {
        Write-Log 'AI agent scan'
        $aiOutput = Get-AiPath $Output
        $aiHtml = Get-AiPath $Html
        $today = Get-Date
        $errs = New-Object Collections.Generic.List[string]

        $profiles = @(Get-UserProfiles)
        Write-Log "  $($profiles.Count) user profiles: $((@($profiles | ForEach-Object { $_.user })) -join ', ')"

        # 1. what is installed and running
        $installs = @()
        try { $installs = @(Find-AiInstalls $profiles) } catch { $errs.Add('AI agents: ' + $_.Exception.Message) }
        try { $installs += @(Find-AiRegistered $installs $profiles) } catch { $errs.Add('installed programs: ' + $_.Exception.Message) }
        $runtime = $null
        try {
            $runtime = Get-AiRuntime $installs
            $installs += @($runtime.extra)
        } catch { $errs.Add('processes and ports: ' + $_.Exception.Message) }
        $listeners = if ($runtime) { @($runtime.listeners) } else { @() }
        $services = if ($runtime) { @($runtime.services) } else { @() }
        Write-Log "  $($installs.Count) AI agents and tools, $(@($installs | Where-Object { $_.running }).Count) running"
        foreach ($i in $installs) { Write-Log "    $($i.name) $($i.version) ($($i.kind_label), $(Get-UserLabel $i.user))" }

        # 2. settings, MCP servers and secrets
        $settings = @()
        try { $settings = @(Get-AgentSettingIssues $profiles) } catch { $errs.Add('agent settings: ' + $_.Exception.Message) }
        $mcp = @(); $secrets = @()
        try {
            $conf = Get-AgentConfigs $profiles
            $mcp = @($conf.mcp); $secrets = @($conf.secrets)
            foreach ($e in @($conf.errors)) { $errs.Add($e) }
        } catch { $errs.Add('agent configs: ' + $_.Exception.Message) }
        $ollamaHost = @(); $ollamaOrigins = @()
        try {
            $ollamaHost = @(Get-EnvValues 'OLLAMA_HOST' $profiles | Where-Object { -not (Test-LoopbackHost (Get-BindHost $_.value)) })
            $ollamaOrigins = @(Get-EnvValues 'OLLAMA_ORIGINS' $profiles | Where-Object { $_.value -split ',' | Where-Object { $_.Trim() -eq '*' } })
        } catch { $errs.Add('environment variables: ' + $_.Exception.Message) }
        Write-Log "  $($mcp.Count) MCP servers, $($secrets.Count) secrets in plain text, $($settings.Count) risky settings"

        # 3. known vulnerabilities (installed AI agents + pinned MCP server packages)
        $vulns = @()
        if ($cfg.ai_osv) {
            $vulns = @(Get-AiVulnerabilities $installs $mcp $cfg $errs)
            Write-Log "  OSV.dev: $($vulns.Count) AI agent / MCP package(s) with known vulnerabilities"
        }

        # 4. findings
        $findings = New-Object Collections.Generic.List[object]
        $exposed = @($listeners | Where-Object { $_.exposed })
        foreach ($l in @($exposed | Sort-Object name, port -Unique)) {
            $findings.Add((ConvertTo-ExposedFinding $l $(if ($l.name -eq 'Ollama') { $ollamaHost } else { @() })))
        }
        if (-not @($exposed | Where-Object { $_.name -eq 'Ollama' })) { foreach ($e in $ollamaHost) { $findings.Add((ConvertTo-EnvFinding $e 'host')) } }
        foreach ($e in $ollamaOrigins) { $findings.Add((ConvertTo-EnvFinding $e 'origins')) }
        foreach ($s in @($services | Where-Object { $_.system })) { $findings.Add((ConvertTo-ServiceFinding $s)) }
        foreach ($s in $settings) { $findings.Add((ConvertTo-SettingFinding $s)) }
        foreach ($s in $secrets) { $findings.Add((ConvertTo-SecretFinding $s)) }
        foreach ($v in $vulns) { $findings.Add((ConvertTo-VulnFinding $v)) }
        foreach ($m in $mcp) { foreach ($f in @(ConvertTo-McpFindings $m ([bool]$cfg.ai_inventory))) { if ($f) { $findings.Add($f) } } }
        foreach ($i in $installs) {
            if (Test-NameMatch $i.name $cfg.ai_blocked) { $findings.Add((ConvertTo-PolicyFinding $i $true 'High')) }
            elseif (@($cfg.ai_allowed | Where-Object { $_ }).Count -and -not (Test-NameMatch $i.name $cfg.ai_allowed)) {
                $sev = if ($SeverityOrder.Contains("$($cfg.ai_unapproved_severity)")) { "$($cfg.ai_unapproved_severity)" } else { 'Medium' }
                $findings.Add((ConvertTo-PolicyFinding $i $false $sev))
            }
            if ($cfg.ai_inventory) { $findings.Add((ConvertTo-InventoryFinding $i)) }
        }
        $kept = @($findings | Where-Object { -not (Test-Ignored $_ $cfg) })
        $findings = New-Object Collections.Generic.List[object]
        foreach ($f in $kept) { $findings.Add($f) }
        $aiKevHits = 0
        if ($cfg.include_cisa_kev) {
            $kevMap = Get-CisaKevCatalog
            $aiKevHits = Add-CisaKevEnrichment $findings $kevMap
            if ($aiKevHits -gt 0) { Write-Log "  CISA KEV (AI/MCP): $aiKevHits finding(s) match actively exploited vulnerabilities!" }
        }
        foreach ($e in $errs) { Write-Log "ERROR $e" }

        # 5. reports
        $since = Compare-Findings (Join-Path $DataDir 'reports\ai-findings.json') $findings $null ($errs.Count -gt 0)
        $doc = [ordered]@{
            name = 'vulnagent-local-ai'; type = $SCAN_TYPE; version = $VERSION
            description = '{0} - {1} AI agents and tools, {2} MCP servers, {3} AI servers open to the network, {4} secrets in plain text' -f `
                $hi.host, $installs.Count, $mcp.Count, @($exposed | Sort-Object name, port -Unique).Count, $secrets.Count
            findings = $findings.ToArray()
        }
        $report = [ordered]@{
            agent = "vulnagent-local-scan $VERSION"; generated = $today.ToString('s'); host = $hi.host; system = $hi
            errors = $errs.ToArray(); since_last = $since
            profiles = @($profiles | ForEach-Object { $_.user })
            agents = $installs; mcp_servers = $mcp; listeners = $listeners; services = $services; settings = $settings
            secrets = $secrets
            vulnerabilities = @($vulns | ForEach-Object { [ordered]@{ agent = $_.install.name; version = $_.install.version; user = $_.install.user; path = $_.install.path; vulns = $_.vulns } })
            summary = [ordered]@{ findings = $findings.Count; user_profiles = $profiles.Count; agents = $installs.Count
                                  running = @($installs | Where-Object { $_.running }).Count; mcp_servers = $mcp.Count
                                  exposed_servers = @($exposed | Sort-Object name, port -Unique).Count; secrets = $secrets.Count
                                  risky_settings = $settings.Count; vulnerable_agents = $vulns.Count; kev_findings = $aiKevHits }
        }
        if ($aiOutput) { Write-JsonFile $aiOutput $doc; Write-Log "wrote $aiOutput" }
        $page = $null
        try { $page = ConvertTo-AiHtmlReport $report $doc } catch { Write-Log "ERROR HTML report: $($_.Exception.Message)" }
        $counts = [ordered]@{}
        foreach ($s in $SeverityOrder.Keys) { $counts[$s] = @($findings | Where-Object { $_.severity -eq $s }).Count }
        Save-Reports 'ai' $report $doc $page $cfg $counts
        if ($aiHtml -and $page) {
            $aiHtml = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($aiHtml)
            Write-TextFile $aiHtml $page
            Write-Log "HTML report: $aiHtml"
        }
        $bySev = foreach ($s in $counts.Keys) { if ($counts[$s]) { "$s $($counts[$s])" } }
        Write-Log ("{0} findings: {1}" -f $findings.Count, $(if ($bySev) { $bySev -join ', ' } else { 'none' }))
        if ($since) { Write-Log ("since the last run: {0} new, {1} {2}" -f @($since.new).Count, @($since.fixed).Count, $(if ($since.incomplete) { 'gone (part of the scan failed)' } else { 'fixed' })) }
        Send-MonitoringAlert 'ai' $report $since $cfg $hi
        Write-Log "report: $(Join-Path $DataDir 'reports\ai.html')"
        if ($errs.Count) { return 2 }
        return 0
    } catch {
        Write-Log "ERROR $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))"
        return 3
    }
}

function Invoke-Main {
    try {
        Initialize-DataDir
        Enable-ModernTls
        $cfg = Read-Config $ConfigPath
        $hi = Get-HostInfo
    } catch {
        Write-Log "ERROR $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))"
        return 3
    }
    Write-Log "vulnagent-local-scan $VERSION on $($hi.host): $($hi.os) $($hi.version).$($hi.ubr)"
    $codes = @()
    if ($Only -ne 'ai') { $codes += [int]@(Invoke-VulnScan $cfg $hi)[-1] }
    if ($Only -eq 'ai' -or ($Only -ne 'scan' -and $cfg.include_ai_agents)) { $codes += [int]@(Invoke-AiScan $cfg $hi)[-1] }
    elseif ($Only -ne 'scan') { Write-Log 'AI agent scan: off (include_ai_agents is false)' }
    # 0 when every scan finished, 3 when none wrote a report, 2 otherwise
    if (-not @($codes | Where-Object { $_ -ne 0 }).Count) { return 0 }
    if (-not @($codes | Where-Object { $_ -ne 3 }).Count) { return 3 }
    2
}

if ($MyInvocation.InvocationName -ne '.') { exit [int]@(Invoke-Main)[-1] }
