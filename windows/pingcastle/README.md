# Active Directory check with PingCastle

`vulnagent-ad.ps1` runs [PingCastle](https://www.pingcastle.com) every week and sends the weak points of an Active Directory domain to DefectDojo by itself: old Kerberos passwords, dangerous delegations, inactive administrators, weak password rules and so on.

It runs on **one computer per domain**, not on every machine.

## The license, first

PingCastle belongs to Netwrix. It is not in this repository, and you download it yourself.

| You check | License |
|---|---|
| The domains of your own company, by its own IT staff or IT provider | Free: *Community Edition* |
| Other companies' domains, or you sell the check as a service | Paid: *PingCastle for Service Providers*. Listed "starting at $1,000" per assessment (December 2026). |

Sources: [the README of PingCastle](https://github.com/netwrix/pingcastle#license), [editions and prices](https://www.pingcastle.com/services/), [the download page](https://www.pingcastle.com/download/). This check repeats every week, so ask Netwrix how they count that before you offer it to customers. If your case isn't clearly one of the two, ask them too: this table is a summary, not legal advice.

## Install

You need a computer that is **in the domain** and already has the [vulnagent agent](../msi/README.md). A normal member server is best. The script takes the DefectDojo address, the key and the group from the agent, and follows when they change there.

1. Download the zip file from [Netwrix](https://netwrix.com/en/products/pingcastle/) or from [PingCastle's releases](https://github.com/netwrix/pingcastle/releases), and save it as `C:\Temp\PingCastle.zip`.

2. Open **PowerShell as administrator** and get the script:

   ```powershell
   [Net.ServicePointManager]::SecurityProtocol = 'Tls12'
   iwr https://raw.githubusercontent.com/bandprothesis-bit/linux_scanner/defectdojo/windows/pingcastle/vulnagent-ad.ps1 -UseBasicParsing -OutFile C:\Temp\vulnagent-ad.ps1
   ```

3. Install it. `-AcceptLicense` says that you have read PingCastle's license and that it covers your use:

   ```powershell
   powershell -ExecutionPolicy Bypass -File C:\Temp\vulnagent-ad.ps1 -Install -PingCastle C:\Temp\PingCastle.zip -AcceptLicense
   ```

The first check starts right away and shows its progress. Then the domain is in DefectDojo as the asset **Active Directory corp.example.com**, in the group of that computer.

For other domains, name them. The computer needs a trust to each one, and you need the permission of each owner:

```powershell
powershell -ExecutionPolicy Bypass -File C:\Temp\vulnagent-ad.ps1 -Install -PingCastle C:\Temp\PingCastle.zip -AcceptLicense -Domain corp.example.com,eu.example.com
```

For another group in DefectDojo, add `-ProductType "Site B"`. The group must exist there: `sudo ./setup.sh --organization "Site B"`.

**With a paid license**, unpack the zip file, put the license in the config file next to `PingCastle.exe` as Netwrix describes, and give the folder instead of the zip file: `-PingCastle C:\Temp\PingCastle`.

## What it does

- The task **vulnagent-ad** starts daily at 04:30 as SYSTEM, but checks a domain only when its last check is 7 days old. If DefectDojo was off, the result is kept and sent on one of the next days.
- SYSTEM signs in to the domain as the computer, an ordinary account. PingCastle only reads, and no domain administrator is involved.
- Problems that PingCastle no longer finds are closed in DefectDojo. Notes and risk acceptances stay.
- DefectDojo sets the severity from PingCastle's points: more than 15 is Critical, more than 10 High, more than 5 Medium. It raises it by one step for some, for example those about domain controllers.
- DefectDojo's text about each problem is short. The **full report with explanations and fixes** is on the computer: `C:\ProgramData\vulnagent-ad\reports\<domain>.html`.

The reports tell an attacker where to start, so only SYSTEM and Administrators can open that folder. PingCastle's full data, which can include passwords it found in group policies, is deleted after each check. Only the list of problems, the domain controllers (name, Windows version, IP addresses, open RPC interfaces) and the password policies are sent.

The installer refuses a `PingCastle.exe` without a valid signature of Netwrix, because it will run as SYSTEM.

Tell whoever watches your security alerts: PingCastle is a security tool, and Defender for Identity or another monitor may report its queries.

## Settings

`C:\ProgramData\vulnagent-ad\ad.json`:

| Setting | Default | Meaning |
|---|---|---|
| `domains` | `[]` | The domains to check. Empty: the domain of this computer. `*` is refused, because it would also check other companies' domains that a trust leads to. |
| `every_days` | `7` | Days between two checks |
| `product_type` | `""` | Group in DefectDojo. Empty: the agent's group. |
| `product_name` | `Active Directory {domain}` | Name of the asset. Change it when two customers' domains have the same name: DefectDojo allows each name only once. |
| `minimum_severity` | `Info` | Leave out what is below |
| `close_old_findings` | `true` | Close what is no longer found |
| `timeout_minutes` | `240` | Stop PingCastle after this time, per domain |

## Later

Check now, without waiting for the next date:

```powershell
powershell -ExecutionPolicy Bypass -File "C:\Program Files\vulnagent-ad\vulnagent-ad.ps1" -Now
```

See the log:

```powershell
Get-Content C:\ProgramData\vulnagent-ad\ad.log -Tail 30
```

Update PingCastle: install again with the new zip file. The settings and a license in PingCastle's config file stay. Each version of PingCastle stops working on a certain date; the log then says that it needs a newer one.

Remove it, with its reports:

```powershell
powershell -ExecutionPolicy Bypass -File "C:\Program Files\vulnagent-ad\vulnagent-ad.ps1" -Uninstall -Purge
```

## In DefectDojo

The domain is an asset like any other, so the *Machines* tile and the reports count it as a machine.

## Tests

`tests/test.ps1` installs, runs and removes everything on a throwaway Windows machine, with stand-ins for PingCastle and DefectDojo. GitHub Actions runs it (workflow *Windows AD check*).
