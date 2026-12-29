# veltrix.msi

**Download: [veltrix.msi](https://github.com/bandprothesis-bit/linux_scanner/releases/latest/download/veltrix.msi)**, always the latest version. No GitHub account is needed.

The installer was called `vulnagent.msi` before version 1.3.0, and that link still gives the latest version. Over an older agent it works as an [update](#update-change-uninstall): *Installed apps* then shows **Veltrix** instead of *vulnagent*. The folders, the scheduled tasks and the user of the API key keep the name `vulnagent`.

The [Windows agent](../README.md) as one installer package. It asks for three things: the **DefectDojo server**, the **group** and the **API key**. It installs the same scripts and nightly tasks as `install.ps1`, and appears in *Installed apps* with a normal uninstall.

It needs 64-bit Windows 10 or 11, or Windows Server 2012 or later, with Windows PowerShell 5.1. On Server 2012 and 2012 R2, install WMF 5.1 first; the installer stops and says so if it is missing.

## Install on one computer

Double-click `veltrix.msi`, or run `msiexec /i veltrix.msi`, and fill in:

| Field | What to enter |
|---|---|
| Server IP address or name | The IP address is enough: `10.0.0.5` becomes `https://10.0.0.5:8443`. For another port or plain HTTP, enter the full address, such as `http://10.0.0.5:8080`. |
| Group | The DefectDojo group (organization) for this computer, for example `Windows servers`. To make a new one, run `sudo ./setup.sh --organization "Site B"` on the DefectDojo server first. |
| API key | The key of the user `vulnagent`: `sudo ./setup.sh --agent-token` on the DefectDojo server. |

**Next** checks all three with the server and says what is wrong: an address that doesn't answer, a key that isn't accepted, an administrator's key, or a group the key can't report to. You can still go on, for example when the server is switched off.

**The certificate.** If the server uses the certificate that `setup.sh` made, the installer shows the fingerprint of its authority and asks if you trust it. Compare it with the one on the DefectDojo server:

```bash
openssl x509 -noout -fingerprint -sha256 -in /opt/defectdojo/defectdojo-ca.crt
```

With **Yes** the computer trusts that authority from now on, and you don't have to copy a certificate file. The API key is sent only after that. The checkbox *Don't check the server's certificate* skips all of this. Anyone between the computer and the server can then read the API key, so use it only for a test. The agent then also refuses to install updates or to restart when DefectDojo asks for it.

The first scan starts in the background when the installer finishes. The computer appears in DefectDojo after 5 to 15 minutes.

## Install on many computers

Without the dialog, give the values on the command line (as administrator, or as SYSTEM from Intune or SCCM):

```powershell
msiexec /i veltrix.msi /qn SERVER=10.0.0.5 GROUP="Windows servers" APIKEY=<your-api-key> CACERT=defectdojo-ca.crt /l*v C:\Windows\Temp\veltrix-msi.log
```

| Property | Meaning |
|---|---|
| `SERVER`, `GROUP`, `APIKEY` | As in the dialog. Required the first time. |
| `CACERT` | The certificate of the server's authority, to trust it. A path, or a file next to the MSI. Not needed when Group Policy distributes it already. |
| `INSECURE=1` | Don't check the certificate. `INSECURE=0` checks it again. |
| `SCANTIME=22:00` | Time of the daily run (03:30). |
| `NOHARDENING=1` | No hardening check. It stays off in later updates; to get it back, uninstall and install again. |
| `NOAISCAN=1` | No AI agent scan. |
| `NOACTIONS=1` | Take no [actions from DefectDojo](../README.md#actions-from-defectdojo). It stays off in later updates. |
| `NOFIRSTSCAN=1` | Don't scan right after installing, only at night. |
| `PURGE=1` | When uninstalling: also delete the logs and reports. |

A silent installation doesn't contact the server first. It fails with code 1603 when a value is missing, and the log says which. Upload problems show in `C:\ProgramData\vulnagent\vulnagent.log`.

**Group Policy** (*Software installation*) can't pass properties: put them in a transform (`.mst`), made with Orca from the Windows SDK. Computers must be able to read the share, so the key in the transform is readable there too. Use only the key of the user `vulnagent`, which can't delete anything.

The API key isn't written to the installer's log or the registry. On a command line like the one above it can end up in the event log, if the computer records process command lines (event 4688).

## Update, change, uninstall

- **Update:** install the newer MSI over the old one. It keeps the settings, so `msiexec /i veltrix.msi /qn` is enough. If it fails, the old version stays. It also updates a computer that was set up with `install.ps1`.
- **Change the server, group or key:** open the MSI again and choose **Change**, or run it with only the new value, such as `msiexec /i veltrix.msi /qn GROUP="Site B"`.
- **Uninstall:** from *Installed apps*, or `msiexec /x veltrix.msi /qn`. It removes the scripts, the tasks, the config with the API key, and the certificate authority if the installer added it. Logs and reports stay in `C:\ProgramData\vulnagent`.

## Build it

On Windows with the .NET SDK 8 or later:

```powershell
.\build.ps1
```

The package is `out\veltrix.msi`. Its version is `$VERSION` in `vulnagent-win.ps1`. GitHub also builds it for every pull request and change that touches these files: *Actions → Windows MSI → veltrix-msi*. After a merge into `defectdojo`, the package that passed the tests becomes the download above. Raise `$VERSION` with each change to the agent: a change without a new version replaces the file of the same release.

**Signing.** Without a signature, Windows shows *Unknown publisher*, and SmartScreen, AppLocker or an antivirus may block the package. With a code signing certificate in the certificate store or on a token:

```powershell
.\build.ps1 -CertificateThumbprint <thumbprint>
```

This signs the package and the scripts inside it. It has not been tried yet with a real certificate.

## Tests

`tests\silent.ps1` and `tests\dialog.ps1` install, update, change and remove the package on a real Windows, against a stand-in for DefectDojo. GitHub runs them on Windows Server 2022 and 2025. **They change the machine they run on**, so run them only on one you can throw away.
