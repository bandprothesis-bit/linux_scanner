using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Win32;
using WixToolset.Dtf.WindowsInstaller;

namespace Vulnagent.Setup
{
    /// <summary>
    /// The installer's own steps. Windows Installer puts the scripts in place; ApplySettings then runs
    /// install.ps1 -FromMsi, which writes the config and creates the scheduled tasks. The API key travels in
    /// hidden properties and in the environment of that process: never on a command line, never in the log.
    /// </summary>
    public static class Actions
    {
        const string RegistryKey = @"SOFTWARE\vulnagent";
        const string AddedCa = "AddedCA";   // thumbprints of the authorities this installer added to Windows
        static readonly string InstallScript = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"vulnagent\install.ps1");
        static readonly string DataDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "vulnagent");

        // ---- before anything is changed -------------------------------------------------------------

        /// <summary>"Next" in the settings dialog. VA_OK is 1 when the installation may go on.</summary>
        [CustomAction]
        public static ActionResult CheckConnection(Session session)
        {
            session["VA_OK"] = "";
            try
            {
                string problem = ReadSettings(session, true);
                if (problem != null) { Show(problem, MessageBoxButtons.OK, MessageBoxIcon.Warning); return ActionResult.Success; }
                bool insecure = session["VA_INSECURE"] == "1";
                string key = session["APIKEY"] == "" ? null : session["APIKEY"];
                var trusted = session["VA_CA"] == "" ? null : new X509Certificate2(Convert.FromBase64String(session["VA_CA"]));
                var r = Server.Check(session["SERVER"], key, session["GROUP"], insecure, trusted, session.Log);
                if (r.Answer == Answer.UntrustedCertificate)
                {
                    string text = "This computer doesn't know the certificate authority of " + session["SERVER"] + " yet:\n\n" + r.Authority.Subject
                                + "\n\nSHA-256 fingerprint:\n" + Halves(Server.Fingerprint(r.Authority))
                                + "\n\nCompare it with the one that this command prints on the DefectDojo server:\n"
                                + "openssl x509 -noout -fingerprint -sha256 -in /opt/defectdojo/defectdojo-ca.crt"
                                + "\n\nAre they the same? With Yes, this computer will trust this authority from now on.";
                    if (Show(text, MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return ActionResult.Success;
                    // remembered, so that a wrong key doesn't bring this question up again
                    trusted = r.Authority;
                    session["VA_CA"] = Convert.ToBase64String(trusted.RawData);
                    r = Server.Check(session["SERVER"], key, session["GROUP"], false, trusted, session.Log);
                }
                // an authority agreed to for another address, before the address was changed
                if ((r.Answer == Answer.Ok || r.Answer == Answer.Warning) && r.Authority == null) session["VA_CA"] = "";
                if (r.Answer == Answer.Warning || r.Answer == Answer.Failed)
                {
                    if (Show(r.Message + "\n\nInstall anyway?", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                        return ActionResult.Success;
                }
                if (!string.IsNullOrEmpty(r.Group)) session["GROUP"] = r.Group;
                session["VA_OK"] = "1";
            }
            catch (Exception e)
            {
                session.Log("CheckConnection: " + e);
                Show("The connection could not be checked: " + e.Message, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            return ActionResult.Success;
        }

        /// <summary>Checks the settings, also of a silent installation, and hands them to the steps that run as SYSTEM.</summary>
        [CustomAction]
        public static ActionResult PrepareSettings(Session session)
        {
            try
            {
                string problem = ReadSettings(session, false);
                if (problem != null)
                {
                    using (var rec = new Record(1)) { rec.FormatString = "[1]"; rec[1] = problem; session.Message(InstallMessage.Error, rec); }
                    return ActionResult.Failure;
                }
                var data = new CustomActionData();
                foreach (var name in new[] { "SERVER", "GROUP", "APIKEY", "SCANTIME", "NOHARDENING", "NOAISCAN", "NOACTIONS", "VA_INSECURE", "VA_CA" })
                    if (session[name] != "") data[name] = session[name];
                session["ApplySettings"] = data.ToString();
                // undo everything after a failed first installation, but keep the settings of an earlier one
                bool first = !Directory.Exists(DataDir) && !File.Exists(InstallScript) && !IsConfigured();
                session["UndoSettings"] = first ? "FIRST=1" : "FIRST=0";
                return ActionResult.Success;
            }
            catch (Exception e)
            {
                session.Log("PrepareSettings: " + e);
                return ActionResult.Failure;
            }
        }

        /// <summary>Brings the properties into their final form. Returns what is wrong with them, or null.</summary>
        static string ReadSettings(Session session, bool dialog)
        {
            bool configured = IsConfigured();
            string server = session["SERVER"].Trim(), group = session["GROUP"].Trim(), key = Server.NormalizeKey(session["APIKEY"]);
            string how = dialog ? "" : "\n\nmsiexec /i vulnagent.msi /qn SERVER=10.0.0.5 GROUP=\"Windows servers\" APIKEY=...";

            if (server != "")
            {
                string url = Server.NormalizeAddress(server);
                if (url == null) return "'" + server + "' is not a valid server address. Enter the IP address or the name of the DefectDojo server, for example 10.0.0.5." + how;
                session["SERVER"] = url;
            }
            else if (dialog || !configured) return "Enter the IP address or the name of the DefectDojo server (SERVER)." + how;

            if (group != "")
            {
                if (group.Length > 255 || Regex.IsMatch(group, "[<>\"\\p{Cc}]")) return "'" + group + "' is not a valid group name." + how;
                session["GROUP"] = group;
            }
            else if (dialog || !configured) return "Enter the group that this computer belongs to (GROUP)." + how;

            if (key != "")
            {
                if (!Regex.IsMatch(key, @"^[\x21-\x7E]{20,}$")) return "This is not a complete API key (APIKEY). Print the key of the agents on the DefectDojo server with:\nsudo ./setup.sh --agent-token" + how;
                session["APIKEY"] = key;
            }
            else if (!configured) return "Enter the API key (APIKEY). Print the key of the agents on the DefectDojo server with:\nsudo ./setup.sh --agent-token" + how;
            else session["APIKEY"] = "";

            string time = session["SCANTIME"].Trim();
            if (time != "" && !Regex.IsMatch(time, @"^([01]\d|2[0-3]):[0-5]\d$")) return "SCANTIME must be a time such as 03:30, not '" + time + "'.";

            // The dialog's checkbox means yes or no. Without the dialog, an update keeps the saved choice.
            if (dialog) session["VA_INSECURE"] = session["INSECURE"] == "1" ? "1" : "0";
            else if (session["VA_INSECURE"] == "") session["VA_INSECURE"] = session["INSECURE"];

            if (session["CACERT"] != "" && session["VA_CA"] == "")
            {
                string file = Path.Combine(Path.GetDirectoryName(session["OriginalDatabase"]) ?? "", session["CACERT"].Trim());
                X509Certificate2 ca;
                try { ca = new X509Certificate2(File.ReadAllBytes(file)); }
                catch (Exception e) { return "The certificate file in CACERT can't be read: " + file + ": " + e.Message; }
                if (ca.Subject != ca.Issuer) return "CACERT must be the certificate of the certificate authority itself (defectdojo-ca.crt): " + file;
                session["VA_CA"] = Convert.ToBase64String(ca.RawData);
            }
            return null;
        }

        /// <summary>Is the agent set up already? Only administrators can read the config, so the registry counts too.</summary>
        static bool IsConfigured()
        {
            using (var k = Registry.LocalMachine.OpenSubKey(RegistryKey))
                if (k != null && !string.IsNullOrEmpty(k.GetValue("Url") as string)) return true;
            try
            {
                var c = new JavaScriptSerializer().DeserializeObject(File.ReadAllText(Path.Combine(DataDir, "defectdojo.json"))) as Dictionary<string, object>;
                object url, key;
                return c != null && c.TryGetValue("url", out url) && !string.IsNullOrEmpty(url as string)
                                 && c.TryGetValue("api_token", out key) && !string.IsNullOrEmpty(key as string);
            }
            catch (Exception) { return false; }
        }

        // ---- as SYSTEM, while installing ------------------------------------------------------------

        [CustomAction]
        public static ActionResult ApplySettings(Session session)
        {
            try
            {
                var d = session.CustomActionData;
                Func<string, string> get = n => d.ContainsKey(n) ? d[n] : "";
                if (get("VA_CA") != "" && get("VA_INSECURE") != "1") TrustAuthority(session, new X509Certificate2(Convert.FromBase64String(get("VA_CA"))));
                var args = new List<string> { "-FromMsi", "-NoRun" };
                if (get("SERVER") != "") { args.Add("-Url"); args.Add(get("SERVER")); }
                if (get("GROUP") != "") { args.Add("-ProductType"); args.Add(get("GROUP")); }
                if (get("SCANTIME") != "") { args.Add("-At"); args.Add(get("SCANTIME")); }
                if (get("VA_INSECURE") != "") args.Add(get("VA_INSECURE") == "1" ? "-Insecure" : "-CheckCertificate");
                if (get("NOHARDENING") == "1") args.Add("-NoHardening");
                if (get("NOAISCAN") == "1") args.Add("-NoAiScan");
                if (get("NOACTIONS") == "1") args.Add("-NoActions");
                string error;
                if (RunInstallScript(session, args, get("APIKEY"), out error) == 0) return ActionResult.Success;
                using (var rec = new Record(1)) { rec.FormatString = "[1]"; rec[1] = "VulnAgent could not be set up: " + error; session.Message(InstallMessage.Error, rec); }
            }
            catch (Exception e) { session.Log("ApplySettings: " + e); }
            return ActionResult.Failure;
        }

        /// <summary>After a failed first installation.</summary>
        [CustomAction]
        public static ActionResult UndoSettings(Session session)
        {
            if (session.CustomActionData.ContainsKey("FIRST") && session.CustomActionData["FIRST"] == "1") Remove(session, false);
            return ActionResult.Success;
        }

        /// <summary>Tasks, config with the API key and the authority. The scripts are removed by Windows Installer.</summary>
        [CustomAction]
        public static ActionResult RemoveSettings(Session session)
        {
            Remove(session, session.CustomActionData.ContainsKey("PURGE") && session.CustomActionData["PURGE"] == "1");
            return ActionResult.Success;
        }

        static void Remove(Session session, bool purge)
        {
            try
            {
                UntrustAuthorities(session);
                var args = new List<string> { "-FromMsi", "-Uninstall" };
                if (purge) args.Add("-Purge");
                string error;
                RunInstallScript(session, args, "", out error);
            }
            catch (Exception e) { session.Log("removing the settings: " + e); }   // never block an uninstall
        }

        /// <summary>Runs the nightly tasks once now, in the background, after everything else succeeded.</summary>
        [CustomAction]
        public static ActionResult StartFirstScan(Session session)
        {
            foreach (var task in new[] { "vulnagent", "vulnagent-hardening" })
                try
                {
                    string output, error;
                    int rc = Run(Path.Combine(Environment.SystemDirectory, "schtasks.exe"), new[] { "/Run", "/TN", task }, "", out output, out error);
                    session.Log("start " + task + ": exit " + rc + " " + error.Trim());
                }
                catch (Exception e) { session.Log("start " + task + ": " + e.Message); }
            return ActionResult.Success;
        }

        static void TrustAuthority(Session session, X509Certificate2 ca)
        {
            var store = new X509Store(StoreName.Root, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadWrite);
            try
            {
                if (store.Certificates.Find(X509FindType.FindByThumbprint, ca.Thumbprint, false).Count > 0) { session.Log("already trusted: " + ca.Subject); return; }
                store.Add(ca);
                session.Log("now trusted: " + ca.Subject + " " + ca.Thumbprint);
            }
            finally { store.Close(); }
            using (var k = Registry.LocalMachine.CreateSubKey(RegistryKey))
                k.SetValue(AddedCa, ((k.GetValue(AddedCa) as string ?? "") + " " + ca.Thumbprint).Trim());
        }

        /// <summary>Only the ones this installer added.</summary>
        static void UntrustAuthorities(Session session)
        {
            string added;
            using (var k = Registry.LocalMachine.OpenSubKey(RegistryKey)) added = k == null ? "" : k.GetValue(AddedCa) as string ?? "";
            if (added == "") return;
            var store = new X509Store(StoreName.Root, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadWrite);
            try
            {
                foreach (var t in added.Split(' '))
                    foreach (var c in store.Certificates.Find(X509FindType.FindByThumbprint, t, false)) { store.Remove(c); session.Log("no longer trusted: " + c.Subject); }
            }
            finally { store.Close(); }
        }

        // ---- helpers --------------------------------------------------------------------------------

        static int RunInstallScript(Session session, List<string> args, string key, out string error)
        {
            var all = new List<string> { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", InstallScript };
            all.AddRange(args);
            string output;
            int rc = Run(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"), all, key, out output, out error);
            foreach (var line in (output + "\n" + error).Split('\n')) if (line.Trim() != "") session.Log("  " + line.TrimEnd());
            session.Log("install.ps1: exit " + rc);
            // the message only, without PowerShell's "At C:\...\install.ps1:123 char:5" lines
            error = Regex.Split(error, @"(?m)^At |^\s*\+ ")[0].Replace("\r", "").Replace("\n", " ").Trim();
            if (error == "") error = "install.ps1 ended with code " + rc;
            return rc;
        }

        static int Run(string exe, IEnumerable<string> args, string key, out string output, out string error)
        {
            var psi = new ProcessStartInfo(exe, string.Join(" ", args.Select(Quote)))
            {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
                WorkingDirectory = Environment.SystemDirectory
            };
            if (key != "") psi.EnvironmentVariables["DD_API_TOKEN"] = key;
            var err = new StringBuilder();
            using (var p = new Process { StartInfo = psi })
            {
                p.ErrorDataReceived += (s, e) => { if (e.Data != null) err.AppendLine(e.Data); };
                p.Start();
                p.StandardInput.Close();
                p.BeginErrorReadLine();
                output = p.StandardOutput.ReadToEnd();
                p.WaitForExit();
                error = err.ToString();
                return p.ExitCode;
            }
        }

        /// <summary>One argument, quoted the way Windows programs split their command line.</summary>
        public static string Quote(string arg)
        {
            if (arg != "" && !Regex.IsMatch(arg, @"[\s""]")) return arg;
            return "\"" + Regex.Replace(Regex.Replace(arg, @"(\\*)""", "$1$1\\\""), @"(\\+)$", "$1$1") + "\"";
        }

        static string Halves(string fingerprint) { return fingerprint.Substring(0, 48) + "\n" + fingerprint.Substring(48); }

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        static extern IntPtr FindWindow(string className, string title);

        class Owner : IWin32Window { public IntPtr Handle { get; set; } }

        static DialogResult Show(string text, MessageBoxButtons buttons, MessageBoxIcon icon, MessageBoxDefaultButton button = MessageBoxDefaultButton.Button1)
        {
            // in front of the installer's own window
            return MessageBox.Show(new Owner { Handle = FindWindow("MsiDialogCloseClass", null) }, text, "VulnAgent", buttons, icon, button);
        }
    }
}
