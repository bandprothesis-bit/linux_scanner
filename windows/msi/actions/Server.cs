using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;

namespace Vulnagent.Setup
{
    public enum Answer { Ok, Warning, UntrustedCertificate, Failed }

    /// <summary>What the DefectDojo server said about the address, the key and the group.</summary>
    public class CheckResult
    {
        public Answer Answer;
        public string Message = "";
        public string Group;                 // spelled as on the server
        public X509Certificate2 Authority;   // UntrustedCertificate: the CA the server presented. Ok, Warning: the CA it needs, if Windows doesn't trust it yet
    }

    public static class Server
    {
        /// <summary>
        /// "10.0.0.5" -> https://10.0.0.5:8443, where defectdojo/server/setup.sh puts DefectDojo. Also corrects
        /// http:// on 8443 and drops a path copied from the browser. Null when it is no address at all.
        /// </summary>
        public static string NormalizeAddress(string text)
        {
            text = (text ?? "").Trim();
            if (text.Length == 0 || Regex.IsMatch(text, @"[\s<>""']")) return null;
            var m = Regex.Match(text, @"^(?:(https?)://)?(\[[0-9a-fA-F:.]+\]|[A-Za-z0-9._-]+)(?::(\d{1,5}))?(?:[/?#].*)?$", RegexOptions.IgnoreCase);
            if (!m.Success) return null;
            string scheme = m.Groups[1].Value.ToLowerInvariant(), host = m.Groups[2].Value;
            int port = 0;
            if (m.Groups[3].Success && (!int.TryParse(m.Groups[3].Value, out port) || port < 1 || port > 65535)) return null;
            // 10.0.0.555 or 10.0.5 would only fail much later, as a name that can't be found
            IPAddress ip;
            if (Regex.IsMatch(host, @"^[0-9.]+$") && (host.Split('.').Length != 4 || !IPAddress.TryParse(host, out ip))) return null;
            if (scheme == "" && port == 0) port = 8443;
            if (scheme == "") scheme = port == 8080 || port == 80 ? "http" : "https";
            if (port == 8443) scheme = "https";
            bool standard = port == 0 || (scheme == "https" && port == 443) || (scheme == "http" && port == 80);
            return scheme + "://" + host + (standard ? "" : ":" + port);
        }

        /// <summary>Accepts what people paste: the key alone, or with "Token " in front.</summary>
        public static string NormalizeKey(string text)
        {
            return Regex.Replace((text ?? "").Trim(), @"^Token\s+", "", RegexOptions.IgnoreCase);
        }

        public static string Fingerprint(X509Certificate2 cert)
        {
            using (var sha = SHA256.Create())
                return string.Join(":", sha.ComputeHash(cert.RawData).Select(b => b.ToString("X2")));
        }

        /// <summary>
        /// Checks the address, then the key, then the group. The key is sent only once the certificate is
        /// trusted: by Windows, because it was issued by <paramref name="trusted"/>, or because
        /// <paramref name="insecure"/> says not to check it.
        /// </summary>
        public static CheckResult Check(string url, string key, string group, bool insecure, X509Certificate2 trusted, Action<string> log)
        {
            ServicePointManager.SecurityProtocol |= (SecurityProtocolType)3072;   // TLS 1.2
            var tls = new TlsState { Insecure = insecure, Trusted = trusted };
            try
            {
                if (key == null)
                {
                    // an update that keeps the saved key: this dialog can't read it, so only the address is checked
                    int code;
                    Get(url + "/api/v2/", null, tls, out code);
                    return new CheckResult { Answer = Answer.Ok, Group = group, Authority = tls.Used };
                }
                int status;
                string body = Get(url + "/api/v2/user_profile/", key, tls, out status);
                if (status == 401 || status == 403)
                    return Fail("The server does not accept this API key.\n\nPrint the key of the agents on the DefectDojo server with:\nsudo ./setup.sh --agent-token");
                var user = Field(Parse(body), "user");
                if (status != 200 || user == null)
                    return Fail(url + " answered, but not like DefectDojo (HTTP " + status + ").\n\nCheck the address and the port.");
                var warnings = new List<string>();
                if (True(user, "is_superuser") || True(user, "is_staff"))
                    warnings.Add("This API key belongs to the administrator '" + Text(user, "username") + "'. It is saved on every computer, and whoever gets hold of it can change or delete everything in DefectDojo.\n\n"
                               + "Use the key of the user vulnagent instead. Print it on the DefectDojo server with:\nsudo ./setup.sh --agent-token");
                group = CheckGroup(url, key, group, tls, warnings, log);
                return new CheckResult { Answer = warnings.Count > 0 ? Answer.Warning : Answer.Ok, Message = string.Join("\n\n", warnings), Group = group, Authority = tls.Used };
            }
            catch (WebException e)
            {
                log("connection check: " + e.Status + ": " + e.Message);
                if (tls.Untrusted != null) return new CheckResult { Answer = Answer.UntrustedCertificate, Authority = tls.Untrusted };
                return Fail(tls.Problem ?? Explain(url, e));
            }
        }

        static string CheckGroup(string url, string key, string group, TlsState tls, List<string> warnings, Action<string> log)
        {
            int status;
            string body = Get(url + "/api/v2/product_types/?limit=500", key, tls, out status);
            var results = Field(Parse(body), "results") as System.Collections.IEnumerable;
            if (status != 200 || results == null) { log("cannot list the groups (HTTP " + status + ")"); return group; }
            var names = results.Cast<object>().Select(o => Text(o, "name")).Where(n => n != null).ToList();
            if (names.Contains(group)) return group;
            // DefectDojo's names are case sensitive: "windows servers" would not be the group "Windows servers"
            var same = names.Where(n => string.Equals(n.Trim(), group, StringComparison.OrdinalIgnoreCase)).ToList();
            if (same.Count == 1) return same[0];
            warnings.Add("This API key can't report to the group '" + group + "'.\n\n"
                       + (names.Count > 0 ? "Groups it can report to: " + string.Join(", ", names.Take(12)) + (names.Count > 12 ? ", ..." : "") + "\n\n" : "")
                       + "To create the group, or to give the agents access to it, run this on the DefectDojo server:\nsudo ./setup.sh --organization \"" + group + "\"");
            return group;
        }

        static CheckResult Fail(string message) { return new CheckResult { Answer = Answer.Failed, Message = message }; }

        static string Explain(string url, WebException e)
        {
            switch (e.Status)
            {
                case WebExceptionStatus.NameResolutionFailure:
                    return "This computer can't find the server " + new Uri(url).Host + ".\n\nCheck the name, or enter the IP address.";
                case WebExceptionStatus.ConnectFailure:
                case WebExceptionStatus.Timeout:
                    return "This computer can't connect to " + url + ".\n\nCheck the address, that the server is running, and that no firewall blocks port " + new Uri(url).Port + ".";
                default:
                    return "The connection to " + url + " failed: " + (e.InnerException ?? e).Message;
            }
        }

        class TlsState
        {
            public bool Insecure;
            public X509Certificate2 Trusted;
            public X509Certificate2 Used;        // Trusted, when the certificate needed it
            public X509Certificate2 Untrusted;
            public string Problem;

            public bool Validate(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors errors)
            {
                if (Insecure || errors == SslPolicyErrors.None) return true;
                var cert = new X509Certificate2(certificate);
                if ((errors & SslPolicyErrors.RemoteCertificateNameMismatch) != 0)
                {
                    var san = cert.Extensions.Cast<X509Extension>().FirstOrDefault(x => x.Oid.Value == "2.5.29.17");
                    string host = ((HttpWebRequest)sender).RequestUri.Host;
                    Problem = "The server's certificate is not for " + host + ". It is for:\n" + (san != null ? san.Format(true).Trim() : cert.Subject)
                            + "\n\nEnter one of these instead, or add this address on the DefectDojo server.";
                    return false;
                }
                // everything the server sent, to find the authority at the top. setup.sh sends its CA along.
                var sent = chain.ChainPolicy.ExtraStore.Cast<X509Certificate2>()
                                .Concat(chain.ChainElements.Cast<X509ChainElement>().Select(e => e.Certificate)).ToList();
                if (Trusted != null && Verifies(cert, Trusted, sent)) { Used = Trusted; return true; }
                var root = sent.Concat(new[] { cert }).FirstOrDefault(c => c.Subject == c.Issuer && Verifies(cert, c, sent));
                if (root != null) Untrusted = new X509Certificate2(root.RawData);
                else
                    Problem = "The server's certificate is not trusted on this computer, is expired, or its certificate authority is unknown.\n\n"
                            + "Give the certificate of its authority to the installer:\nmsiexec /i vulnagent.msi CACERT=C:\\path\\ca.crt";
                return false;
            }

            /// <summary>Is cert valid today and issued by this authority? Nothing else may be wrong with the chain.</summary>
            static bool Verifies(X509Certificate2 cert, X509Certificate2 authority, IEnumerable<X509Certificate2> others)
            {
                var chain = new X509Chain();
                chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;   // a private CA has no revocation list
                chain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
                chain.ChainPolicy.ExtraStore.Add(authority);
                foreach (var o in others) chain.ChainPolicy.ExtraStore.Add(o);
                if (!chain.Build(cert)) return false;
                if (chain.ChainStatus.Any(s => s.Status != X509ChainStatusFlags.UntrustedRoot && s.Status != X509ChainStatusFlags.NoError)) return false;
                return chain.ChainElements[chain.ChainElements.Count - 1].Certificate.RawData.SequenceEqual(authority.RawData);
            }
        }

        static string Get(string url, string key, TlsState tls, out int status)
        {
            var req = (HttpWebRequest)WebRequest.Create(url);
            req.ServerCertificateValidationCallback = tls.Validate;
            req.Accept = "application/json";
            req.UserAgent = "vulnagent-msi";
            req.Timeout = req.ReadWriteTimeout = 10000;
            req.AllowAutoRedirect = false;   // never carry the key to another address
            req.KeepAlive = false;           // each check validates the certificate again
            if (key != null) req.Headers["Authorization"] = "Token " + key;
            HttpWebResponse resp;
            try { resp = (HttpWebResponse)req.GetResponse(); }
            catch (WebException e) when (e.Response is HttpWebResponse) { resp = (HttpWebResponse)e.Response; }
            using (resp)
            using (var r = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
            {
                status = (int)resp.StatusCode;
                return r.ReadToEnd();
            }
        }

        static object Parse(string json)
        {
            try { return new JavaScriptSerializer { MaxJsonLength = 20000000 }.DeserializeObject(json); } catch (ArgumentException) { return null; } catch (InvalidOperationException) { return null; }
        }

        static object Field(object o, string name)
        {
            var d = o as Dictionary<string, object>;
            object v;
            return d != null && d.TryGetValue(name, out v) ? v : null;
        }

        static string Text(object o, string name) { return Field(o, name) as string; }
        static bool True(object o, string name) { return Field(o, name) is bool && (bool)Field(o, name); }
    }
}
