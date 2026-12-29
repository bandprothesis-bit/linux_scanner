// Stands in for PingCastle.exe in the tests: the same arguments, files and exit codes, made-up content.
using System;
using System.IO;
using System.Reflection;

[assembly: AssemblyFileVersion("9.9.9.0")]

public static class FakePingCastle
{
    public static int Main(string[] args)
    {
        Console.WriteLine("arguments: " + string.Join(" ", args));
        string domain = args[Array.IndexOf(args, "--server") + 1];
        if (domain == "expired.test") { Console.WriteLine("The program is unsupported"); return 6; }
        // the real one also ends with 0 when it can't reach the domain
        if (domain == "gone.test") { Console.WriteLine("[ERROR] the domain " + domain + " can't be reached"); return 0; }
        string rules = File.Exists(@"C:\fake-fixed") ? "" :
            "<HealthcheckRiskRule><Points>10</Points><Category>Anomalies</Category><Model>Audit</Model><RiskId>T-Second</RiskId><Rationale>second</Rationale></HealthcheckRiskRule>";
        File.WriteAllText("ad_hc_" + domain + ".xml",
            "<?xml version=\"1.0\"?><HealthcheckData xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\"><EngineVersion>9.9.9.0</EngineVersion>" +
            "<GenerationDate>" + DateTime.Now.ToString("o") + "</GenerationDate><DomainFQDN>" + domain + "</DomainFQDN>" +
            "<DomainControllers><HealthcheckDomainController><DCName>DC1</DCName><OwnerName>secret-owner</OwnerName><IP><string>192.0.2.1</string></IP></HealthcheckDomainController></DomainControllers>" +
            "<GPPPassword><GPPPassword><UserName>svc</UserName><Password>secret-password</Password></GPPPassword></GPPPassword>" +
            "<RiskRules><HealthcheckRiskRule><Points>50</Points><Category>Anomalies</Category><Model>PassTheCredential</Model><RiskId>T-First</RiskId><Rationale>first</Rationale></HealthcheckRiskRule>" +
            rules + "</RiskRules><GlobalScore>60</GlobalScore></HealthcheckData>");
        File.WriteAllText("ad_hc_" + domain + ".html", "<html>report of " + domain + "</html>");
        return 0;
    }
}
