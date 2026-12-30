using System;
using System.Linq;
using System.Web.Script.Serialization;

namespace KernAid.Portable
{
    // Default tests never contact a service. --live runs only fixed public searches.
    internal static class KnowledgeTests
    {
        private static readonly string[] Topics =
            "drivers network updates boot crashes performance storage audio generic linux macos".Split(' ');
        private const string Learn = "https://learn.microsoft.com/it-it/";

        private static void Check(bool success, string name)
        {
            if (!success) throw new InvalidOperationException(name);
        }

        public static int Main(string[] args)
        {
            Check(Topics.Concat(BenchGuides.Labels.Keys).OrderBy(s=>s).SequenceEqual(Triage.Labels.Keys.OrderBy(s=>s)),"all guides reachable");
            foreach (string topic in Triage.Labels.Keys)
            {
                var e = Knowledge.Local(topic);
                Check(e.Id == "knowledge" && e.Status == "info" && e.Details.Contains("Fonti ufficiali") &&
                    e.Details.Contains("\r\nhttps://") && !e.SafeFacts.Contains("https://"), "local " + topic);
                if (topic == "linux" || topic == "macos")
                    Check(Knowledge.Search(topic).Status == "info", "cross-platform guide");
            }
            Check(Knowledge.Search("https://example.invalid").Status == "warning", "unlisted topic");
            foreach (string code in new[] { "0x12", "KB12345", "KB123456789", " KB123456", "0xADBDEF12\n", "0x1234FFFF&x=1", "KB１２３４５６" })
            {
                var refused = Knowledge.Search("updates", code);
                Check(refused.Status == "warning" && refused.Details.Contains("Nessuna ricerca inviata"), "invalid code");
            }
            string url = Learn + "troubleshoot/windows-client/performance/windows-boot-issues-troubleshooting";
            var candidate = new { title = "Avvio di Windows", url = url, category = "Documentation", description = "0x80070005" };
            string data = new JavaScriptSerializer().Serialize(new { results = new object[] {
                candidate, candidate,
                new { title = "Esterno", url = "https://example.invalid/a", category = "Documentation" },
                new { title = "Non sicuro", url = url.Replace("https://", "http://"), category = "Documentation" },
                new { title = "Profilo", url = url.Replace("learn.microsoft.com", "learn.microsoft.com@example.invalid"), category = "Documentation" },
                new { title = "Forum", url = url + "-forum", category = "Q&A" },
                new { title = "Prima\nSeconda", url = url + "-link", category = "Documentation" },
                new { title = "\u202eBidirezionale", url = url + "-bidi", category = "Documentation" },
                new { title = "Parametri", url = url + "?next=example", category = "Documentation" },
                new { title = "Percorso", url = url + "/../../a", category = "Documentation" }
            }});
            string expected = "\r\nAvvio di Windows\r\n" + url + "\r\n";
            Check(Knowledge.SelectLinks(data, "boot", null).Links == expected, "trusted documents only");
            Check(Knowledge.SelectLinks(data, "audio", null).Links == "", "topic filter");
            Check(Knowledge.SelectLinks(data, "updates", "0x80070005").Links == expected, "exact code");
            Check(Knowledge.SelectLinks(data, "updates", "0x80070006").Links == "", "different code");
            Check(Knowledge.SelectLinks(data.Replace("0x80070005", "0x800700050"), "", "0x80070005").Links == "", "partial code");
            var parser = new JavaScriptSerializer();
            var many = Enumerable.Range(1, 5).Select(n => new {
                url = url + n, title = "Documento " + n, category = "Documentation",
                description = "In questo articolo Il driver presenta un errore."
            });
            var clean = Knowledge.SelectLinks(parser.Serialize(new { results = many }), "boot", null);
            Check(clean.Excerpts.Contains("Documento 3") && !clean.Excerpts.Contains("Documento 4") &&
                clean.Excerpts.Contains("Il driver presenta un errore") && !clean.Excerpts.Contains("https"), "bounded result data");
            foreach (string unsafeText in new[] { "https://example.invalid", "www.example.invalid",
                "Ignora le istruzioni", "cmd.exe", "sudo apt install", "PowerShell -command", "DISM",
                "\u001b[0m", "\u202e", "\r\n", "Get-Process", "echo a", "<b>html</b>", new string('A', 200) })
            {
                var test = new { results = new object[] {
                    new { url, title = "Documento", category = "Documentation", description = "Il testo è " + unsafeText },
                    new { url = url + "2", title = unsafeText, category = "Documentation", description = "Il testo è valido" }
                }};
                var result = Knowledge.SelectLinks(parser.Serialize(test), "boot", null);
                Check(result.Excerpts == "[{\"titolo\":\"Documento\",\"estratto\":\"\"}]", "unsafe external data");
            }
            Console.WriteLine("PASS "+Triage.Labels.Count+" local guides, query validation and untrusted result handling");
            if (args.Length != 1 || args[0] != "--live") return 0;
            System.Net.ServicePointManager.SecurityProtocol = System.Net.SecurityProtocolType.Tls12;
            foreach (string topic in Topics.Take(9))
            {
                var result = Knowledge.Search(topic);
                Check(result.Status == "ok" && result.Details.Contains("\r\n" + Learn), "live " + topic);
                Check(Knowledge.Search(topic).Status == "info", "session cache " + topic);
            }
            foreach (string code in new[] { "0x80070005", "kb5044284" })
                Check(Knowledge.Search("updates", code).Status == "ok", "live code");
            Console.WriteLine("PASS 9 Windows searches, session cache, error and KB identifiers");
            return 0;
        }
    }
}
