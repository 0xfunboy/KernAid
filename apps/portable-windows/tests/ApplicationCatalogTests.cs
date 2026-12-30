using System;
using System.Text;
using Microsoft.Win32;

namespace KernAid.Portable
{
    // Synthetic labels only. No registry access or software discovery.
    internal static class ApplicationCatalogTests
    {
        private static void Check(bool success, string reason)
        {
            if (!success) throw new InvalidOperationException("Application catalog " + reason);
        }

        private static string Decode(string text)
        {
            byte[] data = Encoding.Unicode.GetBytes(text + "\0");
            return ApplicationCatalog.Decode(RegistryValueKind.String, data, data.Length);
        }

        internal static void Run()
        {
            byte[] sample = Encoding.Unicode.GetBytes("Conti\0");
            Check(ApplicationCatalog.Decode(RegistryValueKind.String, sample, sample.Length) == "Conti" &&
                Decode("  Conti\u00a0  Azienda  4.2 (x64)  ") == "Conti Azienda 4.2 (x64)" &&
                Decode("7-Zip") == "7-Zip" && Decode("Attività C++") == "Attività C++", "valid REG_SZ labels");
            Check(ApplicationCatalog.Decode(RegistryValueKind.ExpandString, sample, sample.Length) == null &&
                ApplicationCatalog.Decode(RegistryValueKind.MultiString, sample, sample.Length) == null &&
                ApplicationCatalog.Decode(RegistryValueKind.Binary, sample, sample.Length) == null &&
                ApplicationCatalog.Decode(RegistryValueKind.String, null, 0) == null &&
                ApplicationCatalog.Decode(RegistryValueKind.String, sample, sample.Length + 2) == null &&
                ApplicationCatalog.Decode(RegistryValueKind.String, sample, sample.Length - 1) == null &&
                ApplicationCatalog.Decode(RegistryValueKind.String, sample, sample.Length - 2) == null,
                "wrong registry type or malformed size and terminator");
            foreach (var invalid in new[] { "", "  ", "123456789", new string('A', 161), "Conti\0Altro",
                "Conti\r\nAltro", "Conti\u202eAltro", "test@example.invalid", @"C:\Conti", @"\\host\Conti",
                "Conti/path", "%TEMP%", "Conti.exe", "Conti.PS1", "powershell -file Conti", "cmd /c Conti",
                "Conti --arg", "Conti | echo", "Conti <file>", "Conti; altro", "Conti=Altro" })
                Check(Decode(invalid) == null, "reject malformed, command-like or private labels");

            var choices = new[] { "MyConti", "Conti Pro", "Acme Conti 5", null, @"Conti\dir",
                "CONTI pro", "Conti", "conti", "Conti\u202e Pro", "Fiera", "Acme Classico" };
            string[] results = ApplicationCatalog.Match(choices, "  CONTI ");
            Check(results.Length == 3 && results[0] == "Conti" && results[1] == "Acme Conti 5" &&
                results[2] == "Conti Pro", "retain distinct alternatives, exact first, ignore unsafe and duplicate labels");
            results = ApplicationCatalog.Match(choices, "conti-p");
            Check(results.Length == 1 && results[0] == "Conti Pro" && choices[0] == "MyConti",
                "product fragment with punctuation, no change to inventory");
            Check(ApplicationCatalog.Match(choices, "Inesistente").Length == 0 &&
                ApplicationCatalog.Match(choices, null).Length == 0 &&
                ApplicationCatalog.Match(choices, " ").Length == 0 &&
                ApplicationCatalog.Match(choices, "Conti*").Length == 0 &&
                ApplicationCatalog.Match(null, "Conti").Length == 0 &&
                ApplicationCatalog.Match(new string[0], "Conti").Length == 0, "missing or invalid selection");
            var large = new string[5000];
            for (int i = 0; i < large.Length; i++) large[i] = "Applicazione " + i;
            Check(ApplicationCatalog.Match(large, "Applicazione").Length == 1024, "bounded candidates");
        }
    }
}
