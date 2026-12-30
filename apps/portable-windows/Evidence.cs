using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace KernAid.Portable
{
    internal sealed class Evidence
    {
        public string Id { get; set; }
        public string Status { get; set; }
        public string Summary { get; set; }
        public string Details { get; set; }
        public string SafeFacts { get; set; }
        // Local comparison material. Never include it in the provider ledger.
        public string LocalState { get; set; }
        public Evidence() { }
        public Evidence(string id, string status, string summary, string details, string safeFacts)
        {
            Id = id; Status = status; Summary = summary; Details = details; SafeFacts = safeFacts;
        }
        public static Evidence Missing(string id, string reason)
        {
            return new Evidence(id, "unknown", reason, "Nessuna conclusione disponibile. Riprova il controllo.", "unavailable");
        }
        public bool Comparable {
            get {
                return Usable && SafeFacts != null && !Regex.IsMatch(SafeFacts,@"\b(?:complete=0|result=partial|result=unavailable)\b");
            }
        }
        public bool Usable { get { return Status == "ok" || Status == "warning" || Status == "info"; } }
    }

    internal static class Wire
    {
        public static JavaScriptSerializer Json()
        {
            return new JavaScriptSerializer { MaxJsonLength = 1024 * 1024, RecursionLimit = 12 };
        }

        public static string Text(string value, int limit)
        {
            if (String.IsNullOrEmpty(value)) return "";
            string part = value.Length > limit ? value.Substring(0, limit) : value;
            return Regex.Replace(part, @"[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F\u202A-\u202E\u2066-\u2069]", "");
        }

        public static string Read(Stream stream, int max)
        {
            using (var buffer = new MemoryStream())
            {
                byte[] chunk = new byte[8192];
                int n;
                while ((n = stream.Read(chunk, 0, chunk.Length)) > 0) {
                    if (buffer.Length + n > max) throw new InvalidDataException();
                    buffer.Write(chunk, 0, n);
                }
                return new UTF8Encoding(false, true).GetString(buffer.ToArray());
            }
        }
    }

    // Only the parent maps a checked identifier to this executable. There is no
    // command, argument vector, URL or filesystem path supplied by the model.
    internal static class Workers
    {
        const string Probe="wu_probe";
        const string ProbeTicket="KERNAID_WUA_SOFTWARE_SEARCH_APPROVED_V1";
        public static readonly Dictionary<string,string> Titles = new Dictionary<string,string> {
            {"system","Sistema e versione"}, {"devices","Stato dispositivi"}, {"drivers","Inventario driver"},
            {"updates","Cronologia Windows Update"}, {"network","Rete e configurazione"},
            {"events","Eventi critici"}, {"storage","Spazio su disco"}, {"performance","Carico e memoria"},
            {"physical","Salute dei supporti"}, {"reliability","Affidabilità di Windows"},
            {"boot_history","Avvii e arresti anomali"},
            {"sound","Stato dei dispositivi audio"}, {"printing","Coda di stampa locale"},
            {"services","Servizi di Windows"}, {"driver_cache","Catalogo driver locale"},
            {"index_query","Risposta dell'indice di Windows Search"},
            {"pnp","Identità delle periferiche e driver installati"},
            {"driver_online","Ricerca driver su Windows Update"}, {"knowledge","Guide tecniche"},
            {"software_query","Ricerca software autorizzata"}, {"clam_scan","ClamAV · ultimo file selezionato"},
            {"antivirus","Protezione antivirus di Windows"},
            {"connectivity","Scheda di rete e proxy WinHTTP"},
            {"web","Ricerca Microsoft Learn"}
        };

        public static bool HostTool(string id)
        {
            return id != null && id!=Probe && id!="software_query" && id!="clam_scan" &&
                Titles.ContainsKey(id) && id != "web" && id != "knowledge";
        }

        // A distinct, local-only action. The driver ticket, a tool selection
        // and a command-line argument cannot grant this consent.
        internal static bool VerifyProbeTicket(Stream input)
        {
            foreach(char expected in ProbeTicket)
                if(input.ReadByte()!=expected)return false;
            return input.ReadByte()==-1;
        }
        internal static int TimeoutFor(string id)
        {
            return id==Probe ? 60000 : id=="driver_online" ? 100000 :
                (id=="driver_cache" || id=="drivers" || id=="pnp" ? 32000 : 16000);
        }

        public static int Child(string[] args)
        {
            if (args.Length != 2 || args[0] != "--collect" || !(HostTool(args[1]) || args[1]==Probe)) return 2;
            string id = args[1];
            try {
                if (id == "driver_online" && Console.ReadLine() != "WINDOWS_UPDATE_SEARCH_APPROVED") return 2;
                if (id==Probe && (!Console.IsInputRedirected || !VerifyProbeTicket(Console.OpenStandardInput())))return 2;
                Evidence e = id==Probe ? DriverOffers.RunProbe() : id == "driver_cache" || id == "driver_online" ?
                    DriverOffers.Run(id == "driver_online") : Collectors.Run(id);
                var b = Encoding.UTF8.GetBytes(Wire.Json().Serialize(e));
                using (var output = Console.OpenStandardOutput()) output.Write(b,0,b.Length);
                return 0;
            } catch { return 1; }
        }

        public static Evidence Run(string id, bool approved, CancellationToken stop)
        {
            if (id==Probe ? !approved : !HostTool(id) || (id == "driver_online" && !approved)) throw new InvalidOperationException();
            stop.ThrowIfCancellationRequested();
            var info = new ProcessStartInfo {
                FileName = typeof(Workers).Assembly.Location, Arguments = "--collect " + id,
                WorkingDirectory = Environment.SystemDirectory,
                CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardInput = true
            };
            Restrict(info);
            int timeout=TimeoutFor(id);
            var timer=Stopwatch.StartNew();
            try {
                using (var proc = Process.Start(info))
                {
                    try {
                        var read = Task.Run(() => Wire.Read(proc.StandardOutput.BaseStream, 1024 * 1024));
                        if (id == "driver_online") proc.StandardInput.WriteLine("WINDOWS_UPDATE_SEARCH_APPROVED");
                        if(id==Probe) {
                            stop.ThrowIfCancellationRequested();
                            byte[] ticket=Encoding.ASCII.GetBytes(ProbeTicket);
                            proc.StandardInput.BaseStream.Write(ticket,0,ticket.Length);
                        }
                        proc.StandardInput.Close();
                        while (true) {
                            stop.ThrowIfCancellationRequested();
                            int remaining=timeout-(int)timer.ElapsedMilliseconds;
                            if(remaining<=0)
                                return Evidence.Missing(id,id==Probe ?
                                    "Ricerca Windows Update non confermata entro 60 secondi." : "Tempo esaurito. Controllo interrotto.");
                            if(read.IsFaulted)throw new InvalidDataException();
                            if(proc.WaitForExit(Math.Min(remaining,90)))break;
                        }
                        int left=timeout-(int)timer.ElapsedMilliseconds;
                        if (proc.ExitCode != 0 || left<=0 || !read.Wait(Math.Min(2000,left))) throw new InvalidDataException();
                        stop.ThrowIfCancellationRequested();
                        var e = Wire.Json().Deserialize<Evidence>(read.Result);
                        if (e == null || e.Id != id || !new[] {"ok","warning","info","unknown","error"}.Contains(e.Status)
                            || String.IsNullOrWhiteSpace(e.Summary)) throw new InvalidDataException();
                        if ((e.LocalState??"").Length>196608 || (e.SafeFacts??"").Length>2400) throw new InvalidDataException();
                        return new Evidence(id, e.Status, Wire.Text(e.Summary, 500), Wire.Text(e.Details, 185000), Wire.Text(e.SafeFacts, 2400)) {
                            LocalState=id=="network" || id=="pnp" || id=="driver_cache" || id=="driver_online" ? e.LocalState : null
                        };
                    } finally {
                        try { if (!proc.HasExited) { proc.Kill(); proc.WaitForExit(1500); } } catch { }
                    }
                }
            } catch (OperationCanceledException) { throw; }
            catch { return Evidence.Missing(id, "Controllo non disponibile su questa installazione."); }
        }
        internal static void Restrict(ProcessStartInfo info)
        {
            info.EnvironmentVariables.Clear();
            foreach (string key in new[] {"SystemRoot","WINDIR","TEMP","TMP","USERPROFILE","LOCALAPPDATA","ProgramData","ProgramFiles","ProgramFiles(x86)","CommonProgramFiles","SystemDrive"})
            {
                string val = Environment.GetEnvironmentVariable(key);
                if (val != null) info.EnvironmentVariables[key] = val;
            }
            info.EnvironmentVariables["PATH"] = Environment.SystemDirectory;
        }
    }
}
