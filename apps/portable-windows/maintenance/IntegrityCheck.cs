using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

namespace KernAid.Maintenance
{
    // Verification is separate from the one-shot repair capability.
    // No target path, switches, environment or output supplied by the model.
    internal static class IntegrityCheck
    {
        internal enum Probe { ProtectedFiles, ComponentStore }
        internal enum Finding { Unknown, Healthy, Damaged, Unrepairable, Restart, Interrupted }
        internal sealed class Result
        {
            internal readonly Probe Target;
            internal readonly Finding State;
            internal readonly int Exit;
            internal readonly string Digest;
            internal readonly long ElapsedMs;
            internal Result(Probe target,Finding state,int exit,string digest,long ms)
            {
                Target=target; State=state; Exit=exit; Digest=digest; ElapsedMs=ms;
            }
            internal string Summary()
            {
                string subject=Target==Probe.ProtectedFiles ? "File protetti di Windows" : "Archivio componenti di Windows";
                string verdict;
                switch(State){
                    case Finding.Healthy: verdict="Il controllo non ha rilevato danni.";break;
                    case Finding.Damaged: verdict="Controllo concluso. Windows ha rilevato danni.";break;
                    case Finding.Unrepairable: verdict="Windows indica che l’archivio non è riparabile.";break;
                    case Finding.Restart: verdict="Windows richiede un riavvio. Ripeti il controllo in una nuova sessione.";break;
                    case Finding.Interrupted: verdict="Tempo di attesa esaurito. Windows può essere ancora al lavoro. Non ripetere il comando.";break;
                    default: verdict="Risultato non confermato. Consulta i registri CBS e DISM in Windows.";break;
                }
                return subject+"\r\n\r\n"+verdict+"\r\nNessuna riparazione richiesta.\r\n\r\n"+
                    (State==Finding.Interrupted ? "" : "Codice di uscita Windows  0x"+Exit.ToString("X8")+"\r\n")+
                    "Durata  "+(ElapsedMs/1000).ToString(CultureInfo.InvariantCulture)+" s";
            }
        }
        const string Unavailable="Strumento di Windows non disponibile o identità non verificata.";
        [DllImport("sfc.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
        static extern bool SfcIsFileProtected(IntPtr handle,string path);
        internal static string Name(Probe tool)
        {
            switch(tool) {
                case Probe.ProtectedFiles:return "sfc.exe";
                case Probe.ComponentStore:return "Dism.exe";
                default:throw new Refusal(Unavailable);
            }
        }
        internal static string Arguments(Probe tool)
        {
            switch(tool) {
                case Probe.ProtectedFiles:return "/verifyonly";
                case Probe.ComponentStore:return "/English /Online /Cleanup-Image /ScanHealth /NoRestart";
                default:throw new Refusal(Unavailable);
            }
        }
        // Never echo raw CBS or process text. Completion alone is not evidence
        // of a clean system. Unknown language, truncation or multiple verdicts
        // leave the result unconfirmed.
        internal static Finding Classify(Probe tool,int exit,string output)
        {
            if(exit==3010)return Finding.Restart;
            if(output==null || output.Length>1048576 || output.IndexOf('\0')>=0)return Finding.Unknown;
            string normalized=Regex.Replace(output.Trim().ToLowerInvariant(),@"\s+"," ").Replace('’','\'');
            if(tool==Probe.ComponentStore) {
                if(exit!=0 || !normalized.EndsWith("the operation completed successfully.",StringComparison.Ordinal))return Finding.Unknown;
                var results=new List<Finding>();
                if(normalized.Contains("no component store corruption detected."))results.Add(Finding.Healthy);
                if(normalized.Contains("the component store is repairable."))results.Add(Finding.Damaged);
                if(normalized.Contains("the component store cannot be repaired."))results.Add(Finding.Unrepairable);
                return results.Count==1 ? results[0] : Finding.Unknown;
            }
            if(tool!=Probe.ProtectedFiles || (exit!=0 && exit!=1 && exit!=2))return Finding.Unknown;
            if(!normalized.Contains("100%"))return Finding.Unknown;
            var clean=new[]{"windows resource protection did not find any integrity violations.",
                "protezione risorse di windows: nessuna violazione di integrità trovata.",
                "protezione risorse di windows: non è stata rilevata alcuna violazione di integrità."};
            bool validClean=clean.Any(phrase=>normalized.EndsWith(phrase,StringComparison.Ordinal));
            bool damage=normalized.Contains("windows resource protection found integrity violations.") ||
                normalized.Contains("windows resource protection found corrupt files") ||
                normalized.Contains("protezione risorse di windows: rilevati file danneggiati") ||
                Regex.IsMatch(normalized,@"(?:^|\s)protezione risorse di windows:\s+(?:sono state )?rilevate violazioni (?:di |dell')integrità\.(?:\s|$)",
                    RegexOptions.CultureInvariant);
            if(damage)return clean.Any(phrase=>normalized.Contains(phrase))?Finding.Unknown:Finding.Damaged;
            return validClean && exit==0 ? Finding.Healthy : Finding.Unknown;
        }
        internal sealed class ToolLease : IDisposable
        {
            readonly FileStream binary;
            readonly Probe tool;
            internal readonly string Hash;
            internal ToolLease(Probe probe)
            {
                tool=probe;
                var directory=Environment.SystemDirectory;
                Check.Require(Environment.Is64BitProcess && Directory.GetParent(directory)!=null &&
                    String.Equals(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),"System32"),directory,StringComparison.OrdinalIgnoreCase),Unavailable);
                Store.Plain(Directory.GetParent(directory).FullName);Store.Plain(directory);
                var path=Path.Combine(directory,Name(tool));
                Store.Plain(path);
                binary=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
                try {
                    var owner=File.GetAccessControl(path).GetOwner(typeof(SecurityIdentifier)).Value;
                    Check.Require(owner=="S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" &&
                        binary.Length>0 && binary.Length<67108864 && SfcIsFileProtected(IntPtr.Zero,path),Unavailable);
                    using(var sha=SHA256.Create())Hash=Check.Hex(sha.ComputeHash(binary));
                } catch {binary.Dispose();throw;}
            }
            public void Dispose(){binary.Dispose();}
            internal Result Verify(){return Execute(Arguments(tool),true);}
            internal Result Repair(IntegrityRepair.Permit approved)
            {
                return Execute(approved.Consume(tool,Hash),false);
            }
#if KERNAID_INTEGRITY_LAB || KERNAID_INTEGRITY_PRIVATE
            internal Result Repair(IntegrityAuthority approved)
            {
                return Execute(approved.Consume(tool,Hash),false);
            }
#endif
            static byte[] Drain(Stream stream)
            {
                using(var bytes=new MemoryStream()) {
                    bool full=false;
                    var buffer=new byte[8192];
                    int n;
                    while((n=stream.Read(buffer,0,buffer.Length))>0){
                        if(bytes.Length+n>1048576)full=true;
                        if(!full)bytes.Write(buffer,0,n);
                    }
                    return full?null:bytes.ToArray();
                }
            }
            static void NoConcurrentServicing()
            {
                foreach(var name in new[]{"sfc","dism","dismhost"}){
                    var running=Process.GetProcessesByName(name);
                    foreach(var p in running)p.Dispose();
                    Check.Require(running.Length==0,"Windows sta già controllando il sistema. Attendi prima di riprovare.");
                }
            }
            Result Execute(string exact,bool verify)
            {
                NoConcurrentServicing();
                var root=Path.GetDirectoryName(Environment.SystemDirectory);
                var start=new ProcessStartInfo(binary.Name,exact){UseShellExecute=false,CreateNoWindow=true,
                    WorkingDirectory=Environment.SystemDirectory,RedirectStandardInput=true,
                    RedirectStandardOutput=true,RedirectStandardError=true};
                start.EnvironmentVariables.Clear();
                start.EnvironmentVariables["SystemRoot"]=root;
                start.EnvironmentVariables["windir"]=root;
                start.EnvironmentVariables["SystemDrive"]=Path.GetPathRoot(root).Substring(0,2);
                start.EnvironmentVariables["Path"]=Environment.SystemDirectory;
                start.EnvironmentVariables["TEMP"]=start.EnvironmentVariables["TMP"]=Path.Combine(root,"Temp");
                Store.Plain(Path.Combine(root,"Temp"));
                var clock=Stopwatch.StartNew();
                using(var process=new Process{StartInfo=start}){
                    Check.Require(process.Start(),Unavailable);
                    process.StandardInput.Close();
                    var stdout=Task.Run(()=>Drain(process.StandardOutput.BaseStream));
                    var stderr=Task.Run(()=>Drain(process.StandardError.BaseStream));
                    // A client timeout cannot cancel servicing safely. Never kill
                    // the worker and never replay a pending change.
                    if(!process.WaitForExit(45*60*1000) || !Task.WaitAll(new Task[]{stdout,stderr},15000))
                        return new Result(tool,Finding.Interrupted,-1,"",clock.ElapsedMilliseconds);
                    int exit=process.ExitCode;
                    var data=stdout.Result;
                    string transcript=Decode(data);
                    var state=!verify || stderr.Result==null || stderr.Result.Length!=0 ? Finding.Unknown : Classify(tool,exit,transcript);
                    return new Result(tool,state,exit,data==null?"":Check.Digest(data),clock.ElapsedMilliseconds);
                }
            }
        }
        internal static string Decode(byte[] data)
        {
            if(data==null || data.Length<2 || data.Length>1048576)return null;
            // Redirected SFC writes UTF-16LE on Windows even without BOM.
            try {
                if(data[1]==0 || (data[0]==255 && data[1]==254))
                    return new UnicodeEncoding(false,false,true).GetString(data).TrimStart('\ufeff');
                return new UTF8Encoding(false,true).GetString(data).TrimStart('\ufeff');
            } catch(DecoderFallbackException) {
                if(data[1]==0)return null;
                return Encoding.GetEncoding(CultureInfo.CurrentCulture.TextInfo.OEMCodePage).GetString(data);
            }
        }
        internal static int Receipt(Result result)
        {
            int code=result.Target==Probe.ProtectedFiles ? 89100 : 89200;
            switch(result.State){
                case Finding.Healthy:return code+1;
                case Finding.Damaged:case Finding.Unrepairable:return code+2;
                case Finding.Restart:return code+3;
                default:return code+4;
            }
        }
        internal static Result Run(Probe tool)
        {
            Operations.CheckOutstanding();
            Hardware.CheckRestart();
            using(var lease=new ToolLease(tool))return lease.Verify();
        }
    }
}
