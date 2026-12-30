using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace KernAid.Portable
{
    internal enum ClamSkip
    {
        UnavailableDrive, Access, Path, Sensitive, Links, Placeholder, Size,
        Encrypted, EngineLimit, EngineError, Interrupted, Workspace, EngineTimeout
    }

    internal sealed class ClamResult
    {
        public string Status,Summary;
        public bool Updated;
        public int AgeHours=-1,DailyVersion;
        public int Scanned,Detected,Skipped,Empty,Roots;
        public int HardlinkScanned,HardlinkDuplicates,HardlinkIdentities;
        public bool HardlinkIdentitiesLimited;
        internal bool UpdateFailed;
        public int ElapsedSeconds {get; internal set;}
        internal bool Partial=true;
        internal DateTime DailyCreatedUtc;
        readonly Dictionary<ClamSkip,int> exclusions=new Dictionary<ClamSkip,int>();
        internal int Count(ClamSkip reason)
        {
            int count;
            return exclusions.TryGetValue(reason,out count)?count:0;
        }
        internal void Skip(ClamSkip reason)
        {
            exclusions[reason]=checked(Count(reason)+1);
            Skipped=checked(Skipped+1);
        }
        // Local view only. Keep the names out of public serializer fields.
        internal string LocalFindings="";
#if !KERNAID_DIAGNOSIS_ONLY
        // Ephemeral local capabilities. Never serialized or sent to a provider.
        internal readonly List<ClamQuarantine.Ticket> QuarantineTickets=new List<ClamQuarantine.Ticket>();
#endif
    }

    // Only local operator controls call this adapter. No path, command, report,
    // quarantining or update URL is accepted from a model or observed data.
    internal static partial class ClamScanner
    {
        const int MiB=1024*1024;
        const string Options="--fips-limits --cvdcertsdir=certs ";
        const string Limits="--official-db-only=yes --bytecode-unsigned=no --alert-exceeds-max=yes --alert-encrypted=yes "+
            "--max-filesize=64M --max-scansize=256M --max-recursion=15 --max-files=4000 --max-scantime=0 ";
        static readonly string[] Names={"main","daily","bytecode"};
        static readonly DateTime Epoch=new DateTime(1970,1,1,0,0,0,DateTimeKind.Utc);
        static string Bundle {
            get {
                var app=new FileInfo(typeof(ClamScanner).Assembly.Location).Directory;
                // The extracted package is self-contained, including at a
                // drive root. Do not search other releases or the current directory.
                return Path.Combine(app.FullName,"Antivirus");
            }
        }
        public static bool Available {
            get {try {return File.Exists(Path.Combine(Bundle,"Engine","clamscan.exe.bin")) && Directory.Exists(Path.Combine(Bundle,"Definitions"));}catch{return false;}}
        }

        static void Require(bool ok) {if(!ok)throw new InvalidDataException();}
        static string Hash(Stream stream)
        {
            using(var sha=SHA256.Create())return BitConverter.ToString(sha.ComputeHash(stream)).Replace("-","");
        }

        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern SafeFileHandle CreateFile(string path,uint access,uint share,IntPtr security,uint mode,uint flags,IntPtr template);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool GetFileInformationByHandle(SafeFileHandle h,out Info info);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool SetFileInformationByHandle(SafeFileHandle h,int kind,ref byte value,uint length);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern uint GetFinalPathNameByHandle(SafeFileHandle h,StringBuilder name,int size,uint flags);
        [StructLayout(LayoutKind.Sequential)]internal struct Info {
            internal uint Attributes,CreatedLo,CreatedHi,AccessLo,AccessHi,WriteLo,WriteHi,Volume,SizeHi,SizeLo,Links,IdHi,IdLo;
        }
        internal static bool Local(string path)
        {
            try {
                if(String.IsNullOrEmpty(path) || path.Length>245 || !Regex.IsMatch(path,@"\A[A-Za-z]:\\") ||
                    path.IndexOf(':',2)>=0 || path.IndexOfAny(new[]{'/','"','*','?','\r','\n','\0'})>=0 ||
                    path.Substring(3).Split('\\').Any(s=>s.Length==0 || s.EndsWith(".") || s.EndsWith(" ") ||
                        Regex.IsMatch(s,@"\A(?:CON|NUL|AUX|PRN|CONIN\$|CONOUT\$|COM\d|LPT\d)(?:\.|\z)",RegexOptions.IgnoreCase)) ||
                    path!=Path.GetFullPath(path))return false;
                var type=new DriveInfo(path.Substring(0,3)).DriveType;
                return type==DriveType.Fixed || type==DriveType.Removable || type==DriveType.CDRom;
            } catch {return false;}
        }

        internal static ClamSkip? ExcludedAttributes(uint attributes)
        {
            if((attributes & (0x1000|0x4000|0x40000|0x400000))!=0)return ClamSkip.Placeholder;
            if((attributes & 0x400)!=0)return ClamSkip.Links;
            return null;
        }
        sealed class Excluded : IOException
        {
            internal readonly ClamSkip Reason;
            internal Excluded(ClamSkip reason){Reason=reason;}
        }
        static ClamSkip Failure(Exception ex)
        {
            var excluded=ex as Excluded;
            if(excluded!=null)return excluded.Reason;
            return ex is PathTooLongException ? ClamSkip.Path : ClamSkip.Access;
        }

        // Every parent stays open without delete sharing. Only the sweep can
        // request a multi-name handle, before checking and pinning every alias.
        // Engine, definition, cache and single-input reads stay single-link.
        sealed class Paths : IDisposable
        {
            readonly List<SafeFileHandle> dirs=new List<SafeFileHandle>();
            internal static SafeFileHandle Open(string path,bool directory)
            {
                Info metadata;
                return Open(path,directory,false,out metadata);
            }
            internal static SafeFileHandle OpenSweep(string path,out Info info)
            {
                return Open(path,false,true,out info);
            }
            internal static SafeFileHandle Open(string path,bool directory,bool sweep,out Info info,bool disposePrivate=false)
            {
                var h=CreateFile(@"\\?\"+path,disposePrivate?0x10080u:directory?0x80u:0x80000000u,directory?3u:1u,
                    IntPtr.Zero,3,0x00300000u|(directory?0x02000000u:0u),IntPtr.Zero);
                try {
                    if(h.IsInvalid || !GetFileInformationByHandle(h,out info) ||
                       ((info.Attributes&16)!=0)!=directory)throw new IOException();
                    var reason=ExcludedAttributes(info.Attributes);
                    if(reason.HasValue)throw new Excluded(reason.Value);
                    if(!directory && info.Links!=1 && (!sweep || !AdmissibleLinks(info)))throw new Excluded(ClamSkip.Links);
                    var actual=new StringBuilder(512);
                    uint len=GetFinalPathNameByHandle(h,actual,actual.Capacity,0);
                    Require(len>0 && len<actual.Capacity && String.Equals(actual.ToString(),@"\\?\"+path,StringComparison.OrdinalIgnoreCase));
                    return h;
                }catch{h.Dispose();throw;}
            }
            internal void Retain(string path)
            {
                Require(Local(path));
                var current=path.Substring(0,3);
                foreach(var part in path.Substring(3).Split('\\')){
                    current=Path.Combine(current,part);
                    dirs.Add(Open(current,true));
                }
            }
            internal static FileStream Read(string path,int bound)
            {
                Require(Local(path));
                var h=Open(path,false);
                try {
                    var input=new FileStream(h,FileAccess.Read,65536,false);
                    if(input.Length<1 || input.Length>bound)throw new Excluded(ClamSkip.Size);
                    return input;
                }catch{h.Dispose();throw;}
            }
            public void Dispose(){foreach(var h in dirs)h.Dispose();dirs.Clear();}
        }

        // An empty ACL-protected workspace prevents the portable medium or the
        // selected folder from supplying side-loaded DLLs and configuration.
        sealed class Sandbox : IDisposable
        {
            readonly Paths parents=new Paths();
            readonly Paths root=new Paths();
            readonly List<FileStream> pins=new List<FileStream>();
            internal string Folder;
            internal Action<string> Progress;
            internal void Begin()
            {
                string temp=Path.GetTempPath().TrimEnd('\\');
                parents.Retain(temp);
                Require(new DriveInfo(temp.Substring(0,3)).DriveFormat=="NTFS");
                string folder=Path.Combine(temp,"KernAid-AV-"+Guid.NewGuid().ToString("N"));
                Require(!Directory.Exists(folder) && Local(folder));
                var security=new DirectorySecurity();
                security.SetAccessRuleProtection(true,false);
                using(var user=WindowsIdentity.GetCurrent())
                    security.AddAccessRule(new FileSystemAccessRule(user.User,FileSystemRights.FullControl,
                        InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
                Directory.CreateDirectory(folder,security);
                root.Retain(folder);
                Require(Directory.GetAccessControl(folder).AreAccessRulesProtected && !Directory.EnumerateFileSystemEntries(folder).Any());
                Folder=folder;
                Directory.CreateDirectory(Path.Combine(Folder,"certs"));
                Directory.CreateDirectory(Path.Combine(Folder,"db"));
                Directory.CreateDirectory(Path.Combine(Folder,"scratch"));
            }
            internal void Stage(string engine,CancellationToken cancel)
            {
                foreach(var pin in Pins){
                    cancel.ThrowIfCancellationRequested();
                    string file=Path.Combine(Folder,pin.Key);
                    CopyOne(Path.Combine(engine,pin.Key.Replace('\\','_')+".bin"),file,40*MiB);
                    var held=Paths.Read(file,40*MiB);
                    pins.Add(held);
                    Require(Hash(held)==pin.Value);
                }
            }
            internal void Restart()
            {
                // A failed refresh can leave incomplete files in db. Never
                // use that directory again, including after a timeout.
                Dispose();
                Begin();
            }
            // Only for the newly created private workspace. DELETE access and
            // FileDispositionInfo on the same inspected handle avoid reopening
            // an unchecked name. Directories must be empty, links are refused.
            static void RemovePrivate(string path,bool directory)
            {
                Info metadata;
                Require(Local(path));
                using(var held=Paths.Open(path,directory,false,out metadata,true)){
                    byte remove=1;
                    if(!SetFileInformationByHandle(held,4,ref remove,1))throw new IOException();
                }
            }
            static void ClearPrivateFiles(string dir,bool download=false)
            {
                foreach(var file in Directory.EnumerateFiles(dir)){
                    if(download)Require(Regex.IsMatch(Path.GetFileName(file),
                        @"\A(?:daily|main|bytecode)(?:-[0-9]{1,8})?\.cvd(?:\.sign)?\z"));
                    RemovePrivate(file,false);
                }
            }
            // FreshClam can leave an interrupted transfer one level below
            // db. Pin both parents. Never traverse an arbitrary subtree.
            static void ClearSubfolder(string path,bool database)
            {
                using(Paths.Open(path,true)){
                    if(database){
                        foreach(string tmp in Directory.EnumerateDirectories(path)){
                            Require(Regex.IsMatch(Path.GetFileName(tmp),@"\Atmp\.[a-f0-9]{10}\z"));
                            using(Paths.Open(tmp,true)){
                                Require(!Directory.EnumerateDirectories(tmp).Any());
                                ClearPrivateFiles(tmp,true);
                            }
                            RemovePrivate(tmp,true);
                        }
                    }
                    ClearPrivateFiles(path);
                }
                RemovePrivate(path,true);
            }
            public void Dispose()
            {
                foreach(var f in pins)f.Dispose();
                pins.Clear();
                string folder=Folder;
                Folder=null;
                bool failed=false;
                try {
                    if(folder!=null) {
                        foreach(string sub in new[]{"certs","db","scratch"}){
                            try {ClearSubfolder(Path.Combine(folder,sub),sub=="db");}
                            catch(Exception){failed=true;}
                        }
                        ClearPrivateFiles(folder);
                    }
                    root.Dispose();
                    if(failed)throw new IOException();
                    if(folder!=null)RemovePrivate(folder,true);
                }finally{root.Dispose();parents.Dispose();}
            }
        }

        static void CopyOne(string from,string to,int bound)
        {
            using(var input=Paths.Read(from,bound))
            using(var output=new FileStream(to,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None)){
                input.CopyTo(output);output.Flush(true);
                input.Position=output.Position=0;
                Require(Hash(input)==Hash(output));
            }
        }

        sealed class RunResult {internal int Code;internal string Text,Error;}
        internal static string ReadOutput(StreamReader reader,bool discardProgress=false)
        {
            // FreshClam's progress can exceed the parser budget many times.
            // Its only trusted outputs are the exit code and signed databases.
            if(discardProgress){reader.BaseStream.CopyTo(Stream.Null,16384);return "";}
            char[] buffer=new char[2048];
            int n;
            var text=new StringBuilder();
            while((n=reader.Read(buffer,0,buffer.Length))>0){Require(text.Length+n<=32768);text.Append(buffer,0,n);}
            return text.ToString();
        }

        static ProcessStartInfo EngineStart(string dir,string tool,string args)
        {
            var info=new ProcessStartInfo {FileName=Path.Combine(dir,tool+".exe"),WorkingDirectory=dir,
                UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,
                RedirectStandardOutput=true,RedirectStandardError=true,Arguments=args};
            info.EnvironmentVariables.Clear();
            string win=Path.GetDirectoryName(Environment.SystemDirectory);
            info.EnvironmentVariables["SystemRoot"]=win;
            info.EnvironmentVariables["WINDIR"]=win;
            info.EnvironmentVariables["PATH"]=Environment.SystemDirectory;
            info.EnvironmentVariables["TEMP"]=info.EnvironmentVariables["TMP"]=Path.Combine(dir,"scratch");
            info.EnvironmentVariables["CVD_CERTS_DIR"]=Path.Combine(dir,"certs");
            return info;
        }

        static RunResult Run(string dir,string tool,string args,FileStream input,CancellationToken stop,Action<string> progress=null)
        {
            stop.ThrowIfCancellationRequested();
            var info=EngineStart(dir,tool,args);
            var timer=Stopwatch.StartNew();
            using(var proc=Process.Start(info)){
                try {
                    var output=Task.Run(()=>ReadOutput(proc.StandardOutput,tool=="freshclam"));
                    var error=Task.Run(()=>ReadOutput(proc.StandardError,tool=="freshclam"));
                    var write=Task.Run(()=>{
                        using(var pipe=proc.StandardInput.BaseStream){
                            if(input!=null){input.CopyTo(pipe);pipe.Flush();}
                        }
                    });
                    long nextUpdate=1000;
                    while(!proc.WaitForExit(100)){
                        stop.ThrowIfCancellationRequested();
                        if(timer.Elapsed.TotalSeconds>(tool=="freshclam"?240:100) || write.IsFaulted || error.IsFaulted || output.IsFaulted)
                            throw new IOException();
                        if(progress!=null && timer.ElapsedMilliseconds>=nextUpdate){
                            nextUpdate=timer.ElapsedMilliseconds+1000;
                            progress((tool=="freshclam"?"ClamAV · Aggiornamento delle definizioni":"ClamAV · Verifica delle firme")+
                                " · "+Number((int)timer.Elapsed.TotalSeconds)+" s");
                            stop.ThrowIfCancellationRequested();
                        }
                    }
                    try {Require(Task.WaitAll(new Task[]{output,error,write},3000,stop));}
                    catch(AggregateException ex){throw new IOException("Engine I/O failed",ex);}
                    stop.ThrowIfCancellationRequested();
                    if(input!=null)Require(input.Position==input.Length);
                    return new RunResult{Code=proc.ExitCode,Text=output.Result,Error=error.Result};
                }finally{
                    if(!proc.HasExited){proc.Kill();proc.WaitForExit(2000);}
                }
            }
        }

        sealed class Database
        {
            internal int Number;
            internal DateTime Created;
        }
        static string Number(int n){return n.ToString(CultureInfo.InvariantCulture);}
        static Database Inspect(string name,string file)
        {
            var header=new byte[512];
            using(var src=Paths.Read(file,256*MiB))Require(src.Read(header,0,512)==512);
            var fields=Encoding.ASCII.GetString(header).Trim().Split(':');
            Require(fields.Length==9 && fields[0]=="ClamAV-VDB");
            int version=Int32.Parse(fields[2],NumberStyles.None,CultureInfo.InvariantCulture);
            int count=Int32.Parse(fields[3],NumberStyles.None,CultureInfo.InvariantCulture);
            int level=Int32.Parse(fields[4],NumberStyles.None,CultureInfo.InvariantCulture);
            // Reject older bundles and mismatched families before use. The
            // signature is always checked separately, including on offline media.
            Require(level>0 && level<=90 && version<=99999999 &&
                (name=="main"?version>=63 && count>=1000000:
                 name=="daily"?version>=28224 && count>=1000 && count<1000000:
                 name=="bytecode" && version>=339 && count>0 && count<1000));
            var time=Epoch.AddSeconds(Int64.Parse(fields[8],NumberStyles.None,CultureInfo.InvariantCulture));
            Require(time<=DateTime.UtcNow.AddMinutes(5));
            return new Database{Number=version,Created=time};
        }
        static Database Verify(string work,string name,CancellationToken cancel,Action<string> progress)
        {
            string file=Path.Combine(work,"db",name+".cvd");
            Database db=Inspect(name,file);
            string sign=Path.Combine(work,"db",name+"-"+Number(db.Number)+".cvd.sign");
            using(Paths.Read(sign,MiB)){
                var verification=Run(work,"sigtool",Options+"--verify \""+file+"\"",null,cancel,progress);
                Require(verification.Code==0);
            }
            return db;
        }
        static Dictionary<string,Database> Restore(string cache,string work,CancellationToken cancel,Action<string> progress)
        {
            var result=new Dictionary<string,Database>();
            var slots=Directory.EnumerateDirectories(cache).Take(2049).Select(Path.GetFileName).ToArray();
            Require(slots.Length<=2048);
            foreach(string name in Names){
                cancel.ThrowIfCancellationRequested();
                int max=slots.Where(s=>Regex.IsMatch(s,@"\A"+name+@"-[1-9][0-9]{0,7}\z"))
                    .Select(s=>Int32.Parse(s.Substring(name.Length+1),CultureInfo.InvariantCulture)).DefaultIfEmpty().Max();
                if(max==0)continue;
                string slot=name+"-"+Number(max);
                using(var paths=new Paths()){
                    var folder=Path.Combine(cache,slot);
                    paths.Retain(folder);
                    foreach(var part in new[]{name+".cvd",slot+".cvd.sign"})
                        CopyOne(Path.Combine(folder,part),Path.Combine(work,"db",part),part.EndsWith(".sign")?MiB:256*MiB);
                }
                var verified=Verify(work,name,cancel,progress);
                Require(verified.Number==max);
                result.Add(name,verified);
            }
            return result;
        }

        // The old definitions remain untouched. Publish each full signed pair
        // via a same-directory rename without replacement. A partial write is
        // never selected by Restore, even across a process or power failure.
        static void Publish(string cache,string work,string name,Database db)
        {
            string slot=name+"-"+Number(db.Number);
            string pending=Path.Combine(cache,".pending-"+Guid.NewGuid().ToString("N"));
            Require(!Directory.Exists(pending));
            Directory.CreateDirectory(pending);
            using(var paths=new Paths()){
                paths.Retain(pending);
                foreach(var part in new[]{name+".cvd",slot+".cvd.sign"})
                    CopyOne(Path.Combine(work,"db",part),Path.Combine(pending,part),part.EndsWith(".sign")?MiB:256*MiB);
            }
            Directory.Move(pending,Path.Combine(cache,slot));
        }

        static bool Update(string cache,string work,Dictionary<string,Database> prior,CancellationToken cancel,Action<string> progress)
        {
            // Reserve a single attempt on this medium for this UTC day.
            // One-shot updater, no installed scheduled task or resident service.
            string attempt=Path.Combine(cache,".attempt-"+DateTime.UtcNow.ToString("yyyyMMdd",CultureInfo.InvariantCulture));
            using(var lease=new FileStream(attempt,FileMode.CreateNew,FileAccess.Write,FileShare.None)){
                lease.WriteByte(1);lease.Flush(true);
                string conf=Path.Combine(work,"freshclam.conf");
                const string config="DatabaseMirror database.clamav.net\r\nScriptedUpdates no\r\nFIPSCryptoHashLimits yes\r\n"+
                    "TestDatabases yes\r\nMaxAttempts 2\r\n";
                using(var f=new FileStream(conf,FileMode.CreateNew,FileAccess.Write,FileShare.None)){
                    byte[] bytes=Encoding.ASCII.GetBytes(config);
                    f.Write(bytes,0,bytes.Length);
                }
                string args="--config-file=\""+conf+"\" --datadir=\""+Path.Combine(work,"db")+"\" --cvdcertsdir=\""+Path.Combine(work,"certs")+"\" --quiet";
                var refresh=Run(work,"freshclam",args,null,cancel,progress);
                Require(refresh.Code==0);
                var next=new Dictionary<string,Database>();
                foreach(string name in Names){
                    var verified=Verify(work,name,cancel,progress);
                    Database old;
                    if(prior.TryGetValue(name,out old))Require(verified.Number>=old.Number && verified.Created>=old.Created);
                    next.Add(name,verified);
                }
                bool changed=false;
                foreach(string name in Names){
                    if(!prior.ContainsKey(name) || next[name].Number>prior[name].Number){
                        Publish(cache,work,name,next[name]);
                        changed=true;
                    }
                    prior[name]=next[name];
                }
                return changed;
            }
        }

        // Never interpret stdout as instructions. Only a complete successful
        // scan with a loaded signature set and a clean stdin verdict can pass.
        internal static string Outcome(int code,string output,string error)
        {
            if(String.IsNullOrEmpty(output))return "incomplete";
            if(code==1 && Regex.IsMatch(output,@"(?m)^stdin: [^\r\n]+ FOUND\r?$") &&
               !Regex.IsMatch(output,@"(?i)Heuristics\.(Limits\.Exceeded|Encrypted)"))return "detected";
            if(code!=0 || !String.IsNullOrWhiteSpace(error) ||
               Regex.IsMatch(output,@"(?i)\b(ERROR|WARNING|FOUND|SKIPPED|FAILED)\b") ||
               Regex.Matches(output,@"(?m)^(?:stdin|Known viruses|Engine version|Scanned files|Infected files):").Count!=5 ||
               !Regex.IsMatch(output,@"(?m)^stdin: OK\r?$") ||
               !Regex.IsMatch(output,@"(?m)^Known viruses: [1-9][0-9]{6,8}\r?$") ||
               !Regex.IsMatch(output,@"(?m)^Engine version: "+Regex.Escape(Version)+@"\r?$") ||
               !Regex.IsMatch(output,@"(?m)^Scanned files: [1-9][0-9]*\r?$") ||
               !Regex.IsMatch(output,@"(?m)^Infected files: 0\r?$"))return "incomplete";
            return "clean";
        }

        internal static bool FreshEnough(DateTime createdUtc,DateTime nowUtc)
        {
            return createdUtc.Kind==DateTimeKind.Utc && nowUtc.Kind==DateTimeKind.Utc &&
                nowUtc-createdUtc<=TimeSpan.FromHours(168) && createdUtc-nowUtc<=TimeSpan.FromMinutes(5);
        }

        // A detection is still useful if the final report never arrived.
        // A single line alone must not certify completion of the file scan.
        internal static bool ConfirmedDetection(string output,string error)
        {
            return String.IsNullOrWhiteSpace(error) && !String.IsNullOrEmpty(output) &&
                !Regex.IsMatch(output,@"(?i)\b(ERROR|WARNING|SKIPPED|FAILED)\b") &&
                Regex.Matches(output,@"(?m)^(?:stdin|Known viruses|Engine version|Scanned files|Infected files):").Count==5 &&
                Regex.IsMatch(output,@"(?m)^stdin: [^\r\n]+ FOUND\r?$") &&
                Regex.IsMatch(output,@"(?m)^Known viruses: [1-9][0-9]{6,8}\r?$") &&
                Regex.IsMatch(output,@"(?m)^Engine version: "+Regex.Escape(Version)+@"\r?$") &&
                Regex.IsMatch(output,@"(?m)^Scanned files: 1\r?$") &&
                Regex.IsMatch(output,@"(?m)^Infected files: 1\r?$");
        }

        internal static bool RefreshAge(ClamResult result,DateTime now)
        {
            if(result.DailyVersion==0)return true; // Interrupted before loading a database.
            if(result.DailyCreatedUtc.Kind!=DateTimeKind.Utc)return false;
            result.AgeHours=(int)Math.Max(0,(now-result.DailyCreatedUtc).TotalHours);
            return FreshEnough(result.DailyCreatedUtc,now);
        }

        static string DailyLabel(ClamResult result)
        {
            return result.DailyVersion==0?"":" Definizioni daily n. "+Number(result.DailyVersion)+
                ", età "+Number(result.AgeHours)+(result.AgeHours==1?" ora.":" ore.");
        }

        internal static bool ShouldUpdate(bool allowed,bool complete,DateTime daily,DateTime now)
        {
            return allowed && (!complete || now-daily>=TimeSpan.FromHours(24));
        }

        static string Prepare(Sandbox sandbox,Paths paths,bool allowUpdate,CancellationToken cancel,ClamResult result)
        {
            result.Summary="Motore non verificato o spazio temporaneo NTFS non disponibile. Scansione sospesa.";
            string engine=Path.Combine(Bundle,"Engine"), cache=Path.Combine(Bundle,"Definitions");
            paths.Retain(engine);
            paths.Retain(cache);
            sandbox.Begin();
            sandbox.Stage(engine,cancel);
            string work=sandbox.Folder;
            result.Summary="Definizioni ClamAV assenti, non firmate o incompatibili. Scansione sospesa.";
            var current=Restore(cache,work,cancel,sandbox.Progress);
            bool complete=current.Count==Names.Length;
            string note=allowUpdate?"":"Uso delle sole firme locali. ";
            if(ShouldUpdate(allowUpdate,complete,complete?current["daily"].Created:DateTime.MinValue,DateTime.UtcNow)){
                result.Summary="Aggiornamento delle definizioni non completato. Verifica rete, spazio e supporto scrivibile.";
                if(File.Exists(Path.Combine(cache,".attempt-"+DateTime.UtcNow.ToString("yyyyMMdd",CultureInfo.InvariantCulture))))
                    note="Aggiornamento già tentato oggi. ";
                else {
                    try {
                        result.Updated=Update(cache,work,current,cancel,sandbox.Progress);
                        note=result.Updated?"Definizioni aggiornate. ":"Verifica aggiornamenti completata. ";
                    } catch(Exception error) {
                        cancel.ThrowIfCancellationRequested();
                        if(!(error is IOException || error is UnauthorizedAccessException || error is InvalidDataException) ||
                            !complete || !FreshEnough(current["daily"].Created,DateTime.UtcNow))throw;
                        result.Summary="Aggiornamento delle firme non riuscito. Non ho potuto verificare le firme locali. Scansione sospesa.";
                        sandbox.Restart();
                        sandbox.Stage(engine,cancel);
                        work=sandbox.Folder;
                        var verified=Restore(cache,work,cancel,sandbox.Progress);
                        foreach(string key in Names)
                            Require(verified.ContainsKey(key) && verified[key].Number>=current[key].Number &&
                                verified[key].Created>=current[key].Created);
                        current=verified;
                        result.UpdateFailed=true;
                        note="Aggiornamento non riuscito. Uso le firme locali verificate, daily n. "+
                            Number(current["daily"].Number)+" del "+
                            current["daily"].Created.ToString("dd/MM/yyyy HH:mm",CultureInfo.InvariantCulture)+" UTC. ";
                    }
                }
            }
            Require(current.Count==Names.Length);
            DateTime now=DateTime.UtcNow;
            double elapsed=(now-current["daily"].Created).TotalHours;
            result.AgeHours=(int)Math.Max(0,elapsed);
            result.Summary="Definizioni oltre sette giorni. Aggiorna ClamAV prima di riprovare.";
            Require(FreshEnough(current["daily"].Created,now));
            if(elapsed>=24)note+="Definizioni di almeno 24 ore. ";
            result.Status="incomplete";
            result.Summary="Scansione non completata. Nessun verdetto.";
            result.DailyVersion=current["daily"].Number;
            result.DailyCreatedUtc=current["daily"].Created;
            return note;
        }

        public static ClamResult Scan(string selectedFile,bool allowUpdate,CancellationToken cancel)
        {
            var result=new ClamResult {Status="unavailable",Summary="ClamAV non disponibile. Controlla la cartella Antivirus."};
            var total=Stopwatch.StartNew();
            bool opening=false,processing=false,finished=false,unconfirmed=false;
            try {
                cancel.ThrowIfCancellationRequested();
                Require(Available);
                using(var identity=WindowsIdentity.GetCurrent())
                    Require(!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator));
                result.Summary="Seleziona un file locale da 1 byte a 64 MiB senza collegamenti o cartelle cloud.";
                opening=true;
                if(!Local(selectedFile))throw new Excluded(ClamSkip.Path);
                if(!AllowedSelection(selectedFile))throw new Excluded(ClamSkip.Sensitive);
                if(Inside(selectedFile,Bundle))throw new Excluded(ClamSkip.Workspace);
                using(var paths=new Paths()){
                    // A file at the volume root has no parent components to
                    // retain. Local and Read still validate the full file path,
                    // drive type and final file identity via the open handle.
                    string parent=Path.GetDirectoryName(selectedFile);
                    if(parent!=Path.GetPathRoot(selectedFile))paths.Retain(parent);
                    using(var input=Paths.Read(selectedFile,64*MiB))
                    using(var sandbox=new Sandbox()){
                        opening=false;
                        string note=Prepare(sandbox,paths,allowUpdate,cancel,result),work=sandbox.Folder;
                        string args=Options+Limits+"--database=db --tempdir=scratch --stdout -";
                        processing=true;
                        var scan=Run(work,"clamscan",args,input,cancel);
                        processing=false;
                        result.Status=Outcome(scan.Code,scan.Text,scan.Error);
                        if(result.Status=="clean" || result.Status=="detected"){
                            result.Scanned=1;
                            if(result.Status=="detected"){
                                result.Detected=1;
                                unconfirmed=!ConfirmedDetection(scan.Text,scan.Error);
                            }
                        }else{
                            var limit=Regex.Match(scan.Text,@"(?m)^stdin: ([^\r\n]+) FOUND\r?$");
                            result.Skip(limit.Success ? ScanLimit(limit.Groups[1].Value)??ClamSkip.EngineError : ClamSkip.EngineError);
                        }
                        result.Summary=note+(result.Status=="clean"?"Nessun rilevamento sui dati analizzati. Non garantisce l’assenza di minacce.":
                            result.Status=="detected"?"Rilevamento ClamAV. Non aprire il file. Verifica il risultato con il tecnico.":
                            "Analisi incompleta. Nessun verdetto.")+" Nessuna rimozione.";
                    }
                }
                cancel.ThrowIfCancellationRequested();
                finished=true;
            }catch(Exception e){
                bool interrupted=e is OperationCanceledException || cancel.IsCancellationRequested;
                if(opening)result.Skip(Failure(e));
                if(processing)result.Skip(interrupted?ClamSkip.Interrupted:ClamSkip.EngineError);
                if(interrupted){
                    if(result.Status=="detected")result.Summary+=" Controllo interrotto.";
                    else {result.Status="cancelled";result.Summary="Scansione interrotta. Nessun verdetto finale.";}
                }else if(result.Status=="detected")result.Summary+=" Controlla la cartella temporanea.";
                else if(result.Status=="clean"){
                    result.Status="incomplete";result.Summary="Pulizia della cartella temporanea non completata. Verifica richiesta.";
                }
            }
            if(!RefreshAge(result,DateTime.UtcNow)){
                if(result.Status=="clean"){result.Status="incomplete";result.Summary="Nessun verdetto finale.";}
                result.Summary+=" Validità delle firme scaduta durante il controllo.";
                finished=false;
            }
            if(unconfirmed)result.Summary+=" Riepilogo del motore incompleto. Mantieni aperta la verifica.";
            result.Partial=!finished || unconfirmed || result.Scanned==0 || result.Skipped>0;
            result.ElapsedSeconds=(int)total.Elapsed.TotalSeconds;
            result.Summary+=" "+(result.Skipped>0?Counters(result,true):Duration(result)+".")+DailyLabel(result);
            return result;
        }
    }
}
