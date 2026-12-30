using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace KernAid.Portable
{
    internal static partial class ClamScanner
    {
        // Only a positively selected local folder or the locally enumerated
        // fixed volumes. No recursive CLI arguments, removable-disk discovery
        // from environment variables, model paths, list manifests or wildcards.
        public static ClamResult ScanFolder(string selectedFolder,bool allowUpdate,CancellationToken cancel,Action<string> progress)
        {
            return Sweep(false,selectedFolder,allowUpdate,cancel,progress);
        }

        public static ClamResult ScanAll(bool allowUpdate,CancellationToken cancel,Action<string> progress)
        {
            return Sweep(true,null,allowUpdate,cancel,progress);
        }

        static readonly Regex SensitiveName=new Regex(
            @"(?:\A|[^a-z0-9])(?:codex|claude|gemini|opencode|copilot|openai|antigravity|ssh|gnupg|aws|azure|gcloud|kube|"+
            @"netrc|npmrc|pypirc|git|gitconfig|gitcredentials|git-credentials|env|bash_history|zsh_history|consolehost_history|"+
            @"ntuser|usrclass|sam|ntds|vault|wallet|login data|web data|local state|cookies?|logins|signons|key[34]|keychains?|"+
            @"keystores?|cert[89]|secrets?|id[_-](?:rsa|dsa|ecdsa|ed25519)|auth|oauth[0-9]*|tokens?|credentials?|"+
            @"credenziali|passwords?|passphrase|private|pem|pfx|p12|ppk|jks|kdbx?|gpg|pgp|rdp|ovpn|mscred)(?:[^a-z0-9]|\z)|"+
            @"gemrouter|private[._ -]?key|client[._ -]?secret|api[._ -]?key|access[._ -]?token|refresh[._ -]?token|service[._ -]?account|"+
            @"password|credential|segreti|bitlocker|recovery[._ -]?key|(?:\A|\\)(?=[^\\]{1,12}(?:\\|\z))[^\\]*~[0-9]",
            RegexOptions.IgnoreCase|RegexOptions.CultureInvariant|RegexOptions.Compiled);
        static readonly Regex UnsafeText=new Regex(@"[\p{Cc}\p{Cf}\p{Cs}\u2028\u2029]",RegexOptions.Compiled);
        internal static bool AllowedSelection(string path)
        {
            return !String.IsNullOrEmpty(path) && !SensitiveName.IsMatch(path) && !UnsafeText.IsMatch(path);
        }

        static string Duration(ClamResult r)
        {
            return "Durata "+TimeSpan.FromSeconds(r.ElapsedSeconds).ToString(@"hh\:mm\:ss");
        }

        static string Reason(ClamSkip reason)
        {
            switch(reason) {
                case ClamSkip.UnavailableDrive:return "unità non pronte";
                case ClamSkip.Access:return "accesso o lettura";
                case ClamSkip.Path:return "percorso o profondità";
                case ClamSkip.Sensitive:return "nomi sensibili";
                case ClamSkip.Links:return "collegamenti";
                case ClamSkip.Placeholder:return "offline, cloud o protetti";
                case ClamSkip.Size:return "dimensioni fuori limite";
                case ClamSkip.Encrypted:return "archivi cifrati";
                case ClamSkip.EngineLimit:return "limiti del motore";
                case ClamSkip.EngineError:return "esito non verificabile";
                case ClamSkip.EngineTimeout:return "tempo massimo di attesa del motore";
                case ClamSkip.Interrupted:return "file in corso all’arresto";
                case ClamSkip.Workspace:return "cartelle di ClamAV";
                default:throw new InvalidDataException();
            }
        }

        internal static string Counters(ClamResult r,bool final=false)
        {
            string line="File analizzati "+Number(r.Scanned)+" · Rilevamenti "+Number(r.Detected)+
                " · Elementi esclusi o incompleti "+Number(r.Skipped)+" · Vuoti "+Number(r.Empty)+" · "+Duration(r)+".";
            if(final && (r.HardlinkScanned>0 || r.HardlinkDuplicates>0))
                line+="\nNTFS · Scansioni con più nomi "+Number(r.HardlinkScanned)+
                    " · Identità distinte "+(r.HardlinkIdentitiesLimited?"almeno ":"")+Number(r.HardlinkIdentities)+
                    " · Altri nomi verificati sullo stesso file "+Number(r.HardlinkDuplicates)+".";
            if(!final || r.Skipped==0)return line;
            var reasons=Enum.GetValues(typeof(ClamSkip)).Cast<ClamSkip>().Where(k=>r.Count(k)>0)
                .Select(k=>Reason(k)+" "+Number(r.Count(k))).ToArray();
            return reasons.Length==0?line:line+"\nEsclusioni · "+String.Join(" · ",reasons)+".";
        }

        internal static bool Inside(string path,string directory)
        {
            return String.Equals(path,directory,StringComparison.OrdinalIgnoreCase) ||
                path.StartsWith(directory+"\\",StringComparison.OrdinalIgnoreCase);
        }

        internal static string SweepStatus(ClamResult r,bool completed,bool cancelled)
        {
            r.Partial=cancelled || !completed || r.Roots==0 || r.Scanned==0 || r.Skipped!=0;
            if(r.Detected>0)return "detected";
            if(cancelled)return "cancelled";
            return r.Partial?"incomplete":"clean";
        }

        static ClamResult Sweep(bool fixedVolumes,string folder,bool allowUpdate,CancellationToken cancel,Action<string> progress)
        {
            var r=new ClamResult {Status="unavailable",Summary="ClamAV non disponibile. Controlla la cartella Antivirus."};
            var total=Stopwatch.StartNew();
            bool completed=false,interrupted=false;
#if !KERNAID_DIAGNOSIS_ONLY
            // A partial sweep, cancellation, stale signatures or an inconsistent
            // worker summary must never yield a file operation.
            var candidates=fixedVolumes?null:new List<ClamQuarantine.Ticket>();
#endif
            string note="";
            try {
                cancel.ThrowIfCancellationRequested();
                Require(Available);
                using(var identity=WindowsIdentity.GetCurrent())
                    Require(!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator));
                var roots=new List<string>();
                r.Summary="Seleziona un percorso locale disponibile e senza collegamenti.";
                if(fixedVolumes) {
                    foreach(var device in DriveInfo.GetDrives()) {
                        cancel.ThrowIfCancellationRequested();
                        DriveType type=device.DriveType;
                        if(type==DriveType.Unknown || type==DriveType.NoRootDirectory){r.Skip(ClamSkip.UnavailableDrive);continue;}
                        if(type!=DriveType.Fixed)continue;
                        if(!device.IsReady){r.Skip(ClamSkip.UnavailableDrive);continue;}
                        roots.Add(device.Name);
                    }
                } else {
                    if(String.IsNullOrEmpty(folder) || !Regex.IsMatch(folder,@"\A[A-Za-z]:\\"))throw new Excluded(ClamSkip.Path);
                    if(!AllowedSelection(folder))throw new Excluded(ClamSkip.Sensitive);
                    string root=folder.Substring(0,3);
                    if(folder.Length>3)folder=folder.TrimEnd('\\');
                    if(Inside(folder,Bundle))throw new Excluded(ClamSkip.Workspace);
                    if(!(folder==root ? new DriveInfo(root).DriveType==DriveType.Fixed ||
                        new DriveInfo(root).DriveType==DriveType.Removable || new DriveInfo(root).DriveType==DriveType.CDRom : Local(folder)))
                        throw new Excluded(ClamSkip.Path);
                    roots.Add(folder);
                }
                Require(roots.Count>0);
                if(progress!=null)progress("ClamAV · controllo motore e firme. Le esclusioni saranno conteggiate.");
                using(var paths=new Paths())
                using(var sandbox=new Sandbox{Progress=progress}){
                    note=Prepare(sandbox,paths,allowUpdate,cancel,r);
                    if(progress!=null)progress("ClamAV · caricamento delle definizioni verificate…");
                    using(var engine=new SweepEngine(sandbox.Folder,cancel,r,progress,total)){
#if !KERNAID_DIAGNOSIS_ONLY
                        engine.Candidates=candidates;
#endif
                        engine.Start();
                        foreach(string root in roots)engine.Visit(root,0);
                        engine.Finish();
                    }
                }
                cancel.ThrowIfCancellationRequested();
                completed=true;
            }catch(OperationCanceledException){interrupted=true;}
             catch(TimeoutException){
                interrupted=cancel.IsCancellationRequested;
                r.Skip(interrupted?ClamSkip.Interrupted:ClamSkip.EngineTimeout);
                if(!interrupted)note+="Tempo massimo raggiunto. Ripeti il controllo su cartelle più piccole. ";
             }
             catch(Excluded e){r.Skip(e.Reason);interrupted=cancel.IsCancellationRequested;}
             catch {interrupted=cancel.IsCancellationRequested;}
            r.ElapsedSeconds=(int)total.Elapsed.TotalSeconds;
            if(!interrupted && r.Status=="unavailable") {
                r.Summary+=" "+(r.Skipped==0?Duration(r)+".":Counters(r,true));
                return r;
            }
            if(!RefreshAge(r,DateTime.UtcNow)){completed=false;note+="Validità delle firme scaduta durante il controllo. ";}
            r.Status=SweepStatus(r,completed,interrupted);
#if !KERNAID_DIAGNOSIS_ONLY
            if(candidates!=null && completed && !interrupted && !cancel.IsCancellationRequested &&
               !r.Partial && r.Roots==1 && r.Status=="detected" && candidates.Count==r.Detected){
                foreach(var ticket in candidates)ClamQuarantine.Confirm(ticket);
                r.QuarantineTickets.AddRange(candidates);
            }
#endif
            r.Summary=note+(interrupted?"Controllo interrotto. ":!completed?"Controllo non completato. ":
                r.Skipped>0?"Copertura parziale. ":"")+
                (r.Detected>0?"Possibili minacce. Non aprire i file segnalati. ":
                 r.Scanned>0?"Nessun rilevamento sui dati analizzati. ":"Nessun file verificato. ")+Counters(r,true)+
                " Nessuna cancellazione definitiva."+DailyLabel(r);
            return r;
        }

        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe,out uint processId);

        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern IntPtr FindFirstFileName(string path,uint flags,ref uint length,StringBuilder name);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern bool FindNextFileName(IntPtr search,ref uint length,StringBuilder name);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool FindClose(IntPtr search);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern bool GetVolumeInformationByHandle(SafeFileHandle h,IntPtr label,uint labelLength,
            out uint serial,out uint component,out uint flags,StringBuilder system,uint systemLength);
        [StructLayout(LayoutKind.Sequential)]struct BasicInfo
        {
            internal long Creation,Access,Write,Change;
            internal uint Attributes;
        }
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool GetFileInformationByHandleEx(SafeFileHandle h,int kind,out BasicInfo info,uint size);

        internal static bool AdmissibleLinks(Info info)
        {
            return info.Links>=2 && info.Links<=16 && info.Volume!=0 && (info.IdHi|info.IdLo)!=0 &&
                (info.Attributes&16)==0 && !ExcludedAttributes(info.Attributes).HasValue;
        }
        internal static bool SameLinks(Info a,Info b)
        {
            return AdmissibleLinks(a) && a.Volume==b.Volume && a.IdHi==b.IdHi && a.IdLo==b.IdLo &&
                a.Links==b.Links && a.Attributes==b.Attributes && a.SizeHi==b.SizeHi && a.SizeLo==b.SizeLo &&
                a.CreatedHi==b.CreatedHi && a.CreatedLo==b.CreatedLo && a.WriteHi==b.WriteHi && a.WriteLo==b.WriteLo;
        }
        internal static ClamSkip? AliasPolicy(string root,string path,string bundle,string work)
        {
            // Exact component boundary, including in case-sensitive directories.
            string prefix=root.TrimEnd('\\')+"\\";
            if(String.IsNullOrEmpty(path) || !path.StartsWith(prefix,StringComparison.Ordinal) ||
                path.Length<=prefix.Length)return ClamSkip.Links;
            if(path.Length>245 || path.Substring(prefix.Length).Count(c=>c=='\\')>96)return ClamSkip.Path;
            if(Inside(path,bundle) || Inside(path,work))return ClamSkip.Workspace;
            if(!AllowedSelection(path))return ClamSkip.Sensitive;
            return null;
        }

        // Coverage metric only, never consulted to skip an engine invocation.
        // The set belongs to one SweepEngine, not to the result or a later job.
        internal sealed class LinkIdentities
        {
            struct Key : IEquatable<Key>
            {
                readonly uint volume;
                readonly ulong index;
                internal Key(Info info){volume=info.Volume;index=((ulong)info.IdHi<<32)|info.IdLo;}
                public bool Equals(Key other){return volume==other.volume && index==other.index;}
                public override bool Equals(object other){return other is Key && Equals((Key)other);}
                public override int GetHashCode(){return unchecked((int)volume*397 ^ index.GetHashCode());}
            }
            const int Max=131072;
            readonly HashSet<Key> seen=new HashSet<Key>();
            readonly int capacity;
            internal LinkIdentities(int limit=Max){Require(limit>=1 && limit<=Max);capacity=limit;}
            internal void Record(Info info,ClamResult result)
            {
                Require(AdmissibleLinks(info));
                result.HardlinkScanned++;
                if(result.HardlinkIdentitiesLimited)return;
                Key key=new Key(info);
                if(seen.Count==capacity) {
                    if(!seen.Contains(key))result.HardlinkIdentitiesLimited=true;
                }else if(seen.Add(key))result.HardlinkIdentities=seen.Count;
            }
        }

        // No cache keyed only by a reusable file ID, path or timestamp. Keep
        // at most one validated group during adjacent directory entries. All
        // parent handles and all read-only file handles stay live until release.
        sealed class LinkSet : IDisposable
        {
            readonly Paths parents=new Paths();
            readonly List<SafeFileHandle> files=new List<SafeFileHandle>();
            readonly HashSet<string> taken=new HashSet<string>(StringComparer.Ordinal);
            HashSet<string> aliases;
            Info identity;
            string first;
            long change;
            internal bool Passed;

            static void Check(bool valid)
            {
                if(!valid)throw new Excluded(ClamSkip.Links);
            }
            static long Change(SafeFileHandle file)
            {
                BasicInfo data;
                Check(GetFileInformationByHandleEx(file,0,out data,(uint)Marshal.SizeOf(typeof(BasicInfo))) && data.Change!=0);
                return data.Change;
            }
            HashSet<string> Names()
            {
                var result=new HashSet<string>(StringComparer.Ordinal);
                var name=new StringBuilder(256);
                uint length=(uint)name.Capacity;
                IntPtr search=FindFirstFileName(@"\\?\"+first,0,ref length,name);
                Check(search!=new IntPtr(-1) && search!=IntPtr.Zero);
                try {
                    for(;;) {
                        string relative=name.ToString();
                        Check(relative.Length>1 && relative[0]=='\\' && relative[1]!='\\' &&
                            result.Add(first.Substring(0,2)+relative) && result.Count<=identity.Links);
                        name.Clear();
                        length=(uint)name.Capacity;
                        if(FindNextFileName(search,ref length,name))continue;
                        Check(Marshal.GetLastWin32Error()==38); // ERROR_HANDLE_EOF, never accept a truncated enumeration.
                        break;
                    }
                }finally{FindClose(search);}
                Check(result.Count==identity.Links && result.Contains(first) &&
                    result.Distinct(StringComparer.OrdinalIgnoreCase).Count()==result.Count);
                return result;
            }
            internal void Bind(SafeFileHandle pin,Info meta,string path,string root,string bundle,string work,CancellationToken cancel)
            {
                uint serial,component,flags;
                var fs=new StringBuilder(32);
                Check(AdmissibleLinks(meta) && GetVolumeInformationByHandle(pin,IntPtr.Zero,0,out serial,out component,
                    out flags,fs,(uint)fs.Capacity) && serial==meta.Volume && fs.ToString()=="NTFS");
                identity=meta;
                first=path;
                change=Change(pin);
                aliases=Names();
                int handles=0;
                foreach(string alias in aliases) {
                    var reason=AliasPolicy(root,alias,bundle,work);
                    if(reason.HasValue)throw new Excluded(reason.Value);
                    if(!Local(alias))throw new Excluded(ClamSkip.Path);
                    handles+=alias.Count(ch=>ch=='\\');
                    Check(handles<=256);
                }
                foreach(string alias in aliases) {
                    cancel.ThrowIfCancellationRequested();
                    string parent=Path.GetDirectoryName(alias);
                    if(parent!=Path.GetPathRoot(alias))parents.Retain(parent);
                    Info other;
                    var file=Paths.OpenSweep(alias,out other);
                    files.Add(file);
                    Check(SameLinks(identity,other));
                }
                taken.Add(first);
                Verify();
            }
            internal void Verify()
            {
                Check(aliases!=null && aliases.Count==files.Count && aliases.SetEquals(Names()));
                foreach(var file in files) {
                    Info current;
                    Check(GetFileInformationByHandle(file,out current) && SameLinks(identity,current) && Change(file)==change);
                }
            }
            internal bool Candidate(string path)
            {
                return Passed && aliases.Contains(path) && !taken.Contains(path) &&
                    String.Equals(Path.GetExtension(path),Path.GetExtension(first),StringComparison.Ordinal);
            }
            internal void Consume(string path)
            {
                Verify();
                Check(taken.Add(path));
                if(taken.Count==aliases.Count)Dispose();
            }
            public void Dispose()
            {
                foreach(var file in files)file.Dispose();
                files.Clear();
                parents.Dispose();
                aliases=null;
                first=null;
                Passed=false;
                taken.Clear();
            }
        }

        // A single outstanding operation owns its own deadline. A progress
        // update neither renews that deadline nor counts as a file verdict.
        internal static void AwaitSweep(Task pending,CancellationToken cancel,int budgetMs,Action pulse)
        {
            cancel.ThrowIfCancellationRequested();
            if(!pending.IsCompleted) {
                var watch=Stopwatch.StartNew();
                while(!pending.IsCompleted) {
                    long left=budgetMs-watch.ElapsedMilliseconds;
                    if(left<=0)throw new TimeoutException();
                    if(pending.Wait((int)Math.Min(250L,left),cancel))break;
                    cancel.ThrowIfCancellationRequested();
                    pulse();
                    cancel.ThrowIfCancellationRequested();
                }
            }
            cancel.ThrowIfCancellationRequested();
            pending.GetAwaiter().GetResult();
        }

        // A single, pre-verified clamscan.exe loads the databases once. A
        // random SID-restricted pipe carries one checked local path at a time
        // to --file-list. Authenticate the reader PID before the first byte.
        // All parents and the file stay pinned until this exact verdict is read.
        // No path list is left on disk and no endpoint listens for scan jobs.
        sealed class SweepEngine : IDisposable
        {
            readonly string work;
            readonly string bundle=Bundle;
            readonly ClamResult result;
            readonly CancellationToken stop;
            readonly Action<string> progress;
            readonly Stopwatch elapsed=Stopwatch.StartNew();
            readonly Stopwatch total;
            readonly LinkIdentities coverage=new LinkIdentities();
            readonly UTF8Encoding utf8=new UTF8Encoding(false,true);
            long lastProgress;
            NamedPipeServerStream list;
            Process worker;
            CancellationTokenRegistration stopWorker;
            Task<string> errors;
            int sent,alerts;
            bool uncertain;
#if !KERNAID_DIAGNOSIS_ONLY
            internal List<ClamQuarantine.Ticket> Candidates;
#endif

            internal SweepEngine(string dir,CancellationToken cancel,ClamResult r,Action<string> notify,Stopwatch timer)
            {
                work=dir;result=r;stop=cancel;progress=notify;total=timer;
            }

            internal void Start()
            {
                stop.ThrowIfCancellationRequested();
                var acl=new PipeSecurity();
                acl.SetAccessRuleProtection(true,false);
                using(var user=WindowsIdentity.GetCurrent())
                    acl.AddAccessRule(new PipeAccessRule(user.User,PipeAccessRights.FullControl,AccessControlType.Allow));
                string name="KernAid-AV-"+Guid.NewGuid().ToString("N");
                list=new NamedPipeServerStream(name,PipeDirection.Out,1,PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous,4096,4096,acl);
                var info=EngineStart(work,"clamscan",Options+Limits+"--database=db --tempdir=scratch --stdout "+
                    @"--follow-dir-symlinks=0 --follow-file-symlinks=0 --file-list=\\.\pipe\"+name);
                info.StandardOutputEncoding=utf8;
                var connect=list.WaitForConnectionAsync(stop);
                worker=Process.Start(info);
                worker.StandardInput.Close();
                stopWorker=stop.Register(StopProcess);
                errors=Task.Run(()=>ReadOutput(worker.StandardError));
                AwaitSweep(connect,stop,120000,()=>Poll("Caricamento delle firme"));
                uint peer;
                Require(GetNamedPipeClientProcessId(list.SafePipeHandle,out peer) && peer==(uint)worker.Id && !worker.HasExited);
                Report();
                stop.ThrowIfCancellationRequested();
            }

            void StopProcess()
            {
                try{if(worker!=null && !worker.HasExited)worker.Kill();}catch{}
            }

            void Poll(string phase="",bool running=true)
            {
                stop.ThrowIfCancellationRequested();
                if(elapsed.Elapsed.TotalHours>=12)throw new TimeoutException();
                Require((!running || !worker.HasExited) && !errors.IsFaulted);
                if(elapsed.ElapsedMilliseconds-lastProgress>=500)Report(phase);
            }

            void Report(string phase="")
            {
                lastProgress=elapsed.ElapsedMilliseconds;
                result.ElapsedSeconds=(int)total.Elapsed.TotalSeconds;
                Require(RefreshAge(result,DateTime.UtcNow));
                if(progress!=null)progress("ClamAV · "+(phase==""?"":phase+" · ")+Counters(result));
                stop.ThrowIfCancellationRequested();
            }

            internal void Visit(string directory,int level,string selectedRoot=null)
            {
                Poll();
                if(level==0)selectedRoot=directory;
                if(level>96 || directory.Length>245){result.Skip(ClamSkip.Path);return;}
                SafeFileHandle hold=null;
                IEnumerator<string> contents=null;
                using(var parents=new Paths()){
                    try {
                        if(level==0 && directory.Length>3){
                            string parent=Path.GetDirectoryName(directory);
                            if(parent!=Path.GetPathRoot(directory))parents.Retain(parent);
                        }
                        hold=Paths.Open(directory,true);
                        contents=Directory.EnumerateFileSystemEntries(directory).GetEnumerator();
                    }catch(Exception e){
                        if(hold!=null)hold.Dispose();
                        result.Skip(Failure(e));return;
                    }
                    using(hold)
                    using(contents)
                    using(var links=new LinkSet()) {
                        if(level==0)result.Roots++;
                        for(;;){
                            Poll();
                            string path;
                            try {
                                if(!contents.MoveNext())break;
                                path=contents.Current;
                            }catch(Exception e){result.Skip(Failure(e));break;}
                            if(links.Candidate(path)) {
                                try {
                                    links.Consume(path);
                                    result.HardlinkDuplicates++;
                                }catch(Exception e){
                                    links.Dispose();
                                    result.Skip(Failure(e));
                                }
                                continue;
                            }
                            if(links.Passed)links.Dispose();
                            if(String.Equals(path,work,StringComparison.OrdinalIgnoreCase) ||
                                String.Equals(path,bundle,StringComparison.OrdinalIgnoreCase)){result.Skip(ClamSkip.Workspace);continue;}
                            if(!Local(path)){result.Skip(ClamSkip.Path);continue;}
                            if(!AllowedSelection(Path.GetFileName(path))){result.Skip(ClamSkip.Sensitive);continue;}
                            uint attributes;
                            try{attributes=(uint)File.GetAttributes(path);}
                            catch(Exception e){result.Skip(Failure(e));continue;}
                            var reason=ExcludedAttributes(attributes);
                            if(reason.HasValue){result.Skip(reason.Value);continue;}
                            if((attributes&16)!=0)Visit(path,level+1,selectedRoot);
                            else VisitFile(path,selectedRoot,links);
                        }
                    }
                }
            }

            void VisitFile(string path,string selectedRoot,LinkSet links)
            {
                SafeFileHandle pin=null;
                bool multiple=false;
                Info meta;
                try {
                    pin=Paths.OpenSweep(path,out meta);
                    if(meta.SizeHi!=0 || meta.SizeLo>64*MiB)throw new Excluded(ClamSkip.Size);
                    multiple=meta.Links>1;
                    if(multiple)links.Bind(pin,meta,path,selectedRoot,bundle,work,stop);
                    if(meta.SizeLo==0){result.Empty++;pin.Dispose();if(multiple)links.Dispose();return;}
                }catch(Exception e){
                    if(pin!=null)pin.Dispose();
                    if(multiple)links.Dispose();
                    if(stop.IsCancellationRequested){result.Skip(ClamSkip.Interrupted);stop.ThrowIfCancellationRequested();}
                    result.Skip(Failure(e));return;
                }
                using(pin){
                    string verdict;
                    try {
                        stop.ThrowIfCancellationRequested();
                        byte[] line=utf8.GetBytes(path+"\n");
                        Require(line.Length<=1023);
                        AwaitSweep(list.WriteAsync(line,0,line.Length,stop),stop,100000,()=>Poll("Invio al motore locale"));
                        sent++;
                        var read=worker.StandardOutput.ReadLineAsync();
                        AwaitSweep(read,stop,100000,()=>Poll("Attendo il verdetto sul file corrente"));
                        verdict=read.Result;
                        Require(verdict!=null && verdict.StartsWith(path+": ",StringComparison.Ordinal));
                    }catch(TimeoutException){
                        throw; // Sweep accounts for timeouts once, including startup and shutdown.
                    }catch{
                        result.Skip(stop.IsCancellationRequested?ClamSkip.Interrupted:ClamSkip.EngineError);
                        throw;
                    }
                    string detail=verdict.Substring(path.Length+2);
                    if(multiple) {
                        try {links.Verify();}
                        catch {
                            // Preserve a warning without attributing it to a
                            // name or publishing a verdict for a changed file.
                            if(detail.EndsWith(" FOUND",StringComparison.Ordinal) && !ScanLimit(detail).HasValue)result.Detected++;
                            result.Skip(ClamSkip.Links);
                            uncertain=true;
                            links.Dispose();
                            return;
                        }
                    }
                    int before=result.Scanned;
                    if(!AccountVerdict(result,path,detail,ref alerts))uncertain=true;
#if !KERNAID_DIAGNOSIS_ONLY
                    else if(!multiple && Candidates!=null && Candidates.Count<20 && result.Scanned==before+1 &&
                            EligibleFinding(detail)){
                        try {
                            var observed=ClamQuarantine.Observe(selectedRoot,path,pin);
                            if(observed!=null)Candidates.Add(observed);
                        }catch(Exception){ /* Preserve the detection, issue no capability. */ }
                    }
#endif
                    if(multiple) {
                        if(before!=result.Scanned)coverage.Record(meta,result);
                        if(detail=="OK")links.Passed=true;
                        else links.Dispose();
                    }
                }
            }

            internal void Finish()
            {
                list.Dispose();
                var summary=Task.Run(()=>ReadOutput(worker.StandardOutput));
                var limit=elapsed.ElapsedMilliseconds+15000;
                while(!worker.WaitForExit(250)){
                    Poll("Verifica del riepilogo",false);
                    if(elapsed.ElapsedMilliseconds>=limit)throw new TimeoutException();
                }
                AwaitSweep(Task.WhenAll(summary,errors),stop,3000,()=>Poll("Verifica del riepilogo",false));
                stop.ThrowIfCancellationRequested();
                Require(!uncertain && String.IsNullOrWhiteSpace(errors.Result) &&
                    worker.ExitCode==(alerts==0?0:1) && ValidSweepSummary(summary.Result,sent,alerts));
            }

            public void Dispose()
            {
                stopWorker.Dispose();
                if(list!=null)list.Dispose();
                if(worker!=null){
                    StopProcess();
                    worker.WaitForExit(3000);
                    worker.Dispose();
                }
            }
        }

        // A limit or encrypted archive is an alert in ClamAV's own totals.
        // Keep it separate from detections and reconcile the worker's exit.
        internal static bool AccountVerdict(ClamResult result,string path,string detail,ref int alerts)
        {
            if(detail=="OK"){result.Scanned++;return true;}
            if(detail.Length>" FOUND".Length && detail.EndsWith(" FOUND",StringComparison.Ordinal)){
                alerts++;
                var reason=ScanLimit(detail);
                if(reason.HasValue){result.Skip(reason.Value);return true;}
                result.Scanned++;result.Detected++;
                if(result.Detected<=20){
                    // This field is local UI only. Never copy scanner output to
                    // the chat, evidence, technical summary or remote provider.
                    string name=SignatureLabel(detail);
                    result.LocalFindings+=path+Environment.NewLine+
                        (name==""?"":"Firma ClamAV · "+name+Environment.NewLine);
                }
                return true;
            }
            result.Skip(ClamSkip.EngineError);
            return false;
        }

        internal static ClamSkip? ScanLimit(string detail)
        {
            if(detail.StartsWith("Heuristics.Limits.Exceeded",StringComparison.OrdinalIgnoreCase))return ClamSkip.EngineLimit;
            if(detail.StartsWith("Heuristics.Encrypted",StringComparison.OrdinalIgnoreCase))return ClamSkip.Encrypted;
            return null;
        }

        static string SignatureLabel(string detail)
        {
            return !String.IsNullOrEmpty(detail) && Regex.IsMatch(detail,@"\A[A-Za-z0-9][A-Za-z0-9._-]{1,190} FOUND\z")?
                detail.Substring(0,detail.Length-6):"";
        }

        internal static bool EligibleFinding(string detail)
        {
            string signature=SignatureLabel(detail);
            if(signature=="")return false;
            foreach(string prefix in new[]{"Heuristics.","PUA.","BC.Heuristics."})
                if(signature.StartsWith(prefix,StringComparison.OrdinalIgnoreCase))return false;
            return !signature.EndsWith(".UNOFFICIAL",StringComparison.OrdinalIgnoreCase);
        }

        internal static bool ValidSweepSummary(string text,int sent,int alerts)
        {
            return sent>0 && alerts>=0 && alerts<=sent && !String.IsNullOrEmpty(text) &&
                !Regex.IsMatch(text,@"(?i)\b(ERROR|WARNING|FOUND|SKIPPED|FAILED)\b") &&
                Regex.Matches(text,@"(?m)^(?:Known viruses|Engine version|Scanned directories|Scanned files|Infected files):").Count==5 &&
                Regex.IsMatch(text,@"(?m)^Known viruses: [1-9][0-9]{6,8}\r?$") &&
                Regex.IsMatch(text,@"(?m)^Engine version: "+Regex.Escape(Version)+@"\r?$") &&
                Regex.IsMatch(text,@"(?m)^Scanned directories: 0\r?$") &&
                Regex.IsMatch(text,@"(?m)^Scanned files: "+Number(sent)+@"\r?$") &&
                Regex.IsMatch(text,@"(?m)^Infected files: "+Number(alerts)+@"\r?$");
        }
    }
}
