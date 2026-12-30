using System;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;

namespace KernAid.Portable
{
    // One fixed sibling image, hash pinned in this build. No path, plan,
    // command, prompt, credentials or environment data from model output.
    internal static class MaintenanceLink
    {
#if KERNAID_CHAT_TRIAL
        internal static bool Included {get{return TrialChat.OnDisc();}}
#else
        internal static bool Included {get{return typeof(MaintenanceLink).Assembly.GetManifestResourceInfo("Broker.sha256")!=null;}}
#endif
        static string Pinned()
        {
            using(var f=typeof(MaintenanceLink).Assembly.GetManifestResourceStream("Broker.sha256"))
            using(var r=new StreamReader(f,Encoding.ASCII))return r.ReadToEnd().Trim();
        }
        internal static void Verify(string path,Stream file)
        {
            if(!Included || Path.GetFileName(path)!="KernAid.Maintenance.exe" || File.Exists(path+".config") ||
                Directory.Exists(path+".local") || File.Exists(path+".local"))throw new InvalidDataException();
            for(string p=path;!String.IsNullOrEmpty(p);p=Path.GetDirectoryName(p))
                if((File.GetAttributes(p)&FileAttributes.ReparsePoint)!=0)throw new InvalidDataException();
            using(var sha=SHA256.Create()){
                var digest=BitConverter.ToString(sha.ComputeHash(file)).Replace("-","").ToLowerInvariant();
                if(digest!=Pinned())throw new InvalidDataException();
            }
        }
#if !KERNAID_DIAGNOSIS_ONLY
        // Unelevated local operations retain both files throughout the action.
        // Match AutomaticPipe's offline verification and the GUI broker pin.
        internal static T WithSignedPair<T>(Func<T> operation)
        {
            string path=typeof(MaintenanceLink).Assembly.Location;
            string folder=Path.GetDirectoryName(path);
            Require(Included && Path.IsPathRooted(path) && !path.StartsWith(@"\\",StringComparison.Ordinal) &&
                String.Equals(Path.GetFileName(path),"KernAid.exe",StringComparison.OrdinalIgnoreCase));
            using(var self=Process.GetCurrentProcess())
                Require(String.Equals(self.MainModule.FileName,path,StringComparison.OrdinalIgnoreCase));
            var type=new DriveInfo(Path.GetPathRoot(path)).DriveType;
            Require(type==DriveType.Fixed || type==DriveType.Removable || type==DriveType.CDRom);
            string sibling=Path.Combine(folder,"KernAid.Maintenance.exe");
            for(string p=folder;!String.IsNullOrEmpty(p);p=Path.GetDirectoryName(p))
                Require((File.GetAttributes(p)&FileAttributes.ReparsePoint)==0);
            using(var app=LockImage(path))
            using(var broker=LockImage(sibling)) {
                Verify(sibling,broker);
                broker.Position=0;
                Require(VerifiedSigner(app).SequenceEqual(VerifiedSigner(broker)));
                return operation();
            }
        }
        static void Require(bool valid)
        {
            if(!valid)throw new InvalidDataException();
        }
        static FileStream LockImage(string path)
        {
            Require((File.GetAttributes(path)&FileAttributes.ReparsePoint)==0);
            foreach(string extra in new[]{path+".config",path+".local"}) {
                try { File.GetAttributes(extra);throw new InvalidDataException(); }
                catch(FileNotFoundException) {}
            }
            return new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
        }

        // Inspect the signer that Windows actually verified, not a certificate
        // separately parsed from a potentially multi-signed executable. Never
        // load a caller assembly or follow a network URL during this check.
        [StructLayout(LayoutKind.Sequential)]
        struct TrustFile
        {
            internal uint Size;
            internal IntPtr Name,Handle,Subject;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct TrustData
        {
            internal uint Size;
            internal IntPtr Policy,Sip;
            internal uint UI,Revocation,Choice;
            internal IntPtr File;
            internal uint Action;
            internal IntPtr State,Url;
            internal uint Flags,Context;
            internal IntPtr Signature;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct ProviderCertificate
        {
            internal uint Size;
            internal IntPtr Context;
        }
        static byte[] VerifiedSigner(FileStream image)
        {
            var action=new Guid("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");
            var file=new TrustFile {Size=(uint)Marshal.SizeOf(typeof(TrustFile)),Handle=image.SafeFileHandle.DangerousGetHandle()};
            var data=new TrustData { Size=(uint)Marshal.SizeOf(typeof(TrustData)),
                UI=2, Choice=1, Action=1, Flags=0x1000 }; // none, file, verify, cache only
            try {
                file.Name=Marshal.StringToCoTaskMemUni(image.Name);
                data.File=Marshal.AllocCoTaskMem((int)file.Size);
                Marshal.StructureToPtr(file,data.File,false);
                Require(WinVerifyTrust(new IntPtr(-1),ref action,ref data)==0 && data.State!=IntPtr.Zero);
                IntPtr provider=WTHelperProvDataFromStateData(data.State);
                Require(provider!=IntPtr.Zero);
                IntPtr signer=WTHelperGetProvSignerFromChain(provider,0,false,0);
                Require(signer!=IntPtr.Zero);
                IntPtr raw=WTHelperGetProvCertFromChain(signer,0);
                Require(raw!=IntPtr.Zero && Marshal.ReadInt32(raw)>=Marshal.SizeOf(typeof(ProviderCertificate)));
                var verified=(ProviderCertificate)Marshal.PtrToStructure(raw,typeof(ProviderCertificate));
                Require(verified.Context!=IntPtr.Zero);
                using(var leaf=new X509Certificate2(verified.Context))return leaf.RawData;
            } finally {
                if(data.State!=IntPtr.Zero) {
                    data.Action=2; // WTD_STATEACTION_CLOSE
                    WinVerifyTrust(new IntPtr(-1),ref action,ref data);
                }
                Marshal.FreeCoTaskMem(data.File);
                Marshal.FreeCoTaskMem(file.Name);
                GC.KeepAlive(image);
            }
        }
        [DllImport("wintrust.dll",ExactSpelling=true)] static extern int WinVerifyTrust(IntPtr window,ref Guid action,ref TrustData data);
        [DllImport("wintrust.dll",ExactSpelling=true)] static extern IntPtr WTHelperProvDataFromStateData(IntPtr state);
        [DllImport("wintrust.dll",ExactSpelling=true)] static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr provider,uint index,bool counter,uint counterIndex);
        [DllImport("wintrust.dll",ExactSpelling=true)] static extern IntPtr WTHelperGetProvCertFromChain(IntPtr signer,uint index);
#endif
        internal static string Result(int status)
        {
            switch(status) {
                case 71: return "Applied";
                case 72: return "Restored";
                case 73: return "Conflict";
                case 74: return "Pending";
                case 75: return "Failed";
                case 76: return "StopObserved1061";
                default: return "";
            }
        }
        // A technician can open a specific review. Never interpolate
        // the request, an observed service name, or any provider response.
        internal static string ViewArgument(string view)
        {
            switch(view) {
                case "": return "";
                case "audio": return "--review-audio";
                case "scanner": return "--review-scanner";
                case "search": return "--review-search";
                case "resume_search": return "--review-resume-search";
                case "resume_audio": return "--review-resume-audio";
                case "resume_spooler": return "--review-resume-spooler";
                case "enable_link": return "--review-ethernet";
                case "update_proxy": return "--review-update-proxy";
                case "image_backup": return "--review-integrity-backup";
                case "integrity_sfc": return "--review-integrity-sfc";
                case "integrity_dism": return "--review-integrity-dism";
                case "integrity_both": return "--review-integrity-both";
                case "drivers": return "--review-driver-cache";
                case "online": return "--review-driver-online";
                default: return null;
            }
        }
        // A service review runs in its own pinned child, with no tab for any
        // other operation. Never turn its exit status into an authorization.
        internal sealed class Handoff
        {
            public readonly string Result,Note,IntegrityHeadline;
            public readonly bool Matched,Uncertain;
            internal readonly bool Invalidate;
            internal Handoff(string result="",bool matched=false,string note="",bool uncertain=false,
                string integrityHeadline="",bool invalidate=false)
            {
                Result=result;Matched=matched;Note=note;Uncertain=uncertain;
                IntegrityHeadline=integrityHeadline;Invalidate=invalidate || Uncertain || Result!="";
            }
        }
        static Handoff Unconfirmed()
        {
            return new Handoff(uncertain:true,note:"Esito non verificabile. Apri Manutenzione e controlla Registro e ripristino prima di riprovare.");
        }
        // A full-auto launch is distinct from a manual review. There is no
        // operation, plan, prompt or token on the command line. The one server
        // instance is bound to the exact child returned by Windows elevation.
        internal static byte AutoView(string view)
        {
            switch(view) {
                case "audio": return 81;
                case "scanner": return 82;
                case "search": return 83;
                case "resume_search": return 84;
                case "resume_audio": return 85;
                case "resume_spooler": return 86;
                case "enable_link": return 87;
                case "update_proxy": return 88;
                case "integrity_sfc": return 91;
                case "integrity_dism": return 92;
                case "integrity_both": return 93;
                default: return 0;
            }
        }

        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool GetNamedPipeClientProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe,out uint id);

        static NamedPipeServerStream LocalChannel(string nonce)
        {
            var acl=new PipeSecurity();
            acl.SetAccessRuleProtection(true,false);
            acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid,null),
                PipeAccessRights.FullControl,AccessControlType.Deny));
            using(var owner=WindowsIdentity.GetCurrent())
                acl.AddAccessRule(new PipeAccessRule(owner.User,PipeAccessRights.FullControl,AccessControlType.Allow));
            foreach(var kind in new[]{WellKnownSidType.BuiltinAdministratorsSid,WellKnownSidType.LocalSystemSid})
                acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(kind,null),PipeAccessRights.ReadWrite,AccessControlType.Allow));
            return new NamedPipeServerStream("KernAid.FullAuto."+nonce,PipeDirection.InOut,1,
                PipeTransmissionMode.Byte,PipeOptions.Asynchronous,1024,1024,acl);
        }
        internal static bool AcceptFrame(byte expected,byte[] frame)
        {
            if(!(expected>=81 && expected<=88 || expected>=91 && expected<=93) ||
                frame==null || frame.Length!=33 || frame[0]!=expected)return false;
            for(int i=1;i<frame.Length;i++)if(frame[i]!=0)return true;
            return false;
        }
        static bool Peer(NamedPipeServerStream pipe,Process child)
        {
            uint id;
            return !child.HasExited && GetNamedPipeClientProcessId(pipe.SafePipeHandle,out id) && id==(uint)child.Id;
        }
        static async Task<bool> ReadPlan(NamedPipeServerStream pipe,byte[] frame,byte code,Process child)
        {
            await pipe.WaitForConnectionAsync();
            if(!Peer(pipe,child))return false;
            await pipe.WriteAsync(new byte[]{code},0,1);
            for(int i=0;i<frame.Length;) {
                int count=await pipe.ReadAsync(frame,i,frame.Length-i);
                if(count<=0)return false;
                i+=count;
            }
            return AcceptFrame(code,frame) && Peer(pipe,child);
        }
        internal static Handoff AutomaticResult(string view,int status,bool authorized)
        {
            int code=AutoView(view);
            if(code==0)return Unconfirmed();
            if(!authorized && (status==79005 || status==code*1000+5))
                return new Handoff(note:"Collegamento automatico non convalidato. Controlla la firma della coppia di eseguibili. Nessuna modifica.");
            if(code>=91) {
                int step=status-(89300+(code-91)*100);
                if(!authorized && (status==0 || status==89003 || step==1 || step==2))
                    return IntegrityNotice(status);
                return authorized && step>=1 && step<=5 ? IntegrityNotice(status) : Unconfirmed();
            }
            var result=Decode(view,status);
            if(!authorized && result.Result!="")return Unconfirmed();
            return result;
        }
        internal static async Task<Handoff> ApplyAutomatic(string view,Func<bool> current,CancellationToken cancel)
        {
            var code=AutoView(view);
            var stopped=new Handoff(note:"Intervento automatico non avviato. Ripeti il controllo o apri Manutenzione.");
            if(code==0 || !Included || cancel.IsCancellationRequested || !current())return stopped;
            bool sent=false;
            try {
                string path=Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"KernAid.Maintenance.exe");
                if(!Path.IsPathRooted(path) || path.StartsWith(@"\\"))return stopped;
                string nonce=Guid.NewGuid().ToString("N");
                using(var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read))
                using(var channel=LocalChannel(nonce))
                using(var self=Process.GetCurrentProcess()) {
                    Verify(path,file);
                    if(cancel.IsCancellationRequested || !current())return stopped;
                    var info=new ProcessStartInfo {FileName=path,UseShellExecute=true,Verb="runas",
                        WorkingDirectory=Environment.SystemDirectory,Arguments="--auto "+nonce+" "+self.Id.ToString(System.Globalization.CultureInfo.InvariantCulture)};
                    using(var child=await Task.Run(()=>Process.Start(info))) {
                        if(child==null)return stopped;
                        var exited=Task.Run(()=>child.WaitForExit());
                        var frame=new byte[33];
                        var request=ReadPlan(channel,frame,code,child);
                        var expiry=Task.Delay(TimeSpan.FromSeconds(code>=91?600:150),cancel);
                        var ready=await Task.WhenAny(request,exited,expiry);
                        bool valid=false;
                        if(ready==request) {
                            try {valid=await request;}catch(IOException){}
                        }
                        if(valid && !expiry.IsCompleted && !cancel.IsCancellationRequested &&
                           current() && Peer(channel,child)) {
                            // Commit exactly this prepared plan. After sending
                            // the frame, observe the receipt even on user stop.
                            sent=true;
                            await channel.WriteAsync(frame,0,frame.Length);
                        } else {
                            channel.Dispose();
                            if(ready!=request)ObserveClosed(request);
                        }
                        // Keep the images and session pinned through native servicing.
                        if(sent && code>=91) {
                            await exited;
                            return AutomaticResult(view,child.ExitCode,true);
                        }
                        var bound=Task.Delay(TimeSpan.FromSeconds(sent?240:12));
                        if(await Task.WhenAny(exited,bound)!=exited)return sent?Unconfirmed():stopped;
                        await exited;
                        return AutomaticResult(view,child.ExitCode,sent);
                    }
                }
            } catch(System.ComponentModel.Win32Exception e) {
                if(!sent && e.NativeErrorCode==1223)return new Handoff(note:"Autorizzazione di Windows annullata. Nessuna modifica.");
            } catch(IOException){}catch(UnauthorizedAccessException){}catch(InvalidOperationException){}
              catch(Exception){return sent?Unconfirmed():stopped;}
            return sent?Unconfirmed():stopped;
        }
        static async void ObserveClosed(Task pending)
        {
            // Disposal cancels outstanding I/O. A late reply cannot reach
            // the authorization branch and must never hold the UI open.
            try {await pending.ConfigureAwait(false);} catch(Exception){}
        }
        // This is a notice from a manual console, not a case-bound receipt.
        // Recovery can resume a different scope. Use the original operation
        // reported by the child, never the one requested in the current turn.
        static Handoff IntegrityNotice(int status)
        {
            if(status==0)return new Handoff(integrityHeadline:"Manutenzione chiusa",note:"Nessun nuovo esito comunicato. Se c’è un intervento in sospeso, controlla il registro prima di riprovare.");
            if(status==89003)return new Handoff(integrityHeadline:"Intervento precedente da controllare",uncertain:true,
                note:"Conserva il disco di backup e salva il rapporto tecnico. Riapri KernAid e controlla il registro in Manutenzione prima di intervenire.");
            if(status==89071 || status==89076)return new Handoff(integrityHeadline:"Immagine di sistema · solo backup",
                note:(status==89071 ? "Immagine di sistema creata." : "Immagine esistente riletta.")+
                    " Verifica ripristino e avvio in un ambiente separato. Nessuna riparazione richiesta.");
            if(status>=89101 && status<=89104 || status>=89201 && status<=89204){
                var subject=status<89200 ? "File protetti · SFC" : "Archivio componenti · DISM";
                string finding=status%100==1 ? "Nessun danno rilevato dal controllo." :
                    status%100==2 ? "Rilevati danni. Per correggerli prepara il disco di backup e verifica il piano." :
                    status%100==3 ? "È richiesto un riavvio. Ripeti la verifica in una nuova sessione." :
                    "Esito non confermato. Controlla i registri di Windows prima di riprovare.";
                return new Handoff(integrityHeadline:"Solo controllo · "+subject,note:finding+" "+subject+". Nessuna riparazione richiesta.");
            }
            if(status>=89301 && status<=89506){
                string subject=status<89400 ? "SFC" : status<89500 ? "DISM" : "DISM e SFC";
                switch(status%100){
                    case 1:return new Handoff(integrityHeadline:"Nessuna riparazione necessaria",note:subject+" · Il controllo più recente non rileva danni. Nessuna riparazione avviata.");
                    case 2:return new Handoff(integrityHeadline:"Riparazione non avviata",note:subject+" · Piano non confermato o prerequisiti insufficienti. Controlla le indicazioni in Manutenzione.");
                    case 3:return new Handoff(integrityHeadline:"Esito da accertare",uncertain:true,
                        note:subject+" · Conserva l’immagine e salva il rapporto tecnico. Riapri KernAid e verifica il registro in Manutenzione prima di riprovare.");
                    case 4:return new Handoff(integrityHeadline:"Ripristino necessario",invalidate:true,
                        note:subject+" · Conserva il disco di backup e salva il rapporto tecnico. Riapri KernAid e verifica l’immagine originale in Manutenzione. Salva i dati più recenti prima del ripristino manuale in WinRE.");
                    case 5:return new Handoff(integrityHeadline:"Riavvio e verifica richiesti",invalidate:true,
                        note:subject+" · L’intervento resta aperto. Salva il rapporto tecnico. Riavvia Windows, ricollega e sblocca il disco dell’immagine e riapri Manutenzione dalla chiavetta per verificare il risultato.");
                    case 6:return new Handoff(integrityHeadline:"Verifica dopo il riavvio completata",invalidate:true,
                        note:subject+" · Manutenzione ha verificato l’intervento precedente dopo il riavvio. Prova la funzione che dava problemi. Conserva l’immagine.");
                }
            }
            return Unconfirmed();
        }
        internal static Handoff Decode(string view,int status)
        {
            if(ViewArgument(view)==null)return new Handoff();
            if(view=="enable_link" || view=="update_proxy") {
                int start=view=="enable_link"?87000:88000;
                if(status>=start+71 && status<=start+75)return new Handoff(Result(status-start),true);
                if(status==start+4)return new Handoff(note:"Piano non applicato. Configurazione invariata.");
                return Unconfirmed();
            }
            if(view=="image_backup" || view=="integrity_sfc" || view=="integrity_dism" || view=="integrity_both")
                return IntegrityNotice(status);
            if(view=="audio" || view=="scanner" || view=="search" || view=="resume_search" || view=="resume_audio" || view=="resume_spooler") {
                int basis=view=="audio"?81000:view=="scanner"?82000:view=="search"?83000:view=="resume_search"?84000:view=="resume_audio"?85000:86000;
                if(status>=basis+71 && status<=basis+76)
                    return new Handoff(Result(status-basis),true);
                if(status==basis+1)return new Handoff(note:"Il servizio è già in esecuzione. Verifica la funzione sul PC.");
                if(status==basis+2)return new Handoff(note:"Servizio non idoneo all’avvio controllato. Configurazione invariata.");
                if(status==basis+3)return Unconfirmed();
                if(status==basis+4)return new Handoff(note:"Piano non approvato. Nessun avvio richiesto.");
                return Unconfirmed();
            }
            string result=Result(status);
            return status!=0 && result=="" ? Unconfirmed() : new Handoff(result);
        }
        public static Task<string> Open(Window owner) { return Open(owner,""); }
        public static async Task<string> Open(Window owner,string view)
        {
            return (await OpenReview(owner,view)).Result;
        }
        public static async Task<Handoff> OpenReview(Window owner,string view,bool direct=false,bool askBeforeOpening=true)
        {
#if KERNAID_CHAT_TRIAL
            // This disc has no general maintenance executable. Only the automatic
            // executor may ask the running trial to present its one fixed plan.
            if(!direct || view!="trial" || !Included)return new Handoff();
            owner.IsEnabled=false;
            try {return await Task.Run(()=>TrialChat.Request());}
            finally {owner.IsEnabled=true;}
#else
            string argument=ViewArgument(view);
            if(!Included || argument==null || (direct && argument.Length==0))return new Handoff();
            if(!direct && askBeforeOpening && MessageBox.Show(owner,
                "Si aprirà un componente separato con autorizzazione amministratore. La chat non avrà accesso ai privilegi. Ogni modifica richiede un piano e una conferma locale.\n\nVersione sperimentale. Usa esclusivamente su Windows di prova con un backup indipendente. Aprire la manutenzione?",
                "KernAid   /   Manutenzione",MessageBoxButton.YesNo,MessageBoxImage.Warning,MessageBoxResult.No)!=MessageBoxResult.Yes)
                return new Handoff(note:"Manutenzione non aperta.");
            bool started=false;
            try {
                string dir=AppDomain.CurrentDomain.BaseDirectory;
                string path=Path.Combine(dir,"KernAid.Maintenance.exe");
                if(!Path.IsPathRooted(path) || path.StartsWith(@"\\")) throw new InvalidDataException();
                using(var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read)) {
                    Verify(path,file);
                    var info=new ProcessStartInfo {FileName=path,Arguments=argument,UseShellExecute=true,
                        WorkingDirectory=Environment.SystemDirectory,Verb="runas"};
                    bool signedReview=direct && (view=="integrity_sfc" || view=="integrity_dism" || view=="integrity_both");
#if KERNAID_DIAGNOSIS_ONLY
                    if(signedReview)return new Handoff(note:"Questa edizione è riservata alla diagnosi.");
                    using(var proc=Process.Start(info)) {
#else
                    using(var proc=signedReview ? WithSignedPair(()=>Process.Start(info)) : Process.Start(info)) {
#endif
                        started=true;
                        owner.IsEnabled=false;
                        try {
                            await Task.Run(()=>proc.WaitForExit());
                            return Decode(view,proc.ExitCode);
                        } finally { owner.IsEnabled=true; }
                    }
                }
            } catch(System.ComponentModel.Win32Exception) {
                if(started)return Unconfirmed();
                MessageBox.Show(owner,"Avvio annullato o autorizzazione amministratore non disponibile.","KernAid");
            } catch {
                if(started)return Unconfirmed();
                MessageBox.Show(owner,"Il componente non è disponibile o non corrisponde a questa versione. Usa la cartella di prova originale.","KernAid");
            }
            return new Handoff(note:"Manutenzione non avviata o esito non disponibile. Verifica il registro.");
#endif
        }
    }
}
