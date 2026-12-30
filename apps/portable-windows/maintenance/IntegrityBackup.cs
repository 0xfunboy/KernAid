using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Management;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace KernAid.Maintenance
{
    // One typed backup under the console's Store.Lock. An existing image is
    // evidence only. A repair callback can run only inside the same attempt
    // that created, read back and durably recorded a fresh image.
    internal sealed class IntegrityBackup
    {
        const string Unsupported="Servono Windows x64, Backup di Windows e un solo disco GPT interno con avvio e sistema sullo stesso disco.";
        const string Target="Serve un disco separato e dedicato, sano, GPT con un solo volume dati NTFS, non condiviso e BitLocker sbloccato.";
        const string Encrypted="Il disco deve essere completamente cifrato con BitLocker, con protezione attiva e volume sbloccato.";
        const string RecoveryKey="Serve una password di ripristino BitLocker già configurata e custodita a parte. Non comunicarla a KernAid.";
        const string Occupied="Il disco contiene già dati. Per una nuova copia scegli un disco vuoto. Se hai già creato un’immagine, usa «Verifica immagine esistente».";
        const string BackupFailed="[IMG-01] Backup di Windows non confermato. Controlla lo stato di wbadmin prima di scollegare il disco.";
        const string VersionsFailed="[IMG-02] Impossibile identificare una sola versione del backup. Conserva il supporto e controlla il catalogo.";
        const string ItemsFailed="[IMG-03] Inventario dei volumi di Windows incompleto o illeggibile. Controlla il catalogo della copia.";
        const string CoverageFailed="[IMG-04] La copia non dimostra la presenza dei volumi critici di Windows. Conserva il disco e verifica l’immagine.";
        const string Unproved="[IMG-05] Rilettura delle immagini VHDX non riuscita. Conserva il supporto e verifica il backup.";
        const string WriteFailed="[IMG-06] Registrazione della copia sul PC non riuscita. Conserva il disco e controlla Backup di Windows.";
        const string Missing="[IMG-07] Manca una ricevuta completa su questo PC. Se la copia è stata interrotta, conserva il disco e controlla Backup di Windows.";
        const string Unreadable="[IMG-07] Ricevuta non leggibile. Usa lo stesso account Windows usato per creare l’immagine.";
        const string Mismatch="[IMG-07] La copia non corrisponde alla ricevuta originale. Conserva il supporto e verifica il backup prima di intervenire.";
        const string Drift="[IMG-08] Computer, programma o disco cambiato. Nessun nuovo tentativo automatico.";
        const string Storage=@"root\Microsoft\Windows\Storage";
        const string Basic="EBD0A0A2-B9E5-4433-87C0-68B6B72699C7";
        const string Reserved="E3C9E316-0B5C-4DB8-817D-F92DF00215AE";
        const long GiB=1024L*1024L*1024L;
        readonly string id,key,toolDigest,computer,targetId,source,arguments,stamp,medium,origin;
        readonly string recoverySet;
        readonly char letter;
        readonly long at;
        int consumed;
        Action liveRecheck;
        int ownerThread;
        internal readonly string Review;
        internal string BackupId {get{return ContentHash(Review);}}
        static string ContentHash(string text){return Check.Digest(Encoding.UTF8.GetBytes(text));}

        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern bool GetVolumeNameForVolumeMountPoint(string path,StringBuilder result,int length);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern uint GetFinalPathNameByHandle(SafeFileHandle h,StringBuilder name,int length,uint flags);
        [DllImport("sfc.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
        static extern bool SfcIsFileProtected(IntPtr handle,string path);
        static string Tool {get{return Path.Combine(Environment.SystemDirectory,"wbadmin.exe");}}
        static string Number(long n){return n.ToString(CultureInfo.InvariantCulture);}
        internal static char Destination(char drive,string windows)
        {
            Check.Require((drive>='a' && drive<='z') || (drive>='A' && drive<='Z'),"Inserisci una lettera da A a Z.");
            Check.Require(Regex.IsMatch(windows??"",@"\A[A-Z]:\\\z"),Unsupported);
            char selected=Char.ToUpperInvariant(drive);
            Check.Require(selected!=windows[0],selected+": contiene Windows. Scegli un disco USB fisico separato.");
            return selected;
        }
        static string Volume(char drive)
        {
            Check.Require(drive>='A' && drive<='Z',Target);
            var value=new StringBuilder(70);
            Check.Require(GetVolumeNameForVolumeMountPoint(drive+@":\",value,value.Capacity),
                "Volume "+drive+": non disponibile. Controlla la lettera e lo sblocco del disco.");
            return Canonical(value.ToString());
        }
        internal static string Canonical(string path)
        {
            Guid value;
            if(path==null || path.Length!=49 || !path.StartsWith(@"\\?\Volume",StringComparison.OrdinalIgnoreCase) ||
                path[48]!='\\' || !Guid.TryParseExact(path.Substring(10,38),"B",out value) || value==Guid.Empty)
                throw new Refusal(Target);
            return @"\\?\Volume"+value.ToString("B");
        }
        internal static string Command(string os,string target)
        {
            Check.Require(Regex.IsMatch(os??"",@"\A[A-Z]:\z") && Canonical(target+"\\")==target,Target);
            return "start backup -backupTarget:"+target+" -include:"+os+" -allCritical -vssCopy -quiet";
        }

        static string Digest(Stream stream) {using(var sha=SHA256.Create())return Check.Hex(sha.ComputeHash(stream));}
        static FileStream OpenTool()
        {
            Check.Require(Environment.Is64BitProcess && File.Exists(Tool) && Path.IsPathRooted(Tool) &&
                String.Equals(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),"System32"),
                    Environment.SystemDirectory,StringComparison.OrdinalIgnoreCase),Unsupported);
            Store.Plain(Directory.GetParent(Environment.SystemDirectory).FullName);Store.Plain(Environment.SystemDirectory);Store.Plain(Tool);
            var lease=new FileStream(Tool,FileMode.Open,FileAccess.Read,FileShare.Read);
            try {
                var owner=File.GetAccessControl(Tool).GetOwner(typeof(SecurityIdentifier)).Value;
                Check.Require(owner=="S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" &&
                    SfcIsFileProtected(IntPtr.Zero,Tool) && lease.Length>0 && lease.Length<64*1024*1024,Unsupported);
                return lease;
            } catch { lease.Dispose();throw; }
        }
        static void Query(string area,string wql,Action<ManagementObject> visit)
        {
            using(var query=new ManagementObjectSearcher(area,wql,new EnumerationOptions{
                Rewindable=false,ReturnImmediately=true,BlockSize=16,Timeout=TimeSpan.FromSeconds(15)}))
            using(var rows=query.Get()) {
                int count=0;
                foreach(ManagementObject row in rows)using(row){Check.Require(++count<=512,Unsupported);visit(row);}
            }
        }
        static uint N(ManagementBaseObject row,string field)
        {
            Check.Require(row[field]!=null,Unsupported);
            return Convert.ToUInt32(row[field],CultureInfo.InvariantCulture);
        }
        static bool Flag(ManagementBaseObject row,string field)
        {
            Check.Require(row[field] is bool,Unsupported);
            return (bool)row[field];
        }
        internal sealed class Disk
        {
            internal uint Index,Bus;
            internal string Unique,Guid;
            internal bool System,Boot,VirtualScsi;
            internal long Capacity;
            internal string Key {get{return Check.Join(Number(Index),Number(Bus),Unique,Guid,Number(Capacity));}}
        }
        static Disk ReadDisk(uint index,bool external)
        {
            Disk disk=null;
            string requirement=external?Target:Unsupported;
            Query(Storage,"SELECT * FROM MSFT_Disk WHERE Number="+Number(index),row=>{
                Check.Require(disk==null && N(row,"Number")==index && N(row,"HealthStatus")==0 &&
                    N(row,"PartitionStyle")==2 && !Flag(row,"IsReadOnly") && !Flag(row,"IsOffline") &&
                    !Flag(row,"IsClustered"),requirement);
                Guid guid;
                string unique=(row["UniqueId"] as string??"").Trim();
                if(unique.Length==0 || !Guid.TryParse(row["Guid"] as string,out guid) || guid==Guid.Empty)throw new Refusal(requirement);
                disk=new Disk { Index=index, Bus=N(row,"BusType"), Unique=unique, Guid=guid.ToString("N"),
                    System=Flag(row,"IsSystem"), Boot=Flag(row,"IsBoot"), Capacity=checked((long)(ulong)row["Size"])};
                disk.VirtualScsi=VirtualScsiDisk(disk.Bus,row["FriendlyName"] as string);
            });
            Check.Require(disk!=null,requirement);
            return disk;
        }
        static Disk Parent(char drive,string volume,bool external)
        {
            uint? parent=null;
            Query(Storage,"SELECT * FROM MSFT_Partition",row=>{
                var paths=row["AccessPaths"] as string[];
                if(paths==null || !paths.Contains(volume+"\\",StringComparer.OrdinalIgnoreCase))return;
                Check.Require(!parent.HasValue && Convert.ToChar(row["DriveLetter"],CultureInfo.InvariantCulture)==drive &&
                    !Flag(row,"IsReadOnly") && !Flag(row,"IsOffline"),Target);
                if(external)Check.Require(paths.Length==2 && paths.Contains(drive+@":\",StringComparer.OrdinalIgnoreCase),Target);
                parent=N(row,"DiskNumber");
            });
            if(!parent.HasValue)throw new Refusal(external?Target:Unsupported);
            var disk=ReadDisk(parent.Value,external);
            if(external) {
                Check.Require(disk.Bus==7 || disk.VirtualScsi,
                    "Scegli un disco USB esterno. Nelle macchine virtuali Hyper-V è ammesso anche un secondo disco SCSI o SAS virtuale dedicato.");
                int data=0,msr=0;
                Query(Storage,"SELECT * FROM MSFT_Partition WHERE DiskNumber="+Number(parent.Value),row=>{
                    Guid type;
                    if(!Guid.TryParse(row["GptType"] as string,out type) || Flag(row,"IsBoot") || Flag(row,"IsSystem"))throw new Refusal(Target);
                    if(type==new Guid(Basic))data++;
                    else if(type==new Guid(Reserved))msr++;
                    else throw new Refusal(Target);
                });
                Check.Require(data==1 && msr<=1,Target);
            }
            return disk;
        }
        internal static bool VirtualDiskName(string friendly)
        {
            return String.Equals((friendly??"").Trim(),"Msft Virtual Disk",StringComparison.OrdinalIgnoreCase);
        }
        internal static bool VirtualScsiDisk(uint bus,string friendly)
        {
            return (bus==1 || bus==10) && VirtualDiskName(friendly);
        }
        static void RequireHyperV()
        {
            int matches=0;
            Query(@"root\cimv2","SELECT * FROM Win32_ComputerSystem",row=>{
                Check.Require(++matches==1 && Flag(row,"HypervisorPresent") &&
                    String.Equals(row["Manufacturer"] as string,"Microsoft Corporation",StringComparison.OrdinalIgnoreCase) &&
                    String.Equals(row["Model"] as string,"Virtual Machine",StringComparison.OrdinalIgnoreCase),Target);
            });
            Check.Require(matches==1,Target);
        }
        internal static void RequirePrivateShare(char drive,string name,string path,uint type)
        {
            // Temporary and administrative flags can both decorate disk shares.
            // Ignore printers, devices and IPC only. An unresolved disk path
            // cannot prove that the share is outside the chosen volume.
            uint kind=type&0xffu;
            if(kind>=1 && kind<=3)return;
            Check.Require(kind==0 && Regex.IsMatch(path??"",@"\A[A-Za-z]:\\"),Target);
            if(!path.StartsWith(drive+":",StringComparison.OrdinalIgnoreCase))return;
            Check.Require(type==0x80000000u && String.Equals(name,drive+"$",StringComparison.OrdinalIgnoreCase) &&
                String.Equals(path,drive+@":\",StringComparison.OrdinalIgnoreCase),Target);
        }
        static void RequireUnshared(char drive)
        {
            Query(@"root\cimv2","SELECT * FROM Win32_Share",row=>{
                RequirePrivateShare(drive,row["Name"] as string,row["Path"] as string,N(row,"Type"));
            });
        }
        // Query opaque protector identifiers only. No password, recovery key
        // material or protector identifier is persisted in clear text.
        internal static string ProtectorSet(string[] ids)
        {
            Check.Require(ids!=null && ids.Length>=1 && ids.Length<=64,RecoveryKey);
            var canonical=new SortedSet<string>(StringComparer.Ordinal);
            foreach(var id in ids) {
                Guid guid;
                Check.Require(Guid.TryParseExact(id,"B",out guid) && guid!=Guid.Empty &&
                    canonical.Add(guid.ToString("N")),RecoveryKey);
            }
            return Check.Join(canonical.ToArray());
        }
        static string RequireEncrypted(char drive,string volume)
        {
            int matches=0;
            string recovery=null;
            Query(@"root\cimv2\Security\MicrosoftVolumeEncryption",
                "SELECT * FROM Win32_EncryptableVolume WHERE DriveLetter='"+drive+":'",row=>{
                    Check.Require(++matches==1 && Canonical(row["DeviceID"] as string)==volume && N(row,"ProtectionStatus")==1,Encrypted);
                    using(var result=row.InvokeMethod("GetConversionStatus",null,new InvokeMethodOptions{Timeout=TimeSpan.FromSeconds(15)}))
                        Check.Require(N(result,"ReturnValue")==0 && N(result,"ConversionStatus")==1 && N(result,"EncryptionPercentage")==100,Encrypted);
                    using(var input=row.GetMethodParameters("GetKeyProtectors")) {
                        input["KeyProtectorType"]=3u;
                        using(var result=row.InvokeMethod("GetKeyProtectors",input,new InvokeMethodOptions{Timeout=TimeSpan.FromSeconds(15)})) {
                            Check.Require(N(result,"ReturnValue")==0,RecoveryKey);
                            var ids=result["VolumeKeyProtectorID"] as string[];
                            if(ids!=null && ids.Length!=0)recovery=ProtectorSet(ids);
                        }
                    }
                });
            Check.Require(matches==1,Encrypted);
            return recovery;
        }
        internal static long Space(Disk os,Disk usb,long available)
        {
            Check.Require(os.System && os.Boot && os.Capacity>GiB,Unsupported);
            bool virtualPair=(os.Bus==1 || os.Bus==10) && os.VirtualScsi && usb.Bus==os.Bus && usb.VirtualScsi;
            Check.Require(virtualPair || new uint[]{3,10,11,17}.Contains(os.Bus),
                "Serve Windows su disco IDE, SAS, SATA, NVMe o su una coppia di dischi virtuali SCSI o SAS Hyper-V.");
            Check.Require((usb.Bus==7 || virtualPair) && !usb.System && !usb.Boot && os.Index!=usb.Index &&
                !String.IsNullOrWhiteSpace(os.Guid) && !String.IsNullOrWhiteSpace(usb.Guid) &&
                !String.IsNullOrWhiteSpace(os.Unique) && !String.IsNullOrWhiteSpace(usb.Unique) &&
                !String.Equals(os.Guid,usb.Guid,StringComparison.OrdinalIgnoreCase) &&
                !String.Equals(os.Unique,usb.Unique,StringComparison.OrdinalIgnoreCase),Target);
            long bound=checked(os.Capacity+Math.Max(8*GiB,os.Capacity/10));
            Check.Require(available<=usb.Capacity && available>=bound,"Spazio insufficiente. Servono almeno "+Number((bound+GiB-1)/GiB)+" GiB disponibili sul disco di backup.");
            return bound;
        }
        static void Blank(string root)
        {
            Store.Plain(root);
            foreach(var path in Directory.EnumerateFileSystemEntries(root)) {
                Store.Plain(path);
                string name=Path.GetFileName(path);
                Check.Require(Directory.Exists(path) && (File.GetAttributes(path)&FileAttributes.System)!=0 &&
                    (name=="System Volume Information" || name=="$RECYCLE.BIN"),Occupied);
                if(name=="$RECYCLE.BIN")foreach(string sid in Directory.EnumerateFileSystemEntries(path)) {
                    Store.Plain(sid);
                    Check.Require(Regex.IsMatch(Path.GetFileName(sid),@"\AS-1-[0-9-]+\z") && Directory.Exists(sid),Target);
                    foreach(string file in Directory.EnumerateFileSystemEntries(sid)) {
                        Store.Plain(file);
                        Check.Require(Path.GetFileName(file).Equals("desktop.ini",StringComparison.OrdinalIgnoreCase) &&
                            File.Exists(file) && (File.GetAttributes(file)&FileAttributes.System)!=0,Occupied);
                    }
                }
            }
        }
        IntegrityBackup(char drive,bool blank)
        {
            string windows=Path.GetPathRoot(Environment.SystemDirectory).ToUpperInvariant();
            letter=Destination(drive,windows);
            Check.Require(Environment.Is64BitOperatingSystem,Unsupported);
            source=windows.Substring(0,2);
            computer=Environment.MachineName;
            Check.Require(Regex.IsMatch(computer,@"\A[A-Za-z0-9][A-Za-z0-9-]{0,62}\z"),Unsupported);
            using(var executable=OpenTool())toolDigest=Digest(executable);
            string windowsVolume=Volume(windows[0]);
            targetId=Volume(letter);
            Check.Require(targetId!=windowsVolume,"La lettera selezionata rimanda al volume di Windows. Scegli un disco USB fisico separato.");
            var info=new DriveInfo(letter+@":\");
            Check.Require(info.IsReady,"Volume non disponibile. Controlla il collegamento e lo sblocco di BitLocker.");
            Check.Require(info.DriveType==DriveType.Fixed,"Windows deve riconoscere la destinazione come disco fisso. Usa un disco dedicato.");
            Check.Require(info.DriveFormat=="NTFS","Il disco selezionato non è NTFS. Scegli un disco esterno già preparato.");
            var disk=Parent(windows[0],windowsVolume,false);
            var usb=Parent(letter,targetId,true);
            if(usb.VirtualScsi) {
                RequireHyperV();
                Check.Require(info.VolumeLabel=="KERNAIDIMAGE","Per Hyper-V serve un secondo disco virtuale con etichetta KERNAIDIMAGE.");
            }
            RequireUnshared(letter);
            recoverySet=RequireEncrypted(letter,targetId);
            if(blank)Check.Require(recoverySet!=null,RecoveryKey);
            long bound=Space(disk,usb,blank?info.AvailableFreeSpace:usb.Capacity);
            if(blank)Blank(info.Name);
            arguments=Command(source,targetId);
            id=Guid.NewGuid().ToString("N");
            at=DateTime.UtcNow.Ticks;
            medium=Check.Join("KernAid.Image.Media.1",Store.Host(),targetId,usb.Guid,usb.Unique);
            // Survives reboot and USB letter or disk-number reassignment. The
            // stricter session key below still pins all of them during a read.
            origin=Check.Join("KernAid.Image.Origin.2",computer,windowsVolume,disk.Guid,disk.Unique,
                Number(disk.Capacity),medium,Number(usb.Capacity));
            key=Check.Join("KernAid.Image.1",Store.Host(),Hardware.Boot(),computer,windowsVolume,disk.Key,
                targetId,usb.Key,letter.ToString(),arguments,toolDigest,recoverySet??"");
            string review="Immagine di sistema prima di SFC o DISM\r\n\r\n"+
                "Computer   "+computer+"     Windows   "+source+"     Disco "+Number(disk.Index)+"\r\n"+
                "Destinazione   "+letter+":     "+(usb.VirtualScsi?(usb.Bus==10?"SAS":"SCSI")+" virtuale KERNAIDIMAGE ":"USB ")+Number(usb.Index)+"     "+Number(usb.Capacity/GiB)+" GiB\r\n"+
                "Volume   "+targetId+"\r\n\r\n"+
                "Evidenza   Backup di Windows disponibile. Disco distinto con BitLocker e NTFS. Nessuna immagine precedente ammessa.\r\n"+
                (usb.VirtualScsi?"Attenzione   I due dischi virtuali possono dipendere dallo stesso disco fisico. Controlla la separazione sul sistema host.\r\n":"")+
                "Requisiti   Alimentazione stabile, disco dedicato e chiave di recupero BitLocker già custodita separatamente. Non scollegare il disco. Annulla prima dell’avvio.\r\n"+
                "Rischio   La copia può contenere dati personali e occupare molte ore. Windows aggiorna il catalogo locale. Le nuove copie restano anche in caso di errore.\r\n"+
                "Backup   Windows e volumi critici usando VSS. Spazio minimo stimato "+Number((bound+GiB-1)/GiB)+" GiB. Le altre unità dati non sono incluse.\r\n"+
                "Verifica   Esito di Windows, versione, inventario e lettura delle immagini con SHA-256.\r\n"+
                "Ripristino   Conserva la copia anche in caso di errore. Controlla prima di intervenire che WinRE offra il ripristino da immagine. Il ripristino integrale può sovrascrivere cambiamenti successivi e richiede una decisione separata. Questa fase crea solo la copia.\r\n"+
                "Operazione   "+id;
            stamp=Check.Join(key,id,Number(at),review);
            Review=review+"\r\nImpronta   "+stamp;
        }
        internal static IntegrityBackup Preview(char drive)
        {
            Operations.CheckOutstanding();
            try {return new IntegrityBackup(drive,true);}
            catch(Refusal){throw;}
            catch {throw new Refusal("Controllo di Windows, disco o BitLocker incompleto. Nessuna copia avviata.");}
        }
        // Only local, fixed wbadmin verbs. Never round-trip untrusted lines to
        // a shell, a log, the UI or the assistant. Inspect bounded metadata.
        internal enum BackupVerb { Start,Versions,Items }
        static string Failure(BackupVerb verb)
        {
            switch(verb) {
                case BackupVerb.Start:return BackupFailed;
                case BackupVerb.Versions:return VersionsFailed;
                case BackupVerb.Items:return ItemsFailed;
                default:throw new Refusal(Drift);
            }
        }
        internal static void RequireSuccess(BackupVerb verb,bool completed,int exitCode,bool completeText)
        {
            string message=Failure(verb);
            if(!completed)throw new Refusal(message+" Tempo scaduto. Windows potrebbe essere ancora al lavoro.");
            if(exitCode!=0)throw new Refusal(message+" Esito Windows 0x"+exitCode.ToString("X8",CultureInfo.InvariantCulture)+".");
            if(!completeText)throw new Refusal(message+" Risposta oltre il limite di lettura.");
        }
        // Consume both pipes even after the bound. Never buffer a whole
        // untrusted line or expose a wbadmin path, label or diagnostic.
        internal static string Drain(TextReader reader,bool capture)
        {
            const int limit=65536;
            var result=capture?new StringBuilder():null;
            var buffer=new char[4096];
            int n;
            while((n=reader.Read(buffer,0,buffer.Length))>0) {
                if(result==null)continue;
                if(result.Length+n>limit)result=null;
                else result.Append(buffer,0,n);
            }
            if(!capture)return "";
            // P95 used OutputDataReceived, which normalized line endings.
            return result==null?null:result.ToString().Replace("\r\n","\n").Replace('\r','\n');
        }
        string Invoke(string args,BackupVerb verb)
        {
            bool writing=verb==BackupVerb.Start;
            var start=new ProcessStartInfo(Tool,args){UseShellExecute=false,WorkingDirectory=Environment.SystemDirectory,
                CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true};
            start.EnvironmentVariables.Clear();
            start.EnvironmentVariables["SystemRoot"]=Path.GetDirectoryName(Environment.SystemDirectory);
            start.EnvironmentVariables["windir"]=start.EnvironmentVariables["SystemRoot"];
            start.EnvironmentVariables["SystemDrive"]=source;
            start.EnvironmentVariables["Path"]=Environment.SystemDirectory;
            try {
                using(var p=new Process {StartInfo=start}) {
                    Check.Require(p.Start(),Failure(verb));
                    p.StandardInput.Close();
                    var stdout=p.StandardOutput;
                    var stderr=p.StandardError;
                    var output=Task.Run(()=>Drain(stdout,!writing));
                    var error=Task.Run(()=>Drain(stderr,false));
                    // Windows may continue the operation after a client timeout.
                    // Never terminate a writer or delete a partial image.
                    bool done=p.WaitForExit(writing?12*60*60*1000:120000);
                    bool read=done && Task.WaitAll(new Task[]{output,error},15000);
                    RequireSuccess(verb,done,done?p.ExitCode:0,read && output.Result!=null);
                    return output.Result;
                }
            } catch(Refusal){throw;}
            catch {throw new Refusal(Failure(verb));}
        }
        internal static string Version(string result)
        {
            var values=Regex.Matches(result??"", @"(?<![0-9])([0-9]{2}/[0-9]{2}/[0-9]{4}-[0-9]{2}:[0-9]{2})(?![0-9])");
            DateTime d;
            Check.Require(values.Count==1 && DateTime.TryParseExact(values[0].Value,
                new[]{"MM/dd/yyyy-HH:mm","dd/MM/yyyy-HH:mm"},CultureInfo.InvariantCulture,DateTimeStyles.None,out d),VersionsFailed);
            return values[0].Value;
        }
        static bool HasVolume(string os,string text)
        {
            // A filename, e.g. C:\Logs, is not a volume entry.
            return Regex.IsMatch(os??"",@"\A[A-Z]:\z") &&
                Regex.IsMatch(text??"",@"(?:\A|[\s(,])"+Regex.Escape(os)+@"\\?(?=[\s),;]|\z)",
                    RegexOptions.IgnoreCase|RegexOptions.CultureInvariant);
        }
        internal static string Catalog(string os,string text)
        {
            // Keep the P95 receipt digest independent of the structural checks.
            Check.Require(HasVolume(os,text),ItemsFailed);
            return Check.Join(text.Replace("\r\n","\n").Trim());
        }
        internal static void RequireCoverage(string os,string text,int images)
        {
            Check.Require(images>=2 && images<=32,CoverageFailed);
            Check.Require(!String.IsNullOrEmpty(text) && text.Length<=65536 && text.IndexOf('\0')<0,ItemsFailed);
            // On GPT, wbadmin lists EFI separately without a Volume ID.
            // Each remaining volume (including WinRE when present) has an
            // assignment to a GUID and a following mount description. Avoid
            // matching localized field labels, quoted volume names and the
            // optional historical mount in parentheses.
            var rows=text.Split(new[]{'\n','\r'},StringSplitOptions.RemoveEmptyEntries)
                .Select(s=>s.Trim()).Where(s=>s.Length>0).ToArray();
            int efi=0,windows=0;
            var volumes=new HashSet<Guid>();
            foreach(string row in rows) {
                if(row.IndexOfAny(new[]{'=','\'','"','{','}',':','\\','/','«','»','“','”'})<0 &&
                    Regex.IsMatch(row,@"(?<![A-Z0-9])EFI(?![A-Z0-9])",RegexOptions.CultureInvariant|RegexOptions.IgnoreCase))
                    efi++;
            }
            Check.Require(efi==1,CoverageFailed);
            for(int i=0;i<rows.Length;i++) {
                int separator=rows[i].IndexOf('=');
                if(separator<1)continue;
                string value=rows[i].Substring(separator+1).Trim();
                if(!value.StartsWith("{",StringComparison.Ordinal))continue;
                Guid id;
                Check.Require(Guid.TryParseExact(value,"B",out id) && id!=Guid.Empty &&
                    volumes.Add(id) && volumes.Count<=31 && i+1<rows.Length,ItemsFailed);
                string mount=Regex.Replace(rows[i+1],@"'[^']*'|""[^""]*""|«[^»]*»|“[^”]*”"," ");
                int history=mount.IndexOf('(');
                if(history>=0)mount=mount.Substring(0,history);
                Check.Require(mount.Length>0 && mount.IndexOfAny(new[]{'=','{','}','\'','"'})<0,ItemsFailed);
                if(HasVolume(os,mount))windows++;
            }
            Check.Require(windows==1 && images==volumes.Count+1,CoverageFailed);
        }
        string Inventory(int images,out string version)
        {
            string selector=" -backupTarget:"+targetId+" -machine:"+computer;
            version=Version(Invoke("get versions"+selector,BackupVerb.Versions));
            string items=Invoke("get items -version:"+version+selector,BackupVerb.Items);
            string digest=Catalog(source,items);
            RequireCoverage(source,items,images);
            return digest;
        }
        internal static string ImageDigest(Stream stream,string path,string identity)
        {
            Check.Require(!String.IsNullOrEmpty(path) && path.EndsWith(".vhdx",StringComparison.OrdinalIgnoreCase) &&
                !String.IsNullOrEmpty(identity),Unproved);
            var header=new byte[8];
            stream.Position=0;
            long size=stream.Length;
            Check.Require(size>=1024*1024 && stream.Read(header,0,8)==8 &&
                Encoding.ASCII.GetString(header)=="vhdxfile",Unproved);
            stream.Position=0;
            string digest=Digest(stream);
            Check.Require(stream.Position==size && stream.Length==size,Unproved);
            return Check.Join(path,identity,Number(size),digest);
        }
        string[] Images()
        {
            string folder=Path.Combine(letter+@":\","WindowsImageBackup");
            Store.Plain(folder);
            folder=Path.Combine(folder,computer);
            Store.Plain(folder);
            string[] backups=Directory.EnumerateDirectories(folder,"Backup *").Take(2).ToArray();
            Check.Require(backups.Length==1,CoverageFailed);
            Store.Plain(backups[0]);
            var paths=Directory.EnumerateFiles(backups[0],"*.vhdx").Take(33).OrderBy(s=>s,StringComparer.Ordinal).ToArray();
            Check.Require(paths.Length>=2 && paths.Length<=32,CoverageFailed);
            return paths;
        }
        string CheckFile(FileStream stream,string path)
        {
            var actual=new StringBuilder(1024);
            uint length=GetFinalPathNameByHandle(stream.SafeFileHandle,actual,actual.Capacity,1);
            Check.Require(length>0 && length<actual.Capacity &&
                String.Equals(actual.ToString(),targetId+path.Substring(2),StringComparison.OrdinalIgnoreCase),Unproved);
            return Store.Identity(stream);
        }
        const string Schema="KernAid.Image.Readable.2\n";
        static string Binding(string origin,string plan)
        {
            Check.Require(!String.IsNullOrEmpty(origin) && !String.IsNullOrEmpty(plan),Unproved);
            return Schema+Check.Join(origin,plan)+"\n";
        }
        internal static void RequireBinding(string expected,string origin,string plan)
        {
            Check.Require((expected??"").StartsWith(Schema,StringComparison.Ordinal),
                "[IMG-07] Ricevuta di una versione precedente o illeggibile. Controlla la copia con Backup di Windows e conserva il supporto.");
            Check.Require(expected.StartsWith(Binding(origin,plan),StringComparison.Ordinal),Mismatch);
        }
        internal static string ReceiptHeader(string origin,string plan,string version,string catalog)
        {
            Check.Require(version==Version(version) && Regex.IsMatch(catalog??"", @"\A[a-f0-9]{64}\z"),Unproved);
            return Binding(origin,plan)+version+"\n"+catalog+"\n";
        }
        internal static string Receipt(string header,IEnumerable<string> hashes)
        {
            var items=hashes.Take(33).OrderBy(x=>x,StringComparer.Ordinal).ToArray();
            Check.Require(items.Length>=1 && items.Length<=32 && items.Distinct().Count()==items.Length &&
                items.All(x=>Regex.IsMatch(x??"", @"\A[a-f0-9]{64}\z")),Unproved);
            return header+String.Join("\n",items);
        }
        // All image handles deny write/delete sharing through final validation,
        // publication and the synchronous repair callback. The caller also
        // retains wbadmin.exe. Re-open by path before every mutation so that
        // unplugging or remapping a drive cannot satisfy a stale handle check.
        string Examine(string pending,string plan,Action<string,Action> finish)
        {
            Check.Require(new IntegrityBackup(letter,false).key==key,Drift);
            string version;
            var paths=Images();
            string catalog=Inventory(paths.Length,out version);
            string header=ReceiptHeader(origin,plan,version,catalog);
            var handles=new List<FileStream>();
            var identities=new List<string>();
            try {
                foreach(string path in paths) {
                    Store.Plain(path);
                    // Hash the full VHDX on the retained handle. Buffer the small
                    // ComputeHash reads so they don't become individual USB I/Os.
                    var stream=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read,
                        1024*1024,FileOptions.SequentialScan);
                    handles.Add(stream);
                    identities.Add(CheckFile(stream,path));
                }
                Check.Require(identities.Distinct().Count()==paths.Length,Unproved);
                var hashes=new List<string>();
                for(int i=0;i<paths.Length;i++)
                    hashes.Add(ImageDigest(handles[i],paths[i].Substring(2),identities[i]));
                Action recheck=()=>{
                    Check.Require(new IntegrityBackup(letter,false).key==key && ReadRecord(pending)==plan,Drift);
                    string finalVersion;
                    Check.Require(Inventory(paths.Length,out finalVersion)==catalog && finalVersion==version,Drift);
                    Check.Require(Images().SequenceEqual(paths),Drift);
                    for(int i=0;i<paths.Length;i++) {
                        Store.Plain(paths[i]);
                        using(var current=new FileStream(paths[i],FileMode.Open,FileAccess.Read,FileShare.Read))
                            Check.Require(CheckFile(handles[i],paths[i])==identities[i] &&
                                CheckFile(current,paths[i])==identities[i] && current.Length==handles[i].Length,Drift);
                    }
                    Check.Require(Volume(letter)==targetId,Drift);
                };
                recheck();
                finish(Receipt(header,hashes),recheck);
                return version;
            } finally {foreach(var stream in handles)stream.Dispose();}
        }
        static string ReadRecord(string file)
        {
            try {
                Store.Private(file);
                return new UTF8Encoding(false,true).GetString(ProtectedData.Unprotect(Store.Read(file),null,DataProtectionScope.CurrentUser));
            } catch {throw new Refusal(Unreadable);}
        }
        static void Record(string file,string body)
        {
            try {
                byte[] data=Encoding.UTF8.GetBytes(body);
                Store.Durable(file,ProtectedData.Protect(data,null,DataProtectionScope.CurrentUser),true);
                Check.Require(ReadRecord(file)==body,WriteFailed);
            } catch {throw new Refusal(WriteFailed);}
        }
        internal static string VerifyExisting(char drive)
        {
            Operations.CheckOutstanding();
            return VerifyImage(drive,null,null);
        }
        static bool Fingerprint(string value)
        {
            return Regex.IsMatch(value??"",@"\A[a-f0-9]{64}\z",RegexOptions.CultureInvariant);
        }
        internal static void RequireRecoveryReceipt(string origin,string plan,string receipt,string backupId,string receiptDigest)
        {
            Check.Require(Fingerprint(backupId) && Fingerprint(receiptDigest),Mismatch);
            RequireBinding(receipt,origin,plan);
            Check.Require(ContentHash(plan)==backupId && ContentHash(receipt)==receiptDigest,Mismatch);
            var parts=receipt.Split('\n');
            Check.Require(parts.Length>=6 && parts.Length<=36 &&
                Receipt(ReceiptHeader(origin,plan,parts[2],parts[3]),parts.Skip(4))==receipt,Mismatch);
        }
        // The caller already holds Store.Lock and has opened the specific
        // pending journal. Recovery is a read-only comparison. Never feed an
        // existing backup into the write path or run a system recovery command.
        internal static string VerifyForRecovery(char drive,string backupId,string receiptDigest)
        {
            Check.Require(Fingerprint(backupId) && Fingerprint(receiptDigest),Mismatch);
            return VerifyImage(drive,backupId,receiptDigest);
        }
        static string VerifyImage(char drive,string backupId,string receiptDigest)
        {
            bool readingImages=false;
            try {
                var image=new IntegrityBackup(drive,false);
                string folder=Path.Combine(Store.Home,"SystemImages");
                string pending=Path.Combine(folder,image.medium+".pending");
                string readable=Path.Combine(folder,image.medium+".readable");
                Check.Require(File.Exists(pending) && File.Exists(readable),Missing);
                Store.Private(folder);
                string plan=ReadRecord(pending);
                string expected=ReadRecord(readable);
                RequireBinding(expected,image.origin,plan);
                if(backupId!=null) {
                    Check.Require(image.recoverySet!=null,RecoveryKey);
                    RequireRecoveryReceipt(image.origin,plan,expected,backupId,receiptDigest);
                }
                using(var executable=OpenTool()) {
                    Check.Require(Digest(executable)==image.toolDigest,Drift);
                    readingImages=true;
                    string version=image.Examine(pending,plan,(actual,recheck)=>{
                        Check.Require(ReadRecord(readable)==expected,Drift);
                        Check.Require(expected==actual,Mismatch);
                    });
                    if(backupId!=null)
                        return "Copia verificata per "+image.computer+" · versione "+version+" · volume "+image.targetId+".\r\n"+
                            "Annota questi dati e salva separatamente le modifiche successive. Il ripristino integrale può sovrascriverle.\r\n"+
                            "Avvia il supporto di ripristino di Windows. In Risoluzione dei problemi → Opzioni avanzate scegli Ripristino immagine del sistema, se disponibile. "+
                            "Sblocca il backup con BitLocker. La lettera del disco può cambiare. Verifica computer, versione dell’immagine e disco di destinazione prima di confermare. "+
                            "Se non coincidono, fermati. Dopo il ripristino controlla avvio, file e applicazioni. Nessun ripristino è stato eseguito da KernAid.";
                    return "Immagine riletta su "+image.letter+": · versione "+version+
                        ". Catalogo e impronte VHDX corrispondono alla ricevuta. Verifica ripristino e avvio su un disco di prova. SFC e DISM restano sospesi.";
                }
            } catch(Refusal){throw;}
            catch {throw new Refusal(readingImages?Unproved:Unreadable);}
        }
        internal string Create()
        {
            return CreateCore(null);
        }
        internal string CreateForRepair(Action<string> withValidatedImage)
        {
            Check.Require(withValidatedImage!=null && recoverySet!=null,RecoveryKey);
            return CreateCore(withValidatedImage);
        }
        internal void RecheckForRepair()
        {
            Action verify=liveRecheck;
            Check.Require(verify!=null && ownerThread==Thread.CurrentThread.ManagedThreadId,Drift);
            try {verify();}
            catch(Refusal){throw;}
            catch {throw new Refusal(Unproved);}
        }
        string CreateCore(Action<string> withValidatedImage)
        {
            Check.Require(Interlocked.Exchange(ref consumed,1)==0,Drift);
            long age=DateTime.UtcNow.Ticks-at;
            Check.Require(age>=0 && age<TimeSpan.FromMinutes(10).Ticks,Drift);
            Operations.CheckOutstanding();
            string folder=Path.Combine(Store.Home,"SystemImages");
            try {Store.Create(folder);}
            catch {throw new Refusal(WriteFailed);}
            // A reboot or reassigned drive letter cannot reopen an image
            // destination reserved by a previous interrupted process.
            string pending=Path.Combine(folder,medium+".pending");
            string readable=Path.Combine(folder,medium+".readable");
            Check.Require(!File.Exists(pending) && !File.Exists(readable),"[IMG-07] Esiste già una richiesta per questa destinazione. Verifica Backup di Windows e conserva la copia precedente.");
            using(var executable=OpenTool()) {
                Check.Require(Digest(executable)==toolDigest && Preview(letter).key==key,Drift);
                Record(pending,Review);
                bool dispatched=false;
                try {
                    Check.Require(Preview(letter).key==key && Volume(letter)==targetId,Drift);
                    IntegrityRepair.Activity="Creazione dell’immagine di sistema · mantieni collegati i dischi";
                    Invoke(arguments,BackupVerb.Start);
                    IntegrityRepair.Activity="Rilettura del catalogo e dei volumi di backup";
                    string version=Examine(pending,Review,(body,recheck)=>{
                        Record(readable,body);
                        if(withValidatedImage==null)return;
                        var receiptDigest=ContentHash(body);
                        ownerThread=Thread.CurrentThread.ManagedThreadId;
                        liveRecheck=()=>{
                            recheck();
                            RequireRecoveryReceipt(origin,Review,ReadRecord(readable),BackupId,receiptDigest);
                        };
                        try {
                            RecheckForRepair();
                            dispatched=true;
                            withValidatedImage(body);
                        } finally {
                            liveRecheck=null;
                            ownerThread=0;
                        }
                    });
                    if(dispatched)return "Immagine verificata su "+letter+": · versione "+version+
                        ". Conserva il supporto per il ripristino, con la chiave BitLocker custodita a parte.";
                    return "Immagine creata e riletta su "+letter+": · versione "+version+
                        ". Conserva separatamente la chiave BitLocker. Avvio e ripristino da verificare su un disco di prova. SFC e DISM restano sospesi.";
                } catch(Refusal){throw;}
                catch {
                    // The repair journal owns its own failure/reconciliation
                    // state. Do not mask an operation that may already have run.
                    if(dispatched)throw;
                    throw new Refusal(Unproved+" Se Windows sta ancora scrivendo, non staccare il disco.");
                }
            }
        }
    }
}
