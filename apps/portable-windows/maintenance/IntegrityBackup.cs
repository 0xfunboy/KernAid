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
using Microsoft.Win32.SafeHandles;

namespace KernAid.Maintenance
{
    // One typed backup-only action under the console's Store.Lock. No plan
    // argument, command line, destination path or approval from the provider.
    // A readable image is evidence, never authority to run SFC or DISM.
    internal sealed class IntegrityBackup
    {
        const string Unsupported="Servono Windows x64, Backup di Windows e un solo disco GPT interno con avvio e sistema sullo stesso disco.";
        const string Target="Serve un disco USB fisico separato, sano, GPT con un solo volume dati NTFS e BitLocker sbloccato.";
        const string Encrypted="Il disco USB deve essere completamente cifrato con BitLocker, con protezione attiva e volume sbloccato.";
        const string Occupied="Il disco USB contiene già dati. Per una nuova copia scegli un disco vuoto. Se hai già creato un’immagine, usa «Verifica immagine esistente».";
        const string Missing="Manca una ricevuta completa su questo PC. Se la copia è stata interrotta, conserva il disco e controlla Backup di Windows.";
        const string Mismatch="La copia non corrisponde alla ricevuta originale. Conserva il supporto e verifica il backup prima di intervenire.";
        const string Drift="Computer, programma o disco cambiato. Nessun nuovo tentativo automatico.";
        const string Unproved="Immagine non confermata. Conserva il supporto e controlla Backup di Windows. Non usare SFC o DISM.";
        const string Storage=@"root\Microsoft\Windows\Storage";
        const string Basic="EBD0A0A2-B9E5-4433-87C0-68B6B72699C7";
        const string Reserved="E3C9E316-0B5C-4DB8-817D-F92DF00215AE";
        const long GiB=1024L*1024L*1024L;
        readonly string id,key,toolDigest,computer,targetId,source,arguments,stamp,medium,origin;
        readonly char letter;
        readonly long at;
        int consumed;
        internal readonly string Review;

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
            Check.Require(File.Exists(Tool) && Path.IsPathRooted(Tool),Unsupported);
            Store.Plain(Environment.SystemDirectory);Store.Plain(Tool);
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
            internal bool System,Boot;
            internal long Capacity;
            internal string Key {get{return Check.Join(Number(Index),Number(Bus),Unique,Guid,Number(Capacity));}}
        }
        static Disk ReadDisk(uint index,bool external)
        {
            Disk disk=null;
            string requirement=external?Target:Unsupported;
            Query(Storage,"SELECT * FROM MSFT_Disk WHERE Number="+Number(index),row=>{
                Check.Require(disk==null && N(row,"Number")==index && N(row,"HealthStatus")==0 &&
                    N(row,"PartitionStyle")==2 && !Flag(row,"IsReadOnly") && !Flag(row,"IsOffline"),requirement);
                Guid guid;
                string unique=(row["UniqueId"] as string??"").Trim();
                if(unique.Length==0 || !Guid.TryParse(row["Guid"] as string,out guid) || guid==Guid.Empty)throw new Refusal(requirement);
                disk=new Disk { Index=index, Bus=N(row,"BusType"), Unique=unique, Guid=guid.ToString("N"),
                    System=Flag(row,"IsSystem"), Boot=Flag(row,"IsBoot"), Capacity=checked((long)(ulong)row["Size"])};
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
                parent=N(row,"DiskNumber");
            });
            if(!parent.HasValue)throw new Refusal(external?Target:Unsupported);
            var disk=ReadDisk(parent.Value,external);
            if(external) {
                Check.Require(disk.Bus==7,"Il disco selezionato non risulta collegato via USB. Scegli un disco USB fisico separato.");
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
        static void RequireEncrypted(char drive,string volume)
        {
            int matches=0;
            Query(@"root\cimv2\Security\MicrosoftVolumeEncryption",
                "SELECT * FROM Win32_EncryptableVolume WHERE DriveLetter='"+drive+":'",row=>{
                    Check.Require(++matches==1 && Canonical(row["DeviceID"] as string)==volume && N(row,"ProtectionStatus")==1,Encrypted);
                    using(var result=row.InvokeMethod("GetConversionStatus",null,new InvokeMethodOptions{Timeout=TimeSpan.FromSeconds(15)}))
                        Check.Require(N(result,"ReturnValue")==0 && N(result,"ConversionStatus")==1 && N(result,"EncryptionPercentage")==100,Encrypted);
                });
            Check.Require(matches==1,Encrypted);
        }
        internal static long Space(Disk os,Disk usb,long available)
        {
            Check.Require(os.System && os.Boot && os.Capacity>GiB,Unsupported);
            Check.Require(new uint[]{3,10,11,17}.Contains(os.Bus),"Tipo di disco Windows non supportato. Serve un disco fisico interno IDE, SAS, SATA o NVMe.");
            Check.Require(usb.Bus==7 && !usb.System && !usb.Boot && os.Index!=usb.Index && usb.Guid!=os.Guid &&
                !String.Equals(os.Unique,usb.Unique,StringComparison.OrdinalIgnoreCase),Target);
            long bound=checked(os.Capacity+Math.Max(8*GiB,os.Capacity/10));
            Check.Require(available<=usb.Capacity && available>=bound,"Spazio insufficiente. Servono almeno "+Number((bound+GiB-1)/GiB)+" GiB disponibili sul disco USB.");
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
            Check.Require(info.DriveType==DriveType.Fixed,"Windows deve riconoscere il supporto USB come disco fisso. Usa un disco esterno dedicato.");
            Check.Require(info.DriveFormat=="NTFS","Il disco selezionato non è NTFS. Scegli un disco esterno già preparato.");
            var disk=Parent(windows[0],windowsVolume,false);
            var usb=Parent(letter,targetId,true);
            RequireEncrypted(letter,targetId);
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
                targetId,usb.Key,letter.ToString(),arguments,toolDigest);
            string review="Immagine di sistema prima di SFC o DISM\r\n\r\n"+
                "Computer   "+computer+"     Windows   "+source+"     Disco "+Number(disk.Index)+"\r\n"+
                "Destinazione   "+letter+":     USB "+Number(usb.Index)+"     "+Number(usb.Capacity/GiB)+" GiB\r\n"+
                "Volume   "+targetId+"\r\n\r\n"+
                "Evidenza   Backup di Windows disponibile. Disco separato con BitLocker e NTFS. Nessuna immagine precedente ammessa.\r\n"+
                "Requisiti   Alimentazione stabile, disco dedicato e chiave di recupero BitLocker già custodita separatamente. Non scollegare il disco. Annulla prima dell’avvio.\r\n"+
                "Rischio   La copia può contenere dati personali e occupare molte ore. Windows aggiorna il catalogo locale. Le nuove copie restano anche in caso di errore.\r\n"+
                "Backup   Windows e volumi critici usando VSS. Spazio minimo stimato "+Number((bound+GiB-1)/GiB)+" GiB. Le altre unità dati non sono incluse.\r\n"+
                "Verifica   Esito di Windows, versione, inventario e lettura delle immagini con SHA-256.\r\n"+
                "Ripristino   La creazione della copia non prevede annullamento o cancellazione automatica. Prima di riparare serve una prova separata di ripristino e avvio. Il piano non avvia SFC o DISM.\r\n"+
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
        string Invoke(string args,bool writing)
        {
            var start=new ProcessStartInfo(Tool,args){UseShellExecute=false,WorkingDirectory=Environment.SystemDirectory,
                CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true};
            start.EnvironmentVariables.Clear();
            start.EnvironmentVariables["SystemRoot"]=Path.GetDirectoryName(Environment.SystemDirectory);
            start.EnvironmentVariables["windir"]=start.EnvironmentVariables["SystemRoot"];
            start.EnvironmentVariables["SystemDrive"]=source;
            start.EnvironmentVariables["Path"]=Environment.SystemDirectory;
            var text=new StringBuilder();
            bool full=false;
            using(var p=new Process {StartInfo=start}) {
                p.OutputDataReceived+=(s,e)=>{if(!writing && e.Data!=null && !full){
                    if(e.Data.Length+text.Length>65536)full=true;else text.AppendLine(e.Data);
                }};
                p.ErrorDataReceived+=(s,e)=>{};
                Check.Require(p.Start(),Unproved);
                p.StandardInput.Close();
                p.BeginOutputReadLine();p.BeginErrorReadLine();
                // Windows may continue the operation after a client timeout.
                // Never terminate a writer or delete a partial image.
                Check.Require(p.WaitForExit(writing?12*60*60*1000:120000),Unproved);
                p.WaitForExit();
                Check.Require(p.ExitCode==0 && !full,Unproved);
            }
            return text.ToString();
        }
        internal static string Version(string result)
        {
            var values=Regex.Matches(result??"", @"(?<![0-9])([0-9]{2}/[0-9]{2}/[0-9]{4}-[0-9]{2}:[0-9]{2})(?![0-9])");
            DateTime d;
            Check.Require(values.Count==1 && DateTime.TryParseExact(values[0].Value,
                new[]{"MM/dd/yyyy-HH:mm","dd/MM/yyyy-HH:mm"},CultureInfo.InvariantCulture,DateTimeStyles.None,out d),Unproved);
            return values[0].Value;
        }
        internal static string Catalog(string os,string text)
        {
            // A filename, e.g. C:\Logs, is not a volume entry. Preserve a
            // digest of the complete item list without retaining its contents.
            Check.Require(Regex.IsMatch(os??"",@"\A[A-Z]:\z") &&
                Regex.IsMatch(text??"",@"(?:\A|[\s(,])"+Regex.Escape(os)+@"\\?(?=[\s),;]|\z)",
                    RegexOptions.IgnoreCase|RegexOptions.CultureInvariant),Unproved);
            return Check.Join(text.Replace("\r\n","\n").Trim());
        }
        string Inventory(out string version)
        {
            string selector=" -backupTarget:"+targetId+" -machine:"+computer;
            version=Version(Invoke("get versions"+selector,false));
            return Catalog(source,Invoke("get items -version:"+version+selector,false));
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
            Check.Require(backups.Length==1,Unproved);
            Store.Plain(backups[0]);
            var paths=Directory.EnumerateFiles(backups[0],"*.vhdx").Take(33).OrderBy(s=>s,StringComparer.Ordinal).ToArray();
            Check.Require(paths.Length>=1 && paths.Length<=32,Unproved);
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
                "Ricevuta di una versione precedente o illeggibile. Controlla la copia con Backup di Windows e conserva il supporto.");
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
        // All image handles deny write/delete sharing through final validation
        // and publication. Hold the same tool lease throughout (caller).
        string Examine(string pending,string plan,Action<string> finish)
        {
            Check.Require(new IntegrityBackup(letter,false).key==key,Drift);
            string version;
            string catalog=Inventory(out version);
            string header=ReceiptHeader(origin,plan,version,catalog);
            var paths=Images();
            var handles=new List<FileStream>();
            var identities=new List<string>();
            try {
                foreach(string path in paths) {
                    Store.Plain(path);
                    var stream=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
                    handles.Add(stream);
                    identities.Add(CheckFile(stream,path));
                }
                Check.Require(identities.Distinct().Count()==paths.Length,Unproved);
                var hashes=new List<string>();
                for(int i=0;i<paths.Length;i++)
                    hashes.Add(ImageDigest(handles[i],paths[i].Substring(2),identities[i]));
                string finalVersion;
                Check.Require(Inventory(out finalVersion)==catalog && finalVersion==version,Drift);
                Check.Require(new IntegrityBackup(letter,false).key==key && ReadRecord(pending)==plan,Drift);
                Check.Require(Images().SequenceEqual(paths),Drift);
                for(int i=0;i<paths.Length;i++)
                    Check.Require(CheckFile(handles[i],paths[i])==identities[i],Drift);
                finish(Receipt(header,hashes));
                return version;
            } finally {foreach(var stream in handles)stream.Dispose();}
        }
        static string ReadRecord(string file)
        {
            Store.Private(file);
            return new UTF8Encoding(false,true).GetString(ProtectedData.Unprotect(Store.Read(file),null,DataProtectionScope.CurrentUser));
        }
        static void Record(string file,string body)
        {
            byte[] data=Encoding.UTF8.GetBytes(body);
            Store.Durable(file,ProtectedData.Protect(data,null,DataProtectionScope.CurrentUser),true);
            Check.Require(ReadRecord(file)==body,Unproved);
        }
        internal static string VerifyExisting(char drive)
        {
            Operations.CheckOutstanding();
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
                using(var executable=OpenTool()) {
                    Check.Require(Digest(executable)==image.toolDigest,Drift);
                    string version=image.Examine(pending,plan,actual=>{
                        Check.Require(ReadRecord(readable)==expected,Drift);
                        Check.Require(expected==actual,Mismatch);
                    });
                    return "Immagine riletta su "+image.letter+": · versione "+version+
                        ". Catalogo e impronte VHDX corrispondono alla ricevuta. Verifica ripristino e avvio su un disco di prova. SFC e DISM restano sospesi.";
                }
            } catch(Refusal){throw;}
            catch(CryptographicException){throw new Refusal("Ricevuta non leggibile. Usa lo stesso account Windows usato per creare l’immagine.");}
            catch {throw new Refusal(Unproved);}
        }
        internal string Create()
        {
            Check.Require(Interlocked.Exchange(ref consumed,1)==0,Drift);
            long age=DateTime.UtcNow.Ticks-at;
            Check.Require(age>=0 && age<TimeSpan.FromMinutes(10).Ticks,Drift);
            Operations.CheckOutstanding();
            string folder=Path.Combine(Store.Home,"SystemImages");
            Store.Create(folder);
            // A reboot or reassigned drive letter cannot reopen an image
            // destination reserved by a previous interrupted process.
            string pending=Path.Combine(folder,medium+".pending");
            string readable=Path.Combine(folder,medium+".readable");
            Check.Require(!File.Exists(pending) && !File.Exists(readable),"Esiste già una richiesta per questa destinazione. Verifica Backup di Windows e conserva la copia precedente.");
            using(var executable=OpenTool()) {
                Check.Require(Digest(executable)==toolDigest && Preview(letter).key==key,Drift);
                Record(pending,Review);
                try {
                    Check.Require(Preview(letter).key==key && Volume(letter)==targetId,Drift);
                    Invoke(arguments,true);
                    string version=Examine(pending,Review,body=>Record(readable,body));
                    return "Immagine creata e riletta su "+letter+": · versione "+version+
                        ". Conserva separatamente la chiave BitLocker. Avvio e ripristino da verificare su un disco di prova. SFC e DISM restano sospesi.";
                } catch {throw new Refusal(Unproved+" Se Windows sta ancora scrivendo, non staccare il disco.");}
            }
        }
    }
}
