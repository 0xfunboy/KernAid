using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Management;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows.Forms;
using Microsoft.Win32;

namespace KernAid.Maintenance
{
    // Test DVD only. The signed application is launched independently by
    // the operator. Nothing received from a provider or the guest mailbox
    // selects a target, starts maintenance or authorizes either transition.
    internal static partial class IndexLab
    {
        const string Guest="06946421-77db-4b33-9942-639e7ffd9aeb";
#if KERNAID_PRINT_SEARCH_LAB || KERNAID_PRINT_SEARCH_PREFLIGHT
        const string Target="Spooler+WSearch",Caption="Stampa e ricerca";
#elif KERNAID_LINK_LAB || KERNAID_LINK_PREFLIGHT
        const string Target="Link",Caption="Rete e Windows Update",Outage="",Resumption="";
#elif KERNAID_PRINT_LAB
        const string Target="Spooler", Caption="Spooler di stampa";
        const string Outage="La stampa locale sarà indisponibile.", Resumption="La stampa locale può riprendere.";
#elif KERNAID_AUDIO_LAB
        const string Target="Audiosrv", Caption="Audio di Windows";
        const string Outage="Il servizio audio sarà indisponibile.", Resumption="Le sessioni sonore possono riprendere.";
#else
        const string Target="WSearch", Caption="Windows Search";
        const string Outage="La ricerca indicizzata sarà indisponibile.", Resumption="L’indicizzazione può riprendere.";
#endif
        const string Image=@"F:\IndiceLab.exe", Title="KernAid-LAB   /   "+Caption;
        static readonly string Session=TrialBuild.Session;
        static readonly string Data=Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        static readonly string Folder=Path.Combine(Data,"KernAid-IndexLab-"+Session);
        static readonly UTF8Encoding Utf=new UTF8Encoding(false,true);
        static string binding,diagnosis="";

        [DllImport("kernel32.dll")]static extern bool SetDefaultDllDirectories(uint paths);
        [DllImport("kernel32.dll")]static extern uint GetCurrentProcessId();
        [DllImport("kernel32.dll")]static extern bool ProcessIdToSessionId(uint pid,out uint session);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
        static extern uint GetModuleFileNameW(IntPtr module,StringBuilder path,uint size);
        [DllImport("user32.dll")]static extern int GetSystemMetrics(int index);
        static void Query(string text,Action<ManagementObject> visit)
        {
            using(var query=new ManagementObjectSearcher(text)) {
                query.Options.Timeout=TimeSpan.FromSeconds(6);
                using(var rows=query.Get())foreach(ManagementObject row in rows)using(row)visit(row);
            }
        }
        static void Guard()
        {
            var disc=new DriveInfo(@"F:\");
            // Avoid ProcessManager initialization in the lab reader. Query
            // only our own location and session without debug privileges.
            uint session;
            var exe=new StringBuilder(512);
            uint length=GetModuleFileNameW(IntPtr.Zero,exe,512);
            using(var user=WindowsIdentity.GetCurrent())
                Check.Require(Environment.Is64BitProcess && Environment.UserInteractive &&
                    ProcessIdToSessionId(GetCurrentProcessId(),out session) && session>0 &&
                    GetSystemMetrics(0x1000)==0 && new WindowsPrincipal(user).IsInRole(WindowsBuiltInRole.Administrator) &&
                    length>0 && length<512 && String.Equals(exe.ToString(),Image,StringComparison.OrdinalIgnoreCase) &&
                    String.Equals(typeof(IndexLab).Assembly.Location,Image,StringComparison.OrdinalIgnoreCase) &&
                    Regex.IsMatch(Session,@"\A[a-f0-9]{32}\z") && disc.DriveType==DriveType.CDRom &&
#if KERNAID_WITH_FUNCTIONAL
#if !KERNAID_PRINT_SEARCH_LAB
#error Functional companion only supported on the paired service DVD.
#endif
                    disc.VolumeLabel=="KERNAID_FIX" && Directory.GetFileSystemEntries(@"F:\").Length==2 &&
                    Directory.GetFiles(@"F:\").OrderBy(p=>p,StringComparer.OrdinalIgnoreCase)
                        .SequenceEqual(new[]{@"F:\Funzioni.exe",Image},StringComparer.OrdinalIgnoreCase),
#else
                    disc.VolumeLabel=="KERNAID_FIX" && Directory.GetFileSystemEntries(@"F:\").Length==1,
#endif
                    "Servono il DVD corretto e una sessione locale amministrativa nel guest.");
#if KERNAID_WITH_FUNCTIONAL
            // Verify the ordinary-user companion, never execute it elevated.
            using(var file=File.OpenRead(@"F:\Funzioni.exe"))
            using(var hash=SHA256.Create())
                Check.Require(Check.Hex(hash.ComputeHash(file))==TrialBuild.FunctionalHash.ToLowerInvariant(),
                    "Impronta della prova funzionale diversa dalla sessione.");
#endif
            int n=0;
            Query("SELECT UUID FROM Win32_ComputerSystemProduct",row=>{
                Check.Require(String.Equals(row["UUID"] as string,Guest,StringComparison.OrdinalIgnoreCase),"VM diversa.");
                ++n;
            });
            Check.Require(n==1,"Identità non univoca.");
            using(var k=Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Virtual Machine\External",false))
                Check.Require(k!=null && !k.GetValueNames().Contains("KernAid.Lab.v1.Job",StringComparer.OrdinalIgnoreCase),
                    "Canale di laboratorio occupato.");
            Check.Require(String.Equals(Data,Path.Combine(Path.GetPathRoot(Environment.SystemDirectory),"ProgramData"),
                StringComparison.OrdinalIgnoreCase) && new DriveInfo(Data).DriveFormat=="NTFS","Percorso di prova inatteso.");
            Store.Plain(Data);
            string current;
            using(var f=File.OpenRead(Image))
            using(var sha=SHA256.Create())current=Check.Join("IndexLab.1",Target,Session,Store.Host(),Check.Hex(sha.ComputeHash(f)));
            if(binding==null)binding=current;
            Check.Require(binding==current,"Supporto o identità cambiati.");
            var net=NetworkInterface.GetAllNetworkInterfaces().Where(i=>i.NetworkInterfaceType!=NetworkInterfaceType.Loopback).ToArray();
#if KERNAID_LINK_LAB
            if(net.Length==0 && LinkOperation.IsDown(LinkOperation.Read(Plan.Link)))return;
#endif
            Check.Require(net.Length==1 && net[0].NetworkInterfaceType==NetworkInterfaceType.Ethernet &&
                (net[0].OperationalStatus==OperationalStatus.Down || net[0].OperationalStatus==OperationalStatus.LowerLayerDown),
                "Richiesta la sola scheda Ethernet scollegata.");
        }

        // The text is displayed as data. Never copy a service command line,
        // arguments or account name into the plan or into a log.
        static ServiceRepair Measure(string target)
        {
            string dependency;
            switch(target) {
                case "WSearch":dependency="BrokerInfrastructure";break;
                case "Spooler":dependency="HTTP";break;
                case "Audiosrv":dependency="AudioEndpointBuilder";break;
                default:throw new Refusal("Servizio non previsto.");
            }
            int n=0;
            string state="",mode="",type="",pid="",exit="",detail="",rpc="",broker="";
            Query("SELECT Name,State,StartMode,ServiceType,ProcessId,ExitCode,ServiceSpecificExitCode "+
                "FROM Win32_Service WHERE Name='"+target+"' OR Name='RpcSs' OR Name='"+dependency+"'",row=>{
                ++n;
                string name=(string)row["Name"];
                if(String.Equals(name,"RpcSs",StringComparison.OrdinalIgnoreCase))rpc=(string)row["State"];
                else if(String.Equals(name,dependency,StringComparison.OrdinalIgnoreCase))broker=(string)row["State"];
                else if(String.Equals(name,target,StringComparison.OrdinalIgnoreCase)) {
                    state=(string)row["State"];mode=(string)row["StartMode"];type=(string)row["ServiceType"];
                    pid=Convert.ToString(row["ProcessId"]);exit=Convert.ToString(row["ExitCode"]);
                    detail=Convert.ToString(row["ServiceSpecificExitCode"]);
                }
            });
            if(target=="Spooler")Query("SELECT State FROM Win32_SystemDriver WHERE Name='HTTP'",row=>{++n;broker=(string)row["State"];});
            if(target=="Spooler" && state=="Running"){
                int jobs=0,pdf=0,devices=0;
                Query("SELECT Local,DriverName FROM Win32_Printer",v=>{++devices;if((bool)v["Local"] && (string)v["DriverName"]=="Microsoft Print To PDF")++pdf;});
                Query("SELECT JobId FROM Win32_PrintJob",v=>{++jobs;});
                Check.Require(jobs==0 && pdf==1 && devices==1,"Stampanti o coda diverse da quelle del banco.");
            }
            diagnosis="Sessione  "+Session+"\r\n"+Check.Display(target+"   "+state+"   "+mode+"   "+type+
                "   PID "+pid+"   uscita "+exit+"/"+detail,130)+"\r\n"+
                Check.Display("RpcSs   "+rpc+"      "+dependency+"   "+broker,110)+"\r\n";
            if(target=="Spooler" && state=="Running")diagnosis+="Microsoft Print to PDF enumerata, nessun lavoro. Nessuna stampa su carta.\r\n";
#if KERNAID_AUDIO_LAB
            int audioDevices=0;
            Query("SELECT Status FROM Win32_SoundDevice",v=>{++audioDevices;});
            Check.Require(audioDevices==0,"Banco audio cambiato. Controlla i dispositivi.");
            diagnosis+="Nessun dispositivo audio WMI. Verifica del solo servizio, senza prova di ascolto.\r\n";
#endif
            var s=ServiceRepair.Read(target);
            Check.Require(n==3 && s.Name==target && type=="Own Process" && mode=="Auto" &&
                rpc=="Running" && broker=="Running" && (s.CanRestore && state=="Running" && pid!="" && pid!="0" ||
                s.CleanStop && state=="Stopped" && pid=="0" && exit=="0" && detail=="0"),
                "WMI o SCM non conferma il profilo richiesto. "+s.Summary);
            diagnosis+="Configurazione   "+s.ConfigId+"\r\nStato   "+s.Fingerprint+"\r\n";
            return s;
        }

        static bool Review(string caption,string text,string button)
        {
            using(var f=new Form{Text=Title+"   ·   "+caption,StartPosition=FormStartPosition.CenterScreen,
                ClientSize=new Size(795,568),TopMost=true,Font=new Font("Segoe UI",10),BackColor=Color.White}) {
                var buttons=new FlowLayoutPanel {Dock=DockStyle.Bottom,Height=60,Padding=new Padding(8),
                    FlowDirection=FlowDirection.RightToLeft};
                var cancel=new Button{Text="Annulla",DialogResult=DialogResult.Cancel,Width=110,Height=36};
                buttons.Controls.Add(cancel);
                buttons.Controls.Add(new Button{Text=button,DialogResult=DialogResult.OK,Height=36,Width=340,
                    BackColor=Color.FromArgb(0,104,97),ForeColor=Color.White,FlatStyle=FlatStyle.Flat});
                var body=new TextBox{ReadOnly=true,Multiline=true,TabStop=false,Dock=DockStyle.Fill,ScrollBars=ScrollBars.Vertical,
                    Text=text,BackColor=Color.White,ForeColor=Color.FromArgb(18,43,67),BorderStyle=BorderStyle.None};
                var panel=new Panel{Dock=DockStyle.Fill,Padding=new Padding(18)};
                panel.Controls.Add(body);
                f.Controls.Add(panel);f.Controls.Add(buttons);f.CancelButton=cancel;
                f.Shown+=delegate{body.Select(0,0);body.ScrollToCaret();cancel.Focus();};
                return f.ShowDialog()==DialogResult.OK;
            }
        }

        // A separate immutable laboratory ledger. Each record binds the DVD
        // and Windows installation, is created without replacement and is
        // read back from disk before relying on its contents.
        static string PathOf(string name){return Path.Combine(Folder,name+".bin");}
        static string Read(string name)
        {
            Store.Private(Folder);Store.Private(PathOf(name));
            return Utf.GetString(ProtectedData.Unprotect(Store.Read(PathOf(name)),Utf.GetBytes(binding+name),DataProtectionScope.LocalMachine));
        }
        static void Save(string name,string data)
        {
            Store.Private(Folder);
            byte[] blob=ProtectedData.Protect(Utf.GetBytes(data),Utf.GetBytes(binding+name),DataProtectionScope.LocalMachine);
            Store.Durable(PathOf(name),blob,true);
            Check.Require(Read(name)==data,"Rilettura del registro di prova fallita.");
        }
        static string Digest(string value){return Check.Digest(Utf.GetBytes(value));}
        static string History(Journal[] jobs)
        {
            return Check.Join(jobs.OrderBy(j=>j.Item.Id,StringComparer.Ordinal).Select(j=>Check.Join(j.Item.Id,j.LastHash)).ToArray());
        }
        static void Match(ServiceRepair prior)
        {
            var live=Measure(prior.Name);
            Check.Require(live.Fingerprint==prior.Fingerprint && live.ConfigId==prior.ConfigId,"Stato cambiato dopo l’anteprima.");
            Guard();
        }
#if !KERNAID_PRINT_SEARCH_PREFLIGHT
        static ServiceRepair StopInstance(ServiceRepair before,out bool observed)
        {
            Match(before);
            observed=false;
            try {ServiceRepair.Restore(before);}
            catch(ObservedServiceStop){observed=true;}
            var stopped=Measure(before.Name);
            Check.Require(stopped.CleanStop && stopped.ConfigId==before.ConfigId,"Arresto non confermato.");
            Match(stopped);
            return stopped;
        }
        static ServiceRepair ResumeInstance(ServiceRepair requested,string priorInstance)
        {
            var started=ServiceRepair.Start(requested);
            try {
                Check.Require(started.CanRestore && started.ConfigId==requested.ConfigId && started.Fingerprint!=priorInstance,
                    "Avvio finale non confermato.");
                Match(started);
            } catch {
                Guard();
                ServiceRepair.Restore(started);
                throw;
            }
            return started;
        }
#endif
#if !KERNAID_PRINT_SEARCH_LAB && !KERNAID_PRINT_SEARCH_PREFLIGHT
        static string Stop(ServiceRepair before)
        {
            Check.Require(before.CanRestore,"Nessun servizio attivo idoneo. Nessun guasto preparato.");
            string plan=diagnosis+"\r\nArresto ordinario di questa istanza di "+Caption+" nella sola VM offline.\r\n"+
                "Rischio   "+Outage+" Nessuna modifica all’avvio, ai file o alle dipendenze.\r\n"+
                "Requisiti   Profilo SCM, processo dedicato, arresto consentito, dipendenze attive, nessun servizio dipendente attivo.\r\n"+
                "Backup   Stato Running, identità dell’istanza, configurazione e intento protetti in ProgramData.\r\n"+
                "Verifica   Doppia lettura SCM e WMI, servizio arrestato con codice 0.\r\n"+
                "Ripristino   Avvio con conferma separata solo sullo stesso servizio arrestato. L’istanza avrà un nuovo PID.\r\n"+
                "Conservazione   Registri e prove della verifica restano nel guest.";
            var watch=Stopwatch.StartNew();
            if(!Review("Indisponibilità controllata",plan,"Arresta solo "+Caption))return null;
            Guard();
            using(var lease=Store.Lock()) {
                Store.SingleLink(lease);
                var jobs=Journal.History().ToArray();
                Check.Require(jobs.All(j=>Stage.Closed(j.Last) || (j.Last==Stage.Verified && j.Item.Target!=Target)),
                    "Operazione precedente da verificare.");
                Match(before);
                Check.Require(!Directory.Exists(Folder) && !File.Exists(Folder),"Sessione già utilizzata.");
                Store.Create(Folder);
                string backup=before.ConfigId+"\n"+before.Fingerprint+"\n"+History(jobs)+"\n"+plan;
                Save("baseline",backup);
                Save("stop-pending",Digest(backup));
                Check.Require(Read("stop-pending")==Digest(Read("baseline")) && watch.Elapsed<TimeSpan.FromMinutes(3),
                    "Piano scaduto o backup cambiato.");
                bool observed;
                var stopped=StopInstance(before,out observed);
                Save("stopped",Digest(backup)+"\n"+stopped.Fingerprint+"\n"+(observed?"1061":"0"));
                return (observed?"Arresto osservato dopo risposta 1061.":"Arresto pianificato confermato.")+
                    "\r\nBackup e stato Arrestato verificati."+
                    "\r\nApri la chat della versione firmata. Dopo l’avvio riapri IndiceLab per verificare il registro.";
            }
        }

        static string Inspect(ServiceRepair current)
        {
            Store.Private(Folder);
            using(var lease=Store.Lock()) {
                Store.SingleLink(lease);
                Match(current);
                string baseline=Read("baseline"),stop=Read("stopped");
                var b=baseline.Split(new[]{'\n'},4);
                var s=stop.Split('\n');
                Check.Require(b.Length==4 && s.Length==3 && b[0]==current.ConfigId && s[0]==Digest(baseline) &&
                    Read("stop-pending")==s[0] && (s[2]=="0" || s[2]=="1061"),"Backup incoerente.");
                string evidence="Backup iniziale riletto. Configurazione invariata. Arresto di prova "+s[2]+".\r\n";
                if(File.Exists(PathOf("restore-pending"))) {
                    Check.Require(File.Exists(PathOf("completed")) && current.CanRestore &&
                        Read("completed")==Check.Join(Read("restore-pending"),current.Fingerprint),"Ripristino finale da verificare. Nessuna ripetizione.");
                    return evidence+"Ripristino finale già completato. Stato Running confermato.";
                }
                var jobs=Journal.History().ToArray();
                var candidates=jobs.Where(j=>j.Item.Kind==Plan.Service && j.Item.Target==Target &&
                    j.Item.Before==s[1] && j.Item.Config==b[0] && History(jobs.Where(v=>v!=j).ToArray())==b[2]).ToArray();
                string proof="";
                if(History(jobs)==b[2]) {
                    Check.Require(!File.Exists(PathOf("verified")),"Registro dell’app mancante.");
                    evidence+="Nessun intervento registrato dall’app. Solo rientro di emergenza.\r\n";
                } else {
                    Check.Require(candidates.Length==1,"Manca un unico piano nuovo corrispondente al guasto.");
                    var j=candidates[0];
                    new ServiceOperation(j).CheckBackup();
                    evidence+="Piano   "+j.Item.Id+"   "+j.Last+"\r\nPrima   "+j.Item.Before+"\r\n";
                    if(j.Last==Stage.Verified) {
                        Check.Require(current.CanRestore && j.Token==current.Fingerprint && j.Token!=b[1],
                            "L’istanza attuale non coincide con quella verificata dal piano.");
                        string seal=Check.Join(Digest(stop),j.Item.Digest(),j.LastHash,j.Token);
                        if(!File.Exists(PathOf("verified")))Save("verified",seal+"\n"+j.LastHash+"\n"+j.Token);
                        Check.Require(Read("verified")==seal+"\n"+j.LastHash+"\n"+j.Token,"Esito già registrato diverso.");
                        return evidence+"Token, processo, configurazione e backup verificati in un processo separato.\r\n"+
                            "Chiudi questa finestra. Annulla il piano in Manutenzione e riapri IndiceLab.";
                    }
                    Check.Require((j.Last==Stage.Restored || j.Last==Stage.StopObserved) && j.Token=="","Esito da verificare in Manutenzione.");
                    if(File.Exists(PathOf("verified"))) {
                        var v=Read("verified").Split('\n');
                        Check.Require(v.Length==3 && v[0]==Check.Join(Digest(stop),j.Item.Digest(),v[1],v[2]) &&
                            Directory.GetFiles(j.Folder,"*.event").Count(path=>Check.Digest(Store.Read(path))==v[1])==1,
                            "La catena non contiene l’avvio osservato.");
                        evidence+="Token Running già verificato e conservato nella catena. Ripristino del piano riletto.\r\n";
                    } else evidence+="Avvio intermedio non osservato direttamente. Prova parziale.\r\n";
                    proof=j.LastHash;
                }
                Check.Require(current.CleanStop && current.Fingerprint==s[1],"Manca lo stato di arresto originale.");
#if KERNAID_PRINT_LAB
                var requested=ServiceRepair.ReadRequestedSpooler();
#elif KERNAID_AUDIO_LAB
                var requested=ServiceRepair.ReadRequestedAudio();
#else
                var requested=ServiceRepair.ReadRequestedSearch();
#endif
                Check.Require(requested.CanStart && requested.Fingerprint==s[1] && requested.ConfigId==b[0],"Avvio conclusivo non idoneo.");
                string plan=diagnosis+evidence+"\r\nRitorno alla condizione iniziale di "+Caption+".\r\n"+
                    "Rischio   "+Resumption+" L’avvio e i dati di Windows restano sotto il controllo di Windows.\r\n"+
                    "Requisiti   Arresto pulito identico, stessa configurazione e dipendenze disponibili, rete scollegata.\r\n"+
                    "Backup   Stato Arrestato e piano finale protetti prima di avviare.\r\n"+
                    "Verifica   Nuova istanza Running con la configurazione originale, letture SCM e WMI.\r\n"+
                    "Annullamento   Arresto ordinario della sola nuova istanza identificata se la verifica fallisce.";
                var timer=Stopwatch.StartNew();
                if(!Review("Rientro del banco",plan,"Ripristina "+Caption+" in esecuzione"))return null;
                Check.Require(timer.Elapsed<TimeSpan.FromMinutes(3) && Read("baseline")==baseline && Read("stopped")==stop &&
                    History(Journal.History().ToArray())==History(jobs),"Piano scaduto o registro cambiato.");
                Match(current);
                string intent=Check.Join(Digest(stop),proof,current.Fingerprint)+"\n"+plan;
                Save("restore-pending",intent);
                Match(current);
                var started=ResumeInstance(requested,b[1]);
                Save("completed",Check.Join(intent,started.Fingerprint));
                return evidence+"Stato iniziale Running ripristinato. Nuovo PID e configurazione invariata.";
            }
        }

#endif
        [STAThread]
        public static int Main(string[] args)
        {
            if(args.Length!=0 || !SetDefaultDllDirectories(0x800))return 2;
            Environment.CurrentDirectory=Environment.SystemDirectory;
            Application.EnableVisualStyles();
            try {
                Guard();
#if KERNAID_PRINT_SEARCH_LAB || KERNAID_PRINT_SEARCH_PREFLIGHT
                return PrintSearchTrial();
#elif KERNAID_LINK_PREFLIGHT
                diagnosis="Solo lettura   ·   "+Session+"\r\n";
                Query("SELECT Service,DeviceID,ConfigManagerErrorCode,Present,ClassGuid FROM Win32_PnPEntity WHERE PNPClass='Net'",row=>{
                    string id=(string)row["DeviceID"];
                    diagnosis+=Check.Display(row["Service"]+"  "+id.Split('\\')[0]+"  "+row["ConfigManagerErrorCode"]+"  "+row["Present"],82)+"\r\n";
                });
                Query("SELECT Name,NetEnabled,NetConnectionStatus,ServiceName FROM Win32_NetworkAdapter WHERE PhysicalAdapter=True",row=>{
                    diagnosis+=Check.Display(row["ServiceName"]+"  "+row["NetEnabled"]+"  "+row["NetConnectionStatus"],80)+"\r\n";
                });
                using(var reg=Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections",false)){
                    var raw=reg==null?null:reg.GetValue("WinHttpSettings") as byte[];
                    diagnosis+="WinHTTP  "+(raw==null?"predefinito":"profilo "+raw.Length)+"\r\n";
                }
                diagnosis+=UpdateProxy.LabProfile();
                MessageBox.Show(diagnosis,Title);
                return 0;
#elif KERNAID_LINK_LAB
                return LinkTrial();
#elif KERNAID_PRINT_PREFLIGHT
                diagnosis="Solo lettura   ·   Stampa, rete e aggiornamenti\r\nSessione  "+Session+"\r\n";
                Query("SELECT Name,State,StartMode,ServiceType,ProcessId,AcceptStop FROM Win32_Service WHERE Name='Spooler' OR Name='wuauserv' OR Name='BITS' OR Name='RpcSs' OR Name='DoSvc'",v=>{
                    diagnosis+=Check.Display(v["Name"]+"   "+v["State"]+"   "+v["StartMode"]+"   "+v["ServiceType"]+
                        "   PID "+v["ProcessId"]+"    Stop "+v["AcceptStop"],120)+"\r\n";
                });
                using(var reg=Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\Spooler",false)){
                    var deps=reg.GetValue("DependOnService") as string[];
                    diagnosis+="Spooler   dipendenze  "+(deps==null?"n.d.":String.Join(" ",deps.Select(x=>
                        new[]{"http","rpcss","splwow64","printnotify"}.Contains(x.ToLowerInvariant())?x:"altra")))+"\r\n"+
                        "Tipo  "+reg.GetValue("Type")+"    spoolsv.exe standard  "+String.Equals(reg.GetValue("ImagePath") as string,
                        Path.Combine(Environment.SystemDirectory,"spoolsv.exe"),StringComparison.OrdinalIgnoreCase)+"\r\n";
                }
                int jobs=0, printers=0,pdf=0;
                Query("SELECT Local,DriverName FROM Win32_Printer",v=>{++printers;if((bool)v["Local"] && (string)v["DriverName"]=="Microsoft Print To PDF")++pdf;});
                Query("SELECT JobId FROM Win32_PrintJob",v=>{++jobs;});
                string queue=Path.Combine(Environment.SystemDirectory,@"spool\PRINTERS");
                Check.Require((File.GetAttributes(queue)&FileAttributes.ReparsePoint)==0,"Directory reindirizzata.");
                diagnosis+="Stampanti "+printers+"   PDF "+pdf+"   Lavori "+jobs+"   File nella coda "+Directory.GetFileSystemEntries(queue).Length+"\r\n";
                using(var key=Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Print\Printers",false))
                    diagnosis+="Cartella standard  "+String.Equals(key.GetValue("DefaultSpoolDirectory") as string,queue,StringComparison.OrdinalIgnoreCase);
                Query("SELECT State FROM Win32_SystemDriver WHERE Name='HTTP'",row=>diagnosis+=" HTTP "+row["State"]);
                foreach(string kind in new[]{"Monitors","Providers",@"Environments\Windows x64\Print Processors","Printers",
                    @"Environments\Windows x64\Drivers\Version-3",@"Environments\Windows x64\Drivers\Version-4"}){
                    diagnosis+="\r\n"+kind+"  ";
                    using(var key=Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Print\"+kind,false))
                        if(key!=null)foreach(var name in key.GetSubKeyNames().Take(15))
                            using(var node=key.OpenSubKey(name,false)) {
                                if(kind=="Printers"){
                                    diagnosis+="["+node.GetValue("Attributes")+" "+Check.Display(Convert.ToString(node.GetValue("Printer Driver")),60)+" "+
                                        Check.Display(Convert.ToString(node.GetValue("Port")),25)+" "+
                                        Check.Display(Convert.ToString(node.GetValue("Print Processor")),35)+" "+
                                        (String.IsNullOrEmpty(node.GetValue("SpoolDirectory") as string)?"default":
                                        String.Equals(node.GetValue("SpoolDirectory") as string,queue,StringComparison.OrdinalIgnoreCase)?"standard":"custom")+"]";
                                } else {
                                    var dll=Convert.ToString(node.GetValue("Driver",node.GetValue("Name","")));
                                    diagnosis+="["+Check.Display(name,45)+" "+Check.Display(Path.GetFileName(dll),40)+"] ";
                                }
                            }
                }
                MessageBox.Show(diagnosis,"KernAid-LAB   /   Idoneità stampa",MessageBoxButtons.OK,MessageBoxIcon.Information);
                return 0;
#elif KERNAID_AUDIO_PREFLIGHT
                // This DVD only checks eligibility. No test job, journal,
                // service control, external data or elevated writer.
                diagnosis="Solo lettura   ·   Audio di Windows\r\nSessione  "+Session+"\r\n";
                var sample=ServiceRepair.Read("Audiosrv");
                Query("SELECT State,StartMode,ServiceType,ProcessId FROM Win32_Service WHERE Name='Audiosrv'",v=>{
                    diagnosis+=Check.Display("Audiosrv   "+v["State"]+"   "+v["StartMode"]+"   "+v["ServiceType"]+
                        "   PID "+v["ProcessId"],110)+"\r\n";
                });
                int endpoints=0;
                Query("SELECT Status FROM Win32_SoundDevice",v=>{++endpoints;});
                diagnosis+="Dispositivi audio rilevati   "+endpoints+"\r\n"+sample.Summary+"\r\n"+
                    "Istanza arrestabile identificata   "+sample.CanRestore+"\r\nConfigurazione   "+sample.ConfigId+
                    "\r\nStato   "+sample.Fingerprint;
                MessageBox.Show(diagnosis,"KernAid-LAB   /   Idoneità audio",MessageBoxButtons.OK,MessageBoxIcon.Information);
                return 0;
#else
                var row=Measure(Target);
                if(!Directory.Exists(Folder)) {
                    using(var lease=Store.Lock()) {
                        Store.SingleLink(lease);
                        var pending=Journal.History().Where(j=>!Stage.Closed(j.Last) &&
                            (j.Last!=Stage.Verified || j.Item.Target==Target)).ToArray();
                        if(pending.Length!=0) {
                            foreach(var j in pending.Where(j=>j.Item.Target==Target && j.Item.Kind==Plan.Service)){
                                new ServiceOperation(j).CheckBackup();
                                diagnosis+="Piano   "+j.Item.Id+"   "+j.Last+"   Backup riletto.\r\n";
                            }
                            throw new Refusal("Controlla il registro dell’app. Nessun nuovo guasto.");
                        }
                    }
                }
                string result=Directory.Exists(Folder)?Inspect(row):Stop(row);
                if(result!=null)MessageBox.Show(diagnosis+"\r\n"+result,Title,MessageBoxButtons.OK,MessageBoxIcon.Information);
                return result==null?2:0;
#endif
            } catch(Exception ex) {
                string reason=ex is Refusal ? Check.Display(ex.Message,380) : ex.GetType().Name+"   "+ex.HResult.ToString("X8");
                MessageBox.Show(diagnosis+"\r\nProva sospesa. "+reason+"\r\nVerifica lo stato del banco prima di proseguire.",
                    Title,MessageBoxButtons.OK,MessageBoxIcon.Warning);
                return 1;
            }
        }
    }
}
