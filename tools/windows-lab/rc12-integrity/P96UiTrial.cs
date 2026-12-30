// Isolated disposable guest only. No account handling, network control, provider
// profile access, security-desktop automation, shell, reflection or input hooks.
// Build with .NET Framework 4.8 csc /target:winexe /platform:x64 /langversion:5
// /codepage:65001 /r:System.Management.dll and WPF assemblies WindowsBase,
// UIAutomationClient and UIAutomationTypes. The host owns the exclusive VM lock,
// verifies the checkpoint, publisher, pins, WIM, faults, recovery key and disks,
// and stages a new protected guest folder for each run. Start the regular chat
// as AiAgent (Limited), then this observer as AiAgent (Highest), both with an
// existing interactive local token. The observer never launches a program.
//
// P96UiTrial.exe NONCE CHAT_SHA256 BROKER_SHA256 G_DISK_UNIQUE_ID
// NONCE = lower-case Guid N. Folder = C:\ProgramData\KernAid-P96-UI-NONCE.
// After Consulted.json, disconnect this VM's NIC, recheck, and create Offline.ok
// with NONCE only. After verifying Plan.json, create Approve.ok containing
// NONCE|plan_sha256. Signals are new, exact ASCII, no BOM or newline. A fresh
// signal is mandatory at each barrier. Inspect Failure.json on a failed run.
//
// After a real reboot, same guest and interactive account, still disconnected,
// unlock the original image, start a fresh copy of the same standard app and
// run P96UiVerify.exe NONCE CHAT_SHA256 BROKER_SHA256 G_DISK_UNIQUE_ID verify.
// The observer validates the first run's receipts and the broker's exact saved
// plan. It can only invoke the verification button, never a repair or restore.
using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Management;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows.Automation;

namespace KernAid.Lab
{
    internal static partial class P96UiTrial
    {
        const string Request="Ripara Windows con DISM e SFC, con backup e rollback.";
        const string Os="600224801DB93346B8BC0DE4DA1F3336";
        const string Wim="45d0a6aa3901230affd7e931c00b6d2251e5541841ae0990b7c42fdfa14d301e";
        const string Wmi=@"root\cimv2", Storage=@"root\Microsoft\Windows\Storage";
        const string PlanButton="Approvo il backup e la riparazione";
        const string Admin="S-1-5-32-544", SystemAccount="S-1-5-18";
        static string folder,nonce,backup,stage="Start";
        static int session,appPid,brokerPid;
        static bool receipts;
        // Only PortableRepairTrial sets this flag. The standalone P96 runner
        // must never silently change its assisted trial or approval protocol.
        static bool automatic=false;
        static string ModeTag {get{return automatic?",\"automatic\":true":"";}}
        static string RequestFields {get{return ",\"request_sha256\":\""+Hash(Request)+"\""+
            (automatic?ModeTag:",\"assisted\":true");}}
        static string ConsultFields {get{return ",\"gemrouter_validated\":true,\"combined\":true"+ModeTag;}}
        static string BrokerFields {get{return ",\"offline\":true,\"destination\":\"G\",\"source\":\"D\""+
            (automatic?",\"automatic_handoff\":true":"");}}
        static string SubmissionTag {get{return automatic?",\"plan_observed\":true":"";}}
        static void CheckNoApproval()
        {
            if(automatic)Require(!File.Exists(Local("Approve.ok")) && !Directory.Exists(Local("Approve.ok")));
        }
        [DllImport("kernel32.dll")]static extern uint WTSGetActiveConsoleSessionId();
        [DllImport("user32.dll")]static extern int GetSystemMetrics(int index);
        static void Require(bool ok){if(!ok)throw new InvalidDataException();}
        static bool Same(string a,string b){return String.Equals(a,b,StringComparison.OrdinalIgnoreCase);}
        static string Local(string name){return Path.Combine(folder,name);}
        static string Binary(string name)
        {
#if PORTABLE_REPAIR_TRIAL
            if(portable!=null)return PortableChatTrial.LiveBinary(name);
#endif
            return Local(name);
        }
        static string Hex(byte[] value){return BitConverter.ToString(value).Replace("-","").ToLowerInvariant();}
        static string Hash(string text)
        {
            using(var h=SHA256.Create())return Hex(h.ComputeHash(Encoding.UTF8.GetBytes(text)));
        }
        static void Plain(string file)
        {
            for(string p=file;!String.IsNullOrEmpty(p);p=Path.GetDirectoryName(p))
                Require((File.GetAttributes(p)&FileAttributes.ReparsePoint)==0);
        }
        static void Protected(FileSystemSecurity acl)
        {
            string owner=acl.GetOwner(typeof(SecurityIdentifier)).Value;
            Require(owner==Admin || owner==SystemAccount);
            foreach(FileSystemAccessRule rule in acl.GetAccessRules(true,true,typeof(SecurityIdentifier))) {
                var sid=rule.IdentityReference.Value;
                if(sid==Admin || sid==SystemAccount || rule.AccessControlType!=AccessControlType.Allow)continue;
                Require((rule.FileSystemRights & ~(FileSystemRights.ReadAndExecute|FileSystemRights.Synchronize))==0);
            }
        }
        static FileStream Lock(string name,string pin)
        {
            string path=Local(name);
            Plain(path);
            Protected(File.GetAccessControl(path));
            Require(!File.Exists(path+".config") && !File.Exists(path+".local") && !Directory.Exists(path+".local"));
            var file=File.Open(path,FileMode.Open,FileAccess.Read,FileShare.Read);
            try {
                using(var h=SHA256.Create())Require(Same(Hex(h.ComputeHash(file)),pin));
                Require(FileVersionInfo.GetVersionInfo(path).FileVersion=="0.3.0.96");
                return file;
            } catch {file.Dispose();throw;}
        }
        // All fields are fixed literals, constrained identifiers or digests.
        // Never save a window dump, a prompt from a user, an error message,
        // provider output, WMI attributes or the raw contents of the plan.
        static void Record(string label,string fields="")
        {
            var text=String.Format(CultureInfo.InvariantCulture,
                "{{\"stage\":\"{0}\",\"nonce\":\"{1}\",\"utc\":\"{2:o}\",\"chat\":{3},\"broker\":{4}{5}}}",
                label,nonce,DateTime.UtcNow,appPid,brokerPid,fields);
            var path=Local(label+".json");
            var bytes=Encoding.ASCII.GetBytes(text);
            using(var file=new FileStream(path+".tmp",FileMode.CreateNew,FileAccess.Write,FileShare.None)){
                file.Write(bytes,0,bytes.Length);
                file.Flush(true);
            }
            File.Move(path+".tmp",path);
        }
        static void Signal(string name,string expected,int seconds)
        {
            var path=Local(name+".ok");
            var time=Stopwatch.StartNew();
            while(!File.Exists(path)){
                if(time.Elapsed.TotalSeconds>=seconds)throw new TimeoutException();
                Thread.Sleep(500);
            }
            Plain(path);
            Protected(File.GetAccessControl(path));
            using(var file=File.Open(path,FileMode.Open,FileAccess.Read,FileShare.Read)){
                Require(file.Length==expected.Length);
                foreach(char ch in expected)Require(file.ReadByte()==ch);
            }
        }
        static void Query(string scope,string sql,int count,Action<ManagementObject> inspect)
        {
            var options=new EnumerationOptions {Timeout=TimeSpan.FromSeconds(15),ReturnImmediately=true};
            using(var search=new ManagementObjectSearcher(scope,sql,options))
            using(var rows=search.Get()){
                int n=0;
                foreach(ManagementObject row in rows)using(row){Require(++n<=Math.Abs(count));inspect(row);}
                if(count>0)Require(n==count);
            }
        }
        static void Guest()
        {
            Require(Environment.Is64BitProcess && Environment.UserInteractive &&
                Same(Environment.MachineName,"KERNAID-RC10") && Same(Environment.UserName,"AiAgent") &&
                session>0 && session==WTSGetActiveConsoleSessionId() && GetSystemMetrics(0x1000)==0);
            using(var user=WindowsIdentity.GetCurrent())
                Require(new WindowsPrincipal(user).IsInRole(WindowsBuiltInRole.Administrator));
            Query(Wmi,"SELECT UUID FROM Win32_ComputerSystemProduct",1,row=>
                Require(Same((string)row["UUID"],"06946421-77DB-4B33-9942-639E7FFD9AEB")));
        }
        static void Layout()
        {
            Guest();
#if PORTABLE_REPAIR_TRIAL
            if(portable!=null){PortableChatTrial.Media(portable);return;}
#endif
            int seen=0;
            Query(Storage,"SELECT Number,UniqueId,IsBoot,IsSystem,Size FROM MSFT_Disk",2,row=>{
                int n=Convert.ToInt32(row["Number"]);
                Require(n==0 || n==1);
                Require(Same((string)row["UniqueId"],n==0?Os:backup) &&
                        (bool)row["IsBoot"]==(n==0) && (bool)row["IsSystem"]==(n==0));
                if(n==0)Require(Convert.ToUInt64(row["Size"])==100UL<<30);
                seen|=1<<n;
            });
            Require(seen==3);
            seen=0;
            // MSFT_Partition.DriveLetter is a CIM char16. Filter locally to
            // avoid comparing a provider-specific char16 with a WQL string.
            Query(Storage,"SELECT DriveLetter,DiskNumber FROM MSFT_Partition",-32,row=>{
                if(row["DriveLetter"]==null)return;
                char letter=Convert.ToChar(row["DriveLetter"]);
                if(letter!='C' && letter!='G')return;
                int n=Convert.ToInt32(row["DiskNumber"]);
                Require((letter=='C' && n==0) || (letter=='G' && n==1));
                Require((seen&(1<<n))==0);
                seen|=1<<n;
            });
            Require(seen==3);
            Query(Wmi,"SELECT VolumeName,DriveType FROM Win32_LogicalDisk WHERE DeviceID='D:'",1,row=>
                Require((string)row["VolumeName"]=="CENA_X64FREE_IT-IT_DV9" && Convert.ToInt32(row["DriveType"])==5));
            var drive=new DriveInfo("G");
            Require(drive.IsReady && drive.VolumeLabel=="KERNAIDIMAGE" && drive.DriveFormat=="NTFS");
        }
        static void Network(bool online)
        {
            var adapters=NetworkInterface.GetAllNetworkInterfaces().Where(n=>n.NetworkInterfaceType!=NetworkInterfaceType.Loopback).ToArray();
            var nic=adapters.Single(n=>n.GetPhysicalAddress().ToString()=="00155DB27703");
            if(online)Require(nic.OperationalStatus==OperationalStatus.Up &&
                adapters.Count(n=>n.OperationalStatus==OperationalStatus.Up)==1);
            else Require(nic.OperationalStatus==OperationalStatus.Down && adapters.All(n=>n.OperationalStatus!=OperationalStatus.Up));
        }
        static void WaitFor(int seconds,Func<bool> ready,int delay=500)
        {
            var clock=Stopwatch.StartNew();
            while(clock.Elapsed.TotalSeconds<seconds) {
                try {if(ready())return;}
                catch(ElementNotAvailableException){}
                Thread.Sleep(delay);
            }
            throw new TimeoutException();
        }
        static Process GetWindow(string name,int seconds)
        {
            Process found=null;
            WaitFor(seconds,delegate{
                var items=Process.GetProcessesByName(name).Where(p=>p.SessionId==session && p.MainWindowHandle!=IntPtr.Zero).ToArray();
                Require(items.Length<=1);
                if(items.Length==0)return false;
                found=items[0];
                Require(Same(found.MainModule.FileName,Binary(name+".exe")));
                return true;
            });
            return found;
        }
        static AutomationElement Window(Process p)
        {
            Require(!p.HasExited && p.SessionId==session && session==WTSGetActiveConsoleSessionId());
            var window=AutomationElement.FromHandle(p.MainWindowHandle);
            Require(window!=null && window.Current.ProcessId==p.Id);
            return window;
        }
        static AutomationElement Find(Process p,string id,string caption=null)
        {
            Condition match=id==null
                ? (Condition)new AndCondition(
                    new PropertyCondition(AutomationElement.ControlTypeProperty,ControlType.Button),
                    new PropertyCondition(AutomationElement.NameProperty,caption))
                : new PropertyCondition(AutomationElement.AutomationIdProperty,id);
            var list=Window(p).FindAll(TreeScope.Descendants,match);
            Require(list.Count<=1);
            if(list.Count==0)return null;
            Require(list[0].Current.ProcessId==p.Id);
            return list[0];
        }
        static AutomationElement Need(Process p,string id)
        {
            var found=Find(p,id);
            Require(found!=null);
            return found;
        }
        static AutomationElement Review(Process app)
        {
            return Find(app,"IntegrityReviewBoth") ??
                Find(app,null,"Piano combinato · prima DISM, poi SFC (admin) · Integrità di Windows");
        }
        static void Click(AutomationElement element)
        {
            Require(element!=null && element.Current.IsEnabled && element.Current.ControlType==ControlType.Button);
            ((InvokePattern)element.GetCurrentPattern(InvokePattern.Pattern)).Invoke();
        }
        static ValuePattern Value(Process p,string id)
        {
            return (ValuePattern)Need(p,id).GetCurrentPattern(ValuePattern.Pattern);
        }
        static void Enter(Process p,string id,string text)
        {
            var value=Value(p,id);
            Require(!value.Current.IsReadOnly && value.Current.Value=="");
            value.SetValue(text);
            Require(value.Current.Value==text);
        }
        static void NoBroker()
        {
            Require(Process.GetProcessesByName("KernAid.Maintenance").Length==0);
        }
        static SelectionItemPattern SelectMode(Process app)
        {
            var choice=Need(app,automatic?"Auto":"Assist");
            Require(choice.Current.ControlType==ControlType.RadioButton &&
                choice.Current.Name==(automatic?"Full Auto":"Assistita"));
            var selected=(SelectionItemPattern)choice.GetCurrentPattern(SelectionItemPattern.Pattern);
            if(!selected.Current.IsSelected)selected.Select();
            WaitFor(10,()=>selected.Current.IsSelected);
            if(automatic)Require(!((SelectionItemPattern)Need(app,"Assist")
                .GetCurrentPattern(SelectionItemPattern.Pattern)).Current.IsSelected);
            return selected;
        }
        static bool AutoSelected(Process app)
        {
            return ((SelectionItemPattern)Need(app,"Auto").GetCurrentPattern(SelectionItemPattern.Pattern)).Current.IsSelected;
        }
        static bool AdviceVisible(Process app)
        {
            var advice=Find(app,"IntegrityAdviceVerified");
            return advice!=null && advice.Current.Name.StartsWith("GemRouter · ",StringComparison.Ordinal) &&
                advice.Current.Name.Length>"GemRouter · ".Length;
        }
        static void Chat(Process app)
        {
            appPid=app.Id;
            stage="ChatReady";
            WaitFor(45,()=>Find(app,"Prompt")!=null && Find(app,"Assist")!=null);
            NoBroker();
            Require(Find(app,"IntegrityAdviceVerified")==null && Review(app)==null);
            var mode=SelectMode(app);
            Require(((TogglePattern)Need(app,"AI").GetCurrentPattern(TogglePattern.Pattern)).Current.ToggleState==ToggleState.On);
            Enter(app,"Prompt",Request);
            Require(mode.Current.IsSelected);
            Network(true);
            stage="Consult";
            Record("Request",RequestFields);
            Click(Need(app,"Send"));
            WaitFor(280,()=>{
                NoBroker();
                // In Full Auto the request itself starts the signed handoff.
                // Do not invoke the manual review button or try to clear UAC.
                return AdviceVisible(app) && Review(app)!=null &&
                    Need(app,"Prompt").Current.IsEnabled!=automatic;
            });
            Network(true);
            Require(mode.Current.IsSelected && !File.Exists(Local("Offline.ok")) && !File.Exists(Local("Approve.ok")));
            Record("Consulted",ConsultFields);
            stage="AwaitDisconnect";
            Signal("Offline",nonce,automatic?90:600);
            Layout();
            Network(false);
            if(automatic){
                CheckNoApproval();
                stage="AutomaticHandoff";
                return;
            }
            NoBroker();
            Require(mode.Current.IsSelected && AdviceVisible(app) &&
                    !File.Exists(Local("Approve.ok")));
            stage="OpenBroker";
            Click(Review(app));
        }
        static void Bound(Process app,Process broker)
        {
            Require(!Need(app,"Prompt").Current.IsEnabled && Window(broker).Current.IsEnabled);
            Query(Wmi,"SELECT CommandLine,ParentProcessId FROM Win32_Process WHERE ProcessId="+broker.Id,1,row=>{
                var line=((string)row["CommandLine"]).Trim();
                var path=Binary("KernAid.Maintenance.exe");
                Require(Convert.ToInt32(row["ParentProcessId"])==appPid);
                if(automatic){
                    Require(AutoSelected(app) && AdviceVisible(app));
                    string image=line.StartsWith("\"",StringComparison.Ordinal)?"\""+path+"\"":path;
                    Require(line.StartsWith(image+" ",StringComparison.OrdinalIgnoreCase) &&
                        Regex.IsMatch(line.Substring(image.Length),@"\A --auto [a-f0-9]{32} "+
                            appPid.ToString(CultureInfo.InvariantCulture)+@"\z",RegexOptions.CultureInvariant));
                }else Require(Same(line,"\""+path+"\" --review-integrity-both") || Same(line,path+" --review-integrity-both"));
            });
        }
        static string ReadPlan(Process broker)
        {
            Require(Need(broker,"Heading").Current.Name=="DISM e poi SFC · esamina il piano");
            var field=Value(broker,"Details");
            string review=field.Current.Value;
            Require(field.Current.IsReadOnly && review.Length>0 && review.Length<32768);
            foreach(string part in new[]{
                @"Intervento sul Windows in esecuzione · C:\Windows\System32",
                "Danni misurati da DISM e SFC.",
                @"Dism.exe /English /Online /Cleanup-Image /RestoreHealth /Source:WIM:D:\sources\install.wim:1 /LimitAccess /NoRestart",
                "sfc.exe /scannow", "SHA-256 install.wim    "+Wim,
                "Windows   C:     Disco 0","Destinazione   G:","virtuale KERNAIDIMAGE 1 ",
                "BitLocker e NTFS", "WinRE", "Fase 1 · Backup", "Fase 2 · Controlli e riparazioni richieste",
                "DISM · Damaged", "SFC · Damaged"
            })Require(review.IndexOf(part,StringComparison.OrdinalIgnoreCase)>=0);
            Require(Regex.Matches(review,@"(?im)^(?:Dism|sfc)\.exe /").Count==2 &&
                    Regex.Matches(review,@"(?m)^Intervento   [0-9a-f]{32} · ").Count==1);
            return Hash(review);
        }
        static void Repair(Process app,Process broker)
        {
            brokerPid=broker.Id;
            stage="VerifyBroker";
            // Keep a handle while the process is alive. The UI can exit
            // between invoking the close action and reading the exit code.
            Require(broker.Handle!=IntPtr.Zero);
            string start=automatic?"Avvia con backup":"Controlla e prepara il piano";
            WaitFor(60,()=>Find(broker,null,start)!=null);
            Bound(app,broker);
            Network(false);
            CheckNoApproval();
            if(automatic)Require(Find(broker,null,"Controlla e prepara il piano")==null &&
                Find(broker,null,PlanButton)==null);
            Require(Need(broker,"Heading").Current.Name=="DISM e poi SFC · prima il controllo");
            Enter(broker,"Inf","G");
            Enter(broker,"Source","D");
            Require(Value(broker,"Inf").Current.Value=="G" && Value(broker,"Source").Current.Value=="D");
            stage="Prepare";
            Record("Broker",BrokerFields);
            Network(false);
            CheckNoApproval();
            Click(Find(broker,null,start));
            WaitFor(3600,()=>{
                Network(false);
                CheckNoApproval();
                Require(Find(broker,null,"Torna all’assistente")==null);
                if(automatic){
                    Require(Find(broker,null,PlanButton)==null);
                    return Need(broker,"Heading").Current.Name=="DISM e poi SFC · esamina il piano";
                }
                return Find(broker,null,PlanButton)!=null;
            },automatic?900:3000);
            stage="ValidatePlan";
            var hash=ReadPlan(broker);
            Require(!File.Exists(Local("Approve.ok")));
            Record("Plan",",\"plan_sha256\":\""+hash+"\",\"faults\":2,\"source_match\":true,\"backup_first\":true"+ModeTag);
            if(automatic){
                // The observer never grants authority for this path. The
                // original request and validated, single-use app pair own
                // execution. No Approve signal or confirm button is allowed.
                CheckNoApproval();
                Network(false);
                Require(Find(broker,null,PlanButton)==null && AutoSelected(app));
            }else{
                stage="AwaitApproval";
                Signal("Approve",nonce+"|"+hash,300);
                Layout();
                Bound(app,broker);
                Network(false);
                Require(ReadPlan(broker)==hash);
                stage="Submit";
                Click(Find(broker,null,PlanButton));
            }
            Record("Submitted",",\"plan_sha256\":\""+hash+"\""+SubmissionTag);
            stage="VerifyResult";
            WaitFor(14400,()=>{
                Network(false);
                CheckNoApproval();
                if(automatic)Require(Find(broker,null,PlanButton)==null);
                return Find(broker,null,"Torna all’assistente")!=null;
            },5000);
            string title=Need(broker,"Heading").Current.Name;
            string details=Value(broker,"Details").Current.Value;
            int dism=details.IndexOf("Esecuzione · DISM · 0x",StringComparison.Ordinal);
            int sfc=details.IndexOf("Esecuzione · SFC · 0x",StringComparison.Ordinal);
            // DISM can itself request a restart. An open transaction is not
            // evidence that both commands ran or that Windows is healthy.
            var evidence=",\"dism_attempted\":"+(dism>=0?"true":"false")+
                ",\"sfc_attempted\":"+(sfc>=0?"true":"false")+
                ",\"both_in_order\":"+(dism>=0 && sfc>dism?"true":"false")+
                ",\"immediate_dism_healthy\":"+(details.Contains("Dopo · DISM · Healthy")?"true":"false")+
                ",\"immediate_sfc_healthy\":"+(details.Contains("Dopo · SFC · Healthy")?"true":"false");
            Click(Find(broker,null,"Torna all’assistente"));
            Require(broker.WaitForExit(30000));
            int code=broker.ExitCode;
            Record("Receipt",",\"exit_code\":"+code.ToString(CultureInfo.InvariantCulture)+",\"plan_sha256\":\""+hash+"\""+evidence);
            Require(code==89505 && title=="Riavvio richiesto");
            stage="ChatReceipt";
            WaitFor(30,()=>Window(app).Current.IsEnabled && Need(app,"Prompt").Current.IsEnabled &&
                Window(app).FindFirst(TreeScope.Descendants,
                    new PropertyCondition(AutomationElement.NameProperty,"Riavvio e verifica richiesti"))!=null);
            if(automatic)Require(AutoSelected(app));
            Network(false);
            Record("Done",",\"exit_code\":89505,\"awaiting_boot\":true,\"verified_after_boot\":false"+evidence);
        }
        const string VerifyQuestion="Controlla SFC e DISM.";
        const string OfflineButton="Controlli SFC e DISM · immagine di sistema (admin) · Integrità di Windows";
        const string VerifyButton="Verifica e mostra il ripristino";
        const string VerifyHeading="Verifica dopo il riavvio completata";
        const string VerifyNote="DISM e SFC · Manutenzione ha verificato l’intervento precedente dopo il riavvio. Prova la funzione che dava problemi. Conserva l’immagine.";

        static DateTime BootUtc()
        {
            DateTime boot=DateTime.MinValue;
            Query(Wmi,"SELECT LastBootUpTime FROM Win32_OperatingSystem",1,row=>
                boot=ManagementDateTimeConverter.ToDateTime((string)row["LastBootUpTime"]).ToUniversalTime());
            Require(boot>DateTime.MinValue && boot<=DateTime.UtcNow);
            return boot;
        }
        // This is the exact canonical ASCII format written by Record. Reject
        // duplicate or extra properties, forged prefixes and trailing data.
        static Match Previous(string name,string fields,ref DateTime previous,DateTime boot)
        {
            string path=Local(name+".json");
            Plain(path);
            Protected(File.GetAccessControl(path));
            string wire;
            using(var file=File.Open(path,FileMode.Open,FileAccess.Read,FileShare.Read)){
                Require(file.Length>0 && file.Length<=2048);
                var bytes=new byte[(int)file.Length];
                Require(file.Read(bytes,0,bytes.Length)==bytes.Length && bytes.All(b=>b>=32 && b<127));
                wire=Encoding.ASCII.GetString(bytes);
            }
            string prefix="{\"stage\":\""+name+"\",\"nonce\":\""+nonce+"\",\"utc\":\"";
            var m=Regex.Match(wire,@"\A"+Regex.Escape(prefix)+
                @"(?<utc>[0-9T:.-]{27}Z)"",""chat"":(?<chat>[1-9][0-9]{0,9}),""broker"":(?<broker>0|[1-9][0-9]{0,9})"+
                fields+@"\}\z",RegexOptions.CultureInvariant);
            Require(m.Success);
            var utc=DateTime.ParseExact(m.Groups["utc"].Value,"o",CultureInfo.InvariantCulture,DateTimeStyles.RoundtripKind);
            Require(utc.Kind==DateTimeKind.Utc && previous<=utc && utc<boot);
            previous=utc;
            return m;
        }
        static string PreviousRun(DateTime boot)
        {
            Require(!File.Exists(Local("Failure.json")));
            var previous=DateTime.MinValue;
            CheckNoApproval();
            var first=Previous("Request",Regex.Escape(RequestFields),ref previous,boot);
            var consult=Previous("Consulted",Regex.Escape(ConsultFields),ref previous,boot);
            var opened=Previous("Broker",Regex.Escape(BrokerFields),ref previous,boot);
            var plan=Previous("Plan",@",""plan_sha256"":""(?<plan>[a-f0-9]{64})"",""faults"":2,""source_match"":true,""backup_first"":true"+ModeTag,ref previous,boot);
            string hash=plan.Groups["plan"].Value;
            string binding=Regex.Escape(",\"plan_sha256\":\""+hash+"\"");
            var submitted=Previous("Submitted",binding+SubmissionTag,ref previous,boot);
            const string evidence=@",(""dism_attempted""):(?:true|false),""sfc_attempted"":(?:true|false),""both_in_order"":(?:true|false),""immediate_dism_healthy"":(?:true|false),""immediate_sfc_healthy"":(?:true|false)";
            var receipt=Previous("Receipt",@",""exit_code"":89505"+binding+"(?<results>"+evidence+")",ref previous,boot);
            var done=Previous("Done",@",""exit_code"":89505,""awaiting_boot"":true,""verified_after_boot"":false"+
                Regex.Escape(receipt.Groups["results"].Value),ref previous,boot);
            string chat=first.Groups["chat"].Value,broker=opened.Groups["broker"].Value;
            Require(first.Groups["broker"].Value=="0" && consult.Groups["broker"].Value=="0" &&
                consult.Groups["chat"].Value==chat && broker!="0" && broker!=chat &&
                new[]{opened,plan,submitted,receipt,done}.All(m=>m.Groups["chat"].Value==chat &&
                    m.Groups["broker"].Value==broker));
            return hash;
        }
        static void SameAccount(Process process)
        {
            using(var user=WindowsIdentity.GetCurrent())
            using(var row=new ManagementObject(@"Win32_Process.Handle='"+process.Id+"'"))
            using(var result=row.InvokeMethod("GetOwnerSid",null,null)){
                Require(Convert.ToUInt32(result["ReturnValue"])==0 && (string)result["Sid"]==user.User.Value);
            }
        }
        static bool VisibleText(Process app,string text)
        {
            return Window(app).FindFirst(TreeScope.Descendants,
                new PropertyCondition(AutomationElement.NameProperty,text))!=null;
        }
        static void OpenVerification(Process app,DateTime boot)
        {
            appPid=app.Id;
            stage="VerifyHome";
            SameAccount(app);
            Require(app.StartTime.ToUniversalTime()>=boot);
            WaitFor(45,()=>Find(app,"Prompt")!=null && Find(app,"Assist")!=null);
            NoBroker();
            Require(Value(app,"Prompt").Current.Value=="" && Find(app,"IntegrityAdviceVerified")==null &&
                Review(app)==null && Find(app,null,OfflineButton)==null && !VisibleText(app,VerifyHeading));
            var mode=SelectMode(app);
            // This local-only preflight never qualifies for IntegrityConsult.
            // The general sidebar does not associate an exit code with a chat
            // turn. Use the inspection response's dedicated image review.
            Enter(app,"Prompt",VerifyQuestion);
            Network(false);
            Require(mode.Current.IsSelected);
            stage="VerifyLocal";
            Click(Need(app,"Send"));
            WaitFor(90,()=>{
                NoBroker();
                Network(false);
                return Find(app,null,OfflineButton)!=null && Need(app,"Prompt").Current.IsEnabled;
            });
            Require(mode.Current.IsSelected && Find(app,"IntegrityAdviceVerified")==null && Review(app)==null);
            stage="VerifyElevation";
            Record("VerifyRequest",",\"request_sha256\":\""+Hash(VerifyQuestion)+"\",\"offline\":true"+ModeTag);
            Click(Find(app,null,OfflineButton));
        }
        static string BeforePlan(string details,string hash)
        {
            Require(details.Length<65536);
            int start=details.LastIndexOf(@"Intervento sul Windows in esecuzione · C:\Windows\System32",
                StringComparison.OrdinalIgnoreCase);
            Require(start>0 && Hash(details.Substring(start))==hash);
            return details.Substring(0,start).Replace("\r\n","\n");
        }
        static void VerifyImage(Process app,Process broker,string hash,DateTime boot)
        {
            brokerPid=broker.Id;
            stage="VerifyPending";
            Require(broker.Handle!=IntPtr.Zero && broker.StartTime.ToUniversalTime()>=app.StartTime.ToUniversalTime());
            SameAccount(broker);
            WaitFor(60,()=>Find(broker,null,VerifyButton)!=null);
            Require(!Need(app,"Prompt").Current.IsEnabled && Window(broker).Current.IsEnabled);
            Query(Wmi,"SELECT CommandLine,ParentProcessId FROM Win32_Process WHERE ProcessId="+brokerPid,1,row=>{
                var line=((string)row["CommandLine"]).Trim();
                var path=Binary("KernAid.Maintenance.exe");
                Require(Convert.ToInt32(row["ParentProcessId"])==appPid &&
                    (Same(line,"\""+path+"\" --review-integrity-backup") || Same(line,path+" --review-integrity-backup")));
            });
            Require(Need(broker,"Heading").Current.Name=="Riprendi o ripristina" &&
                Find(broker,null,PlanButton)==null && Find(broker,null,"Controlla e prepara il piano")==null &&
                Find(broker,null,"Avvia con backup")==null);
            var details=Value(broker,"Details");
            Require(details.Current.IsReadOnly);
            var pending=BeforePlan(details.Current.Value,hash);
            // Validate the pending state separately from the immutable plan hash.
            // P97 localizes the scope and identifies the image in UTC.
            stage="VerifyPendingScope";
            if(automatic){
                var heading=Regex.Match(pending,@"\AImmagine · ID Windows (?<utc>\d{2}/\d{2}/\d{4}-\d{2}:\d{2}) \(UTC\) · DISM e SFC\n");
                DateTime stamp;
                Require(heading.Success && DateTime.TryParseExact(heading.Groups["utc"].Value,
                    "MM/dd/yyyy-HH:mm",CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal|DateTimeStyles.AdjustToUniversal,out stamp) &&
                    stamp<boot && pending.Substring(heading.Length).StartsWith(
                        "Se hai già riavviato Windows, verifica ora il risultato. Altrimenti riavvia prima di verificare.\n",
                        StringComparison.Ordinal));
            }else{
                Require(pending.StartsWith("Immagine del ",StringComparison.Ordinal) &&
                    pending.Contains(" · Both\nPer la verifica finale serve un riavvio di Windows."));
            }
            Require(pending.Contains("Non ripeto comandi di riparazione."));
            Enter(broker,"Inf","G");
            Layout();
            Network(false);
            Require(BootUtc()==boot && Value(broker,"Inf").Current.Value=="G" &&
                BeforePlan(details.Current.Value,hash)==pending);
            stage="VerifyImage";
            Record("VerifyBroker",",\"plan_sha256\":\""+hash+"\",\"destination\":\"G\",\"offline\":true");
            Click(Find(broker,null,VerifyButton));
            // The return button is present during verification too. Wait for
            // an actual result to replace the pending view before closing it.
            WaitFor(10800,()=>{
                Network(false);
                var back=Find(broker,null,"Torna all’assistente");
                return back!=null && back.Current.IsEnabled && Find(broker,null,VerifyButton)==null &&
                    Need(broker,"Heading").Current.Name!="Riprendi o ripristina";
            },3000);
            stage="VerifyFindings";
            string title=Need(broker,"Heading").Current.Name;
            string body=Value(broker,"Details").Current.Value;
            bool healthy=false;
            if(title=="Verificato dopo il riavvio"){
                string text=BeforePlan(body,hash);
                const string clean=@" · Healthy · 0x00000000 · SHA-256 [a-f0-9]{64}\n";
                healthy=text.Contains("Il riavvio e i controlli richiesti sono riusciti.") &&
                    Regex.IsMatch(text,@"\n[a-f0-9]{64}\nDISM"+clean+"SFC"+clean);
            }
            Network(false);
            Click(Find(broker,null,"Torna all’assistente"));
            Require(broker.WaitForExit(30000));
            int code=broker.ExitCode;
            Record("VerifyReceipt",",\"exit_code\":"+code.ToString(CultureInfo.InvariantCulture)+
                ",\"plan_sha256\":\""+hash+"\",\"both_healthy\":"+(healthy?"true":"false"));
            Require(code==89506 && healthy && BootUtc()==boot);
            stage="VerifyChatReceipt";
            WaitFor(35,()=>Window(app).Current.IsEnabled && Need(app,"Prompt").Current.IsEnabled &&
                VisibleText(app,VerifyHeading) && VisibleText(app,VerifyNote));
            if(automatic)Require(AutoSelected(app));
            Network(false);
            Record("VerifyDone",",\"exit_code\":89506,\"plan_sha256\":\""+hash+
                "\",\"verified_after_boot\":true,\"chat_receipt\":true,\"functional_test\":false");
        }
        static int Verify(string[] args)
        {
            bool started=false;
            try{
                session=Process.GetCurrentProcess().SessionId;
                Guest();
                Require(Regex.IsMatch(args[0],@"\A[0-9a-f]{32}\z") &&
                    args.Skip(1).Take(2).All(s=>Regex.IsMatch(s,@"\A[0-9a-fA-F]{64}\z")) &&
                    Regex.IsMatch(args[3],@"\A[0-9a-fA-F]{32}\z") && !Same(args[3],Os));
                nonce=args[0];backup=args[3];folder=@"C:\ProgramData\KernAid-P96-UI-"+nonce;
                string self=Process.GetCurrentProcess().MainModule.FileName;
                Require(Same(self,Local("P96UiVerify.exe")) || Same(self,Local("P96UiTrial.exe")));
                Plain(folder);
                var acl=Directory.GetAccessControl(folder);
                Require(acl.AreAccessRulesProtected);
                Protected(acl);
                Require(!File.Exists(Local("VerifyDone.json")));
                Record("VerifyStart");
                started=true;
                stage="VerifyLayout";
                Layout();
                Network(false);
                stage="VerifyPrevious";
                var boot=BootUtc();
                var hash=PreviousRun(boot);
                stage="VerifyPins";
                using(var a=Lock("KernAid.exe",args[1]))
                using(var b=Lock("KernAid.Maintenance.exe",args[2]))
                using(var app=GetWindow("KernAid",60)){
                    OpenVerification(app,boot);
                    using(var broker=GetWindow("KernAid.Maintenance",240))VerifyImage(app,broker,hash,boot);
                }
                return 0;
            } catch(Exception error){
                try {
                    if(started)Record("VerifyFailure",",\"step\":\""+stage+"\",\"error\":"+
                        error.HResult.ToString(CultureInfo.InvariantCulture));
                } catch(Exception){}
                return 1;
            }
        }
        [MTAThread]
        static int Main(string[] args)
        {
#if PORTABLE_REPAIR_TRIAL
            if(args.Length>=7 && args[6]=="portable")return Portable(args);
#endif
            if(args.Length==5 && args[4]=="verify")return Verify(args);
            try {
                session=Process.GetCurrentProcess().SessionId;
                Guest();
                Require(args.Length==4 && Regex.IsMatch(args[0],@"\A[0-9a-f]{32}\z") &&
                        args.Skip(1).Take(2).All(s=>Regex.IsMatch(s,@"\A[0-9a-fA-F]{64}\z")) &&
                        Regex.IsMatch(args[3],@"\A[0-9a-fA-F]{32}\z") && !Same(args[3],Os));
                nonce=args[0];backup=args[3];
                folder=@"C:\ProgramData\KernAid-P96-UI-"+nonce;
                Require(Same(Process.GetCurrentProcess().MainModule.FileName,Local("P96UiTrial.exe")));
                Plain(folder);
                var acl=Directory.GetAccessControl(folder);
                Require(acl.AreAccessRulesProtected);
                Protected(acl);
                Require(!File.Exists(Local("Offline.ok")) && !File.Exists(Local("Approve.ok")));
                Record("Start");
                receipts=true;
                stage="Layout";
                Layout();
                stage="SignedPins";
                using(var a=Lock("KernAid.exe",args[1]))
                using(var b=Lock("KernAid.Maintenance.exe",args[2])){
                    stage="FindApp";
                    using(var app=GetWindow("KernAid",60)){
                        Chat(app);
                        using(var broker=GetWindow("KernAid.Maintenance",120))Repair(app,broker);
                    }
                }
                return 0;
            } catch(Exception error) {
                try {
                    if(receipts)Record("Failure",",\"step\":\""+stage+"\",\"error\":"+
                        error.HResult.ToString(CultureInfo.InvariantCulture));
                } catch(Exception){}
                return 1;
            }
        }
    }
}
