// KernAid-LAB only. Compile like P96UiTrial.cs with .NET Framework 4.8, x64.
// PortableChatTrial.exe NONCE LAUNCHER_SHA256 APP_SHA256 BROKER_SHA256 H_ID G_ID
// The host verifies the publisher and exact private image, owns the VM lock
// and network window, and stages ONLY this observer under a protected
// C:\ProgramData\KernAid-P96-Portable-NONCE on the disposable guest. Start
// H:\KernAid.exe as interactive AiAgent (Limited), no arguments. Then start
// this observer (Highest) in the same console. Disconnect on Consulted.json
// or failure, always disconnect in the host finally. No approvals or signals.
// Only the app's own launcher extracts, transfers its profile and reclaims
// its private temporary session. This observer never launches a process.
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
    internal static partial class PortableChatTrial
    {
        const string Question="Ripara Windows con DISM e SFC, con backup e rollback.";
        const string Origin=@"H:\KernAid.exe", OS="600224801DB93346B8BC0DE4DA1F3336";
        const string Storage=@"root\Microsoft\Windows\Storage", Wmi=@"root\cimv2";
        const string Admin="S-1-5-32-544", SystemAccount="S-1-5-18";
        static string nonce,folder,stage="Start",cache;
        static int session,launcherPid,chatPid;
        static Process launcher,chat;
        [DllImport("kernel32.dll")]static extern uint WTSGetActiveConsoleSessionId();
        [DllImport("user32.dll")]static extern int GetSystemMetrics(int index);
        [DllImport("advapi32.dll")]static extern bool OpenProcessToken(IntPtr process,uint access,out IntPtr token);
        [DllImport("advapi32.dll")]static extern bool GetTokenInformation(IntPtr token,int kind,out int value,int bytes,out int needed);
        [DllImport("kernel32.dll")]static extern bool CloseHandle(IntPtr handle);
        static void Require(bool ok){if(!ok)throw new InvalidDataException();}
        static bool Same(string a,string b){return String.Equals(a,b,StringComparison.OrdinalIgnoreCase);}
        static void Plain(string file)
        {
            for(string p=file;!String.IsNullOrEmpty(p);p=Path.GetDirectoryName(p))
                Require((File.GetAttributes(p)&FileAttributes.ReparsePoint)==0);
        }
        static void Receipt(string name,string fields="")
        {
            string path=Path.Combine(folder,name+".json");
            string text=String.Format(CultureInfo.InvariantCulture,
                "{{\"stage\":\"{0}\",\"nonce\":\"{1}\",\"utc\":\"{2:o}\",\"launcher\":{3},\"chat\":{4}{5}}}",
                name,nonce,DateTime.UtcNow,launcherPid,chatPid,fields);
            byte[] data=Encoding.ASCII.GetBytes(text);
            using(var f=new FileStream(path+".tmp",FileMode.CreateNew,FileAccess.Write,FileShare.None)){
                f.Write(data,0,data.Length);f.Flush(true);
            }
            File.Move(path+".tmp",path);
        }
        static void Query(string scope,string query,int count,Action<ManagementObject> visit)
        {
            var options=new EnumerationOptions {Timeout=TimeSpan.FromSeconds(15),ReturnImmediately=true};
            using(var search=new ManagementObjectSearcher(scope,query,options))
            using(var rows=search.Get()){
                int n=0;
                foreach(ManagementObject row in rows)using(row){Require(++n<=Math.Abs(count));visit(row);}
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
        static void ProtectedFolder()
        {
            Require(Same(Process.GetCurrentProcess().MainModule.FileName,Path.Combine(folder,"PortableChatTrial.exe")));
            Plain(folder);
            var acl=Directory.GetAccessControl(folder);
            string owner=acl.GetOwner(typeof(SecurityIdentifier)).Value;
            Require((owner==Admin || owner==SystemAccount) && acl.AreAccessRulesProtected);
            foreach(FileSystemAccessRule rule in acl.GetAccessRules(true,true,typeof(SecurityIdentifier))){
                string sid=rule.IdentityReference.Value;
                if(sid!=Admin && sid!=SystemAccount && rule.AccessControlType==AccessControlType.Allow)
                    Require((rule.FileSystemRights & ~(FileSystemRights.ReadAndExecute|FileSystemRights.Synchronize))==0);
            }
            Require(!Directory.EnumerateFiles(folder,"*.json").Any());
        }
        static void Layout(string h,string g)
        {
            Guest();
            int seen=0;
            var ids=new[]{OS,g,h};
            Query(Storage,"SELECT Number,UniqueId,IsBoot,IsSystem,Size,BusType,Location FROM MSFT_Disk",3,row=>{
                int i=Convert.ToInt32(row["Number"]);
                Require(i>=0 && i<3 && Same((string)row["UniqueId"],ids[i]) &&
                    (bool)row["IsBoot"]==(i==0) && (bool)row["IsSystem"]==(i==0));
                if(i==0)Require(Convert.ToUInt64(row["Size"])==(100UL<<30));
                // This guest exposes its Hyper-V SCSI data disks as SAS (10).
                if(i!=0)Require(Convert.ToInt32(row["BusType"])==10 &&
                    ((string)row["Location"]).EndsWith(i==1?"LUN 4":"LUN 5",StringComparison.OrdinalIgnoreCase));
                if(i==2)Require(Convert.ToUInt64(row["Size"])==(1UL<<30));
                seen|=1<<i;
            });
            Require(seen==7);
            seen=0;
            Query(Storage,"SELECT DriveLetter,DiskNumber FROM MSFT_Partition",-48,row=>{
                if(row["DriveLetter"]==null)return;
                int i="CGH".IndexOf(Convert.ToChar(row["DriveLetter"]));
                if(i<0)return;
                Require(Convert.ToInt32(row["DiskNumber"])==i && (seen&(1<<i))==0);
                seen|=1<<i;
            });
            Require(seen==7);
            var drive=new DriveInfo("H");
            Require(drive.IsReady && drive.DriveType==DriveType.Fixed && drive.VolumeLabel=="KERNAID" &&
                drive.DriveFormat=="FAT");
        }
        static FileStream Pin(string path,string pin,bool fullAuto=false)
        {
            Plain(path);
            Require(!File.Exists(path+".config") && !File.Exists(path+".local") && !Directory.Exists(path+".local"));
            var file=File.Open(path,FileMode.Open,FileAccess.Read,FileShare.Read);
            try{
                using(var hash=SHA256.Create())
                    Require(Same(BitConverter.ToString(hash.ComputeHash(file)).Replace("-",""),pin));
                Require(FileVersionInfo.GetVersionInfo(path).FileVersion==(fullAuto?"0.3.0.97":"0.3.0.96"));
                return file;
            }catch{file.Dispose();throw;}
        }
        static void WaitFor(int seconds,Func<bool> ready)
        {
            var clock=Stopwatch.StartNew();
            while(clock.Elapsed.TotalSeconds<seconds){
                try{if(ready())return;}catch(ElementNotAvailableException){}
                Thread.Sleep(500);
            }
            throw new TimeoutException();
        }
        static void NoBroker()
        {
            Require(Process.GetProcessesByName("KernAid.Maintenance").Length==0);
        }
        static void Online()
        {
            var active=NetworkInterface.GetAllNetworkInterfaces().Single(n=>
                n.NetworkInterfaceType!=NetworkInterfaceType.Loopback && n.OperationalStatus==OperationalStatus.Up);
            Require(active.GetPhysicalAddress().ToString()=="00155DB27703");
        }
        static void Limited(Process p)
        {
            Require(!p.HasExited && p.SessionId==session);
            IntPtr token;
            Require(OpenProcessToken(p.Handle,8,out token));
            try{
                int elevated,size;
                Require(GetTokenInformation(token,20,out elevated,4,out size) && size==4 && elevated==0);
                using(var user=WindowsIdentity.GetCurrent())
                using(var processUser=new WindowsIdentity(token))
                    Require(user.User==processUser.User);
            }finally{CloseHandle(token);}
        }
        static void Processes()
        {
            WaitFor(210,()=>{
                NoBroker();
                var pair=Process.GetProcessesByName("KernAid");
                try{
                    Require(pair.Length<=2);
                    if(pair.Length<2)return false;
                    launcher=pair.Single(p=>Same(p.MainModule.FileName,Origin));
                    chat=pair.Single(p=>p.Id!=launcher.Id);
                    if(chat.MainWindowHandle==IntPtr.Zero)return false;
                    launcherPid=launcher.Id;chatPid=chat.Id;
                    return true;
                }finally{if(chatPid==0)foreach(var p in pair)p.Dispose();}
            });
            Limited(launcher);Limited(chat);
            Require(chat.StartTime>=launcher.StartTime && launcher.StartTime.ToUniversalTime()>DateTime.UtcNow.AddMinutes(-6));
            string path=chat.MainModule.FileName;
            cache=Path.GetDirectoryName(path);
            string local=Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            Require(Same(Path.GetDirectoryName(cache),local) &&
                Regex.IsMatch(Path.GetFileName(cache),@"\AKernAid-[a-f0-9]{32}\z") &&
                Same(path,Path.Combine(cache,"KernAid.exe")));
            Plain(cache);
            Require(Directory.GetAccessControl(cache).AreAccessRulesProtected);
            Query(Wmi,"SELECT ParentProcessId,CommandLine FROM Win32_Process WHERE ProcessId="+chatPid,1,row=>{
                string command=((string)row["CommandLine"]).Trim();
                Require(Convert.ToInt32(row["ParentProcessId"])==launcherPid &&
                    (Same(command,"\""+path+"\" --portable-profile") || Same(command,path+" --portable-profile")));
            });
        }
        static AutomationElement Window()
        {
            NoBroker();
            Require(!launcher.HasExited && !chat.HasExited && WTSGetActiveConsoleSessionId()==session);
            var w=AutomationElement.FromHandle(chat.MainWindowHandle);
            Require(w!=null && w.Current.ProcessId==chatPid && w.Current.IsEnabled);
            return w;
        }
        static AutomationElement Find(string id)
        {
            var list=Window().FindAll(TreeScope.Descendants,new PropertyCondition(AutomationElement.AutomationIdProperty,id));
            Require(list.Count<=1);
            if(list.Count==0)return null;
            Require(list[0].Current.ProcessId==chatPid);
            return list[0];
        }
        static void Consult()
        {
            stage="Home";
            WaitFor(45,()=>Find("Prompt")!=null && Find("Assist")!=null && Find("BuildLabel")!=null);
            Require(Find("BuildLabel").Current.Name=="Windows  x64    /    P96 preview" &&
                Find("IntegrityAdviceVerified")==null && Find("IntegrityReviewBoth")==null);
            var assist=(SelectionItemPattern)Find("Assist").GetCurrentPattern(SelectionItemPattern.Pattern);
            assist.Select();WaitFor(10,()=>assist.Current.IsSelected);
            var input=(ValuePattern)Find("Prompt").GetCurrentPattern(ValuePattern.Pattern);
            var ai=(TogglePattern)Find("AI").GetCurrentPattern(TogglePattern.Pattern);
            Require(!input.Current.IsReadOnly && input.Current.Value=="" && ai.Current.ToggleState==ToggleState.On);
            input.SetValue(Question);
            var send=Find("Send");
            Online();
            Require(assist.Current.IsSelected && input.Current.Value==Question && send.Current.IsEnabled &&
                send.Current.ControlType==ControlType.Button);
            stage="Consult";
            Receipt("Request",",\"p96_label\":true,\"assisted\":true,\"combined\":true");
            ((InvokePattern)send.GetCurrentPattern(InvokePattern.Pattern)).Invoke();
            WaitFor(280,()=>{
                Online();
                var hint=Find("IntegrityAdviceVerified");
                var review=Find("IntegrityReviewBoth");
                return hint!=null && hint.Current.Name.StartsWith("GemRouter · ",StringComparison.Ordinal) &&
                    review!=null && review.Current.ControlType==ControlType.Button &&
                    Find("Prompt").Current.IsEnabled && assist.Current.IsSelected;
            });
            NoBroker();
            Receipt("Consulted",",\"gemrouter_validated\":true,\"combined_review_visible\":true,\"maintenance_opened\":false");
        }
        static bool Reclaimed()
        {
            try{File.GetAttributes(cache);return false;}
            catch(FileNotFoundException){return true;}
            catch(DirectoryNotFoundException){return true;}
        }
        [MTAThread]
        static int Main(string[] args)
        {
            bool started=false;
            try{
                session=Process.GetCurrentProcess().SessionId;
                Guest();
                Require(args.Length==6 && Regex.IsMatch(args[0],@"\A[a-f0-9]{32}\z") &&
                    args.Skip(1).Take(3).All(s=>Regex.IsMatch(s,@"\A[a-fA-F0-9]{64}\z")) &&
                    args.Skip(4).All(s=>Regex.IsMatch(s,@"\A[a-fA-F0-9]{32}\z") && !Same(s,OS)) && !Same(args[4],args[5]));
                nonce=args[0];folder=@"C:\ProgramData\KernAid-P96-Portable-"+nonce;
                ProtectedFolder();
                Receipt("Start");started=true;
                stage="Layout";Layout(args[4],args[5]);Online();NoBroker();
                stage="Launcher";
                using(var source=Pin(Origin,args[1])){
                    stage="Processes";Processes();
                    stage="Cache";
                    // Release both cache handles before closing or the launcher
                    // cannot reclaim these files using its exclusive handles.
                    using(var app=Pin(chat.MainModule.FileName,args[2]))
                    using(var broker=Pin(Path.Combine(cache,"KernAid.Maintenance.exe"),args[3])){
                        Receipt("Pinned",",\"p96\":true,\"limited\":true,\"temporary_session\":true,\"launcher_sha256\":\""+
                            args[1]+"\",\"app_sha256\":\""+args[2]+"\",\"broker_sha256\":\""+args[3]+"\"");
                        Consult();
                    }
                    stage="Close";
                    ((WindowPattern)Window().GetCurrentPattern(WindowPattern.Pattern)).Close();
                    Require(chat.WaitForExit(30000) && chat.ExitCode==0);
                    stage="Reclaim";
                    Require(launcher.WaitForExit(150000) && launcher.ExitCode==0);
                    WaitFor(10,Reclaimed);
                    NoBroker();Layout(args[4],args[5]);
                    Receipt("Done",",\"gemrouter_validated\":true,\"cache_reclaimed\":true,\"repair_attempted\":false");
                }
                return 0;
            }catch(Exception e){
                try{if(started)Receipt("Failure",",\"step\":\""+stage+"\",\"error\":"+e.HResult.ToString(CultureInfo.InvariantCulture));}
                catch(Exception){}
                return 1;
            }finally{
                if(chat!=null)chat.Dispose();
                if(launcher!=null)launcher.Dispose();
            }
        }
    }
}
