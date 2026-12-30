// Build P96UiTrial.cs + PortableChatTrial.cs + this source with the standard
// UIA references, /define:PORTABLE_REPAIR_TRIAL /main:KernAid.Lab.P96UiTrial
// PortableRepairTrial.exe NONCE LAUNCHER_SHA APP_SHA BROKER_SHA H_ID G_ID portable [verify]
// Stage under C:\ProgramData\KernAid-P96-Repair-NONCE, same ACL as P96UiTrial.
// Both times launch H:\KernAid.exe separately as interactive AiAgent Limited.
// Use the original signals and receipt protocol. Also wait for PortableClosed
// before reboot and VerifyPortableClosed after the second run. Host verifies
// publisher, image and pins and owns the exclusive lock and network window.
#if PORTABLE_REPAIR_TRIAL
using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Windows.Automation;

namespace KernAid.Lab
{
    internal static partial class PortableChatTrial
    {
        internal static void Media(string[] args)
        {
            session=Process.GetCurrentProcess().SessionId;
            Layout(args[4],args[5]);
            Query(Wmi,"SELECT VolumeName,DriveType FROM Win32_LogicalDisk WHERE DeviceID='D:'",1,row=>
                Require((string)row["VolumeName"]=="CENA_X64FREE_IT-IT_DV9" && Convert.ToInt32(row["DriveType"])==5));
            var g=new DriveInfo("G");
            Require(g.IsReady && g.VolumeLabel=="KERNAIDIMAGE" && g.DriveFormat=="NTFS");
        }
        internal static string LiveBinary(string name)
        {
            Require(!launcher.HasExited && !chat.HasExited && chat.SessionId==session &&
                launcher.SessionId==session && session==WTSGetActiveConsoleSessionId());
            return Path.Combine(cache,name);
        }
        // Verify the exact locked handles in addition to the three independent
        // host pins. Cache only, no UI, no certificate retrieval during recovery.
        [StructLayout(LayoutKind.Sequential)]
        struct TrustFile {internal uint Size;internal IntPtr Name,Handle,Subject;}
        [StructLayout(LayoutKind.Sequential)]
        struct TrustData
        {
            internal uint Size;internal IntPtr Policy,Sip;
            internal uint UI,Revocation,Choice;internal IntPtr File;
            internal uint Action;internal IntPtr State,Url;
            internal uint Flags,Context;internal IntPtr Signature;
        }
        [DllImport("wintrust.dll",ExactSpelling=true)]
        static extern int WinVerifyTrust(IntPtr window,ref Guid action,ref TrustData data);
        static void Signed(FileStream file)
        {
            var action=new Guid("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");
            var image=new TrustFile {Size=(uint)Marshal.SizeOf(typeof(TrustFile)),Handle=file.SafeFileHandle.DangerousGetHandle()};
            var data=new TrustData {Size=(uint)Marshal.SizeOf(typeof(TrustData)),UI=2,Choice=1,Flags=0x1000};
            try{
                image.Name=Marshal.StringToCoTaskMemUni(file.Name);
                data.File=Marshal.AllocCoTaskMem((int)image.Size);
                Marshal.StructureToPtr(image,data.File,false);
                int status=WinVerifyTrust(new IntPtr(-1),ref action,ref data);
                if(status!=0)throw new ExternalException("WinVerifyTrust",status);
            }finally{
                Marshal.FreeCoTaskMem(data.File);
                Marshal.FreeCoTaskMem(image.Name);
                GC.KeepAlive(file);
            }
        }
        internal static void PinnedSession(string[] args,Action<string> progress,Action<Process,Process> trial)
        {
            try{
                progress("Launcher");
                using(var source=Pin(Origin,args[1])){
                    Signed(source);
                    progress("Processes");Processes();
                    progress("Cache");
                    using(var app=Pin(LiveBinary("KernAid.exe"),args[2]))
                    using(var broker=Pin(LiveBinary("KernAid.Maintenance.exe"),args[3])){
                        Signed(app);Signed(broker);
                        WaitFor(45,()=>Find("BuildLabel")!=null);
                        Require(Find("BuildLabel").Current.Name=="Windows  x64    /    P96 preview");
                        trial(launcher,chat);
                    }
                    // Release both cache handles before the app exits. Only
                    // the original launcher may reclaim its temporary files.
                    progress("Close");
                    ((WindowPattern)Window().GetCurrentPattern(WindowPattern.Pattern)).Close();
                    Require(chat.WaitForExit(30000) && chat.ExitCode==0);
                    progress("Reclaim");
                    Require(launcher.WaitForExit(150000) && launcher.ExitCode==0);
                    WaitFor(10,Reclaimed);
                    NoBroker();Media(args);
                }
            }finally{
                if(chat!=null)chat.Dispose();
                if(launcher!=null)launcher.Dispose();
            }
        }
    }

    internal static partial class P96UiTrial
    {
        static string[] portable;
        static int Portable(string[] args)
        {
            bool verify=args.Length==8 && args[7]=="verify";
            string prefix=verify?"Verify":"";
            try{
                session=Process.GetCurrentProcess().SessionId;
                Guest();
                Require((args.Length==7 || verify) && args[6]=="portable" &&
                    Regex.IsMatch(args[0],@"\A[a-f0-9]{32}\z") &&
                    args.Skip(1).Take(3).All(s=>Regex.IsMatch(s,@"\A[a-fA-F0-9]{64}\z")) &&
                    args.Skip(4).Take(2).All(s=>Regex.IsMatch(s,@"\A[a-fA-F0-9]{32}\z") && !Same(s,Os)) &&
                    !Same(args[4],args[5]));
                nonce=args[0];backup=args[5];portable=args;
                folder=@"C:\ProgramData\KernAid-P96-Repair-"+nonce;
                Require(Same(Process.GetCurrentProcess().MainModule.FileName,Local("PortableRepairTrial.exe")));
                Plain(folder);
                var acl=Directory.GetAccessControl(folder);
                Require(acl.AreAccessRulesProtected);
                Protected(acl);
                if(verify)Require(!File.Exists(Local("VerifyDone.json")));
                else Require(!Directory.EnumerateFiles(folder,"*.json").Any() &&
                    !File.Exists(Local("Offline.ok")) && !File.Exists(Local("Approve.ok")));
                Record(prefix+"Start");receipts=true;
                stage=prefix+"Layout";Layout();Network(!verify);NoBroker();
                string bundle=Hash(String.Join("|",args.Skip(1).Take(5)).ToLowerInvariant());
                string plan=null,previousCache=null;
                DateTime boot=BootUtc();
                if(verify){
                    stage="VerifyPrevious";
                    plan=PreviousRun(boot);
                    var previous=DateTime.MinValue;
                    var pins=Previous("PortablePins",@",""bundle_sha256"":"""+bundle+
                        @""",""cache_sha256"":""(?<cache>[a-f0-9]{64})"",""launcher"":[1-9][0-9]{0,9},""signed"":true",ref previous,boot);
                    previousCache=pins.Groups["cache"].Value;
                    var request=Previous("Request",Regex.Escape(",\"request_sha256\":\""+Hash(Request)+"\",\"assisted\":true"),ref previous,boot);
                    var closed=Previous("PortableClosed",@",""cache_reclaimed"":true",ref previous,boot);
                    Require(pins.Groups["broker"].Value=="0" && closed.Groups["broker"].Value!="0" &&
                        pins.Groups["chat"].Value==request.Groups["chat"].Value &&
                        closed.Groups["chat"].Value==request.Groups["chat"].Value);
                }
                PortableChatTrial.PinnedSession(args,s=>stage=prefix+s,(launcher,app)=>{
                    appPid=app.Id;
                    string cache=Hash(Path.GetDirectoryName(app.MainModule.FileName).ToUpperInvariant());
                    Require(cache!=previousCache && BootUtc()==boot && launcher.StartTime.ToUniversalTime()>=boot);
                    Network(!verify);
                    Record(prefix+"PortablePins",",\"bundle_sha256\":\""+bundle+"\",\"cache_sha256\":\""+
                        cache+"\",\"launcher\":"+launcher.Id+",\"signed\":true");
                    if(verify)OpenVerification(app,boot);else Chat(app);
                    using(var broker=GetWindow("KernAid.Maintenance",240)){
                        if(verify)VerifyImage(app,broker,plan,boot);
                        else {SameAccount(broker);Repair(app,broker);}
                    }
                });
                Network(false);
                Record(prefix+"PortableClosed",",\"cache_reclaimed\":true");
                return 0;
            }catch(Exception e){
                try{if(receipts)Record(prefix+"Failure",",\"step\":\""+stage+"\",\"error\":"+
                    e.HResult.ToString(CultureInfo.InvariantCulture));}catch(Exception){}
                return 1;
            }
        }
    }
}
#endif
