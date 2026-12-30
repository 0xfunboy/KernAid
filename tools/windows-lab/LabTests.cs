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

namespace KernAid.Lab
{
    // Guest-only, ordinary interactive account. No path, arguments, script,
    // command line or provider data are accepted from the KVP channel.
    internal static class LabTests
    {
        const string Uuid="06946421-77db-4b33-9942-639e7ffd9aeb";
        const string Waiting="WAIT NET interfaces=1 up=0 configured=0 expect_configured=1 timeout_s=110";
        const string LocalPrefix="Risultati locali in ";
        const long Missing=9999999999L;
        const int MaxReport=512*1024;
        static readonly CultureInfo Inv=CultureInfo.InvariantCulture;
        static readonly string[] Groups={"AgentTests","KnowledgeTests","OfflineWindowTests","MaintenanceTests",
            "CollectorTests","DesktopTests","PackageTests","GuestFaultTests"};

        static void Require(bool ok) { if(!ok)throw new InvalidDataException(); }

        static string Disc()
        {
            Require(Environment.Is64BitProcess && Environment.UserInteractive);
            using(var current=Process.GetCurrentProcess())Require(current.SessionId!=0);
            using(var token=WindowsIdentity.GetCurrent())
                Require(!new WindowsPrincipal(token).IsInRole(WindowsBuiltInRole.Administrator));
            using(var q=new ManagementObjectSearcher("SELECT UUID FROM Win32_ComputerSystemProduct")) {
                q.Options.Timeout=TimeSpan.FromSeconds(5);
                using(var rows=q.Get()) {
                    int count=0;
                    foreach(ManagementObject row in rows)using(row) {
                        Require(String.Equals(row["UUID"] as string,Uuid,StringComparison.OrdinalIgnoreCase));
                        count++;
                    }
                    Require(count==1);
                }
            }
            var control=new DriveInfo(Path.GetPathRoot(typeof(LabTests).Assembly.Location));
            Require(control.DriveType==DriveType.CDRom && control.VolumeLabel=="KERNAID_CTRL");
            var qa=DriveInfo.GetDrives().Single(d=>d.DriveType==DriveType.CDRom && d.IsReady && d.VolumeLabel=="KERNAID_QA");
            Require(qa.Name!=control.Name);
            return qa.RootDirectory.FullName;
        }

        static void Plain(string path)
        {
            for(string p=path;!String.IsNullOrEmpty(p);p=Path.GetDirectoryName(p))
                Require((File.GetAttributes(p)&FileAttributes.ReparsePoint)==0);
        }

        // Restrict assembly/config probing as well as the pinned entry point.
        // VerificaLab.exe verifies the hashes of its own fixed child set.
        static void CheckFolder(string dir,IEnumerable<string> names)
        {
            Plain(dir);
            var expected=new HashSet<string>(names,StringComparer.Ordinal);
            foreach(string item in Directory.EnumerateFileSystemEntries(dir)) {
                Require(expected.Remove(Path.GetFileName(item)));
                Plain(item);
            }
            Require(expected.Count==0);
        }

        static string Target(string root,bool network)
        {
            CheckFolder(root,new[]{"VerificaLab.exe","NativeProbe.exe","Controlli.exe","QA","App"});
            var qa=Path.Combine(root,"QA");
            CheckFolder(qa,Groups.Select(name=>name+".exe").Concat(new[]{"GuestNetworkTests.exe"}));
            CheckFolder(Path.Combine(root,"App"),new[]{"KernAid.exe","KernAid.exe.sha256","KernAid.Maintenance.exe",
                "KernAid.Maintenance.exe.sha256","PROVA.txt","LEGGIMI.txt","Gemrouter.private"});
            return network ? Path.Combine(qa,"GuestNetworkTests.exe") : Path.Combine(root,"VerificaLab.exe");
        }

        static ProcessStartInfo StartInfo(string file)
        {
            var info=new ProcessStartInfo(file) {
                WorkingDirectory=Environment.SystemDirectory, UseShellExecute=false, CreateNoWindow=true,
                RedirectStandardOutput=true
            };
            info.EnvironmentVariables.Clear();
            foreach(string key in new[]{"SystemRoot","WINDIR","TEMP","TMP","USERPROFILE","LOCALAPPDATA","APPDATA",
                "ProgramData","ProgramFiles","ProgramFiles(x86)","CommonProgramFiles","SystemDrive","ComSpec",
                "PROCESSOR_ARCHITECTURE","NUMBER_OF_PROCESSORS"}) {
                string value=Environment.GetEnvironmentVariable(key);
                if(value!=null)info.EnvironmentVariables[key]=value;
            }
            info.EnvironmentVariables["PATH"]=Environment.SystemDirectory;
            return info;
        }

        // Closing the job terminates outstanding nested QA and collector
        // processes too, including when a child has stopped responding.
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode)]
        static extern SafeFileHandle CreateJobObject(IntPtr attributes,string name);
        [DllImport("kernel32.dll")]
        static extern bool SetInformationJobObject(SafeFileHandle job,int infoClass,byte[] buffer,uint length);
        [DllImport("kernel32.dll")]
        static extern bool AssignProcessToJobObject(SafeFileHandle job,IntPtr process);

        static void CheckTime(Stopwatch timer,int seconds,CancellationToken cancel)
        {
            cancel.ThrowIfCancellationRequested();
            if(timer.Elapsed.TotalSeconds>=seconds)throw new TimeoutException();
        }

        static int Execute(string file,bool network,Action<string> receive,CancellationToken cancel)
        {
            var timer=Stopwatch.StartNew();
            int seconds=network ? 200 : 1650;
            using(var job=CreateJobObject(IntPtr.Zero,null)) {
                // x64 JOBOBJECT_EXTENDED_LIMIT_INFORMATION, LimitFlags at byte 16.
                var info=new byte[144];
                BitConverter.GetBytes(0x2000).CopyTo(info,16); // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                Require(!job.IsInvalid && SetInformationJobObject(job,9,info,(uint)info.Length));
                cancel.ThrowIfCancellationRequested();
                using(var proc=Process.Start(StartInfo(file))) {
                    try {
                        Require(AssignProcessToJobObject(job,proc.Handle));
                        var line=new StringBuilder();
                        var buffer=new char[512];
                        int total=0;
                        while(true) {
                            CheckTime(timer,seconds,cancel);
                            var read=proc.StandardOutput.ReadAsync(buffer,0,buffer.Length);
                            while(!read.Wait(100))CheckTime(timer,seconds,cancel);
                            if(read.Result==0)break;
                            total+=read.Result;
                            Require(total<=4096);
                            for(int i=0;i<read.Result;i++) {
                                if(buffer[i]=='\n') {
                                    receive(line.ToString().TrimEnd('\r'));
                                    line.Clear();
                                } else line.Append(buffer[i]);
                            }
                        }
                        Require(line.Length==0);
                        while(!proc.WaitForExit(100))CheckTime(timer,seconds,cancel);
                        return proc.ExitCode;
                    } finally {
                        try { if(!proc.HasExited)proc.Kill(); } catch(InvalidOperationException) {}
                    }
                }
            }
        }

        internal static string ResultPath(string line,string storage)
        {
            Require(line.StartsWith(LocalPrefix,StringComparison.Ordinal));
            string full=line.Substring(LocalPrefix.Length);
            Guid id;
            Require(Guid.TryParseExact(Path.GetFileName(full),"N",out id) && id!=Guid.Empty);
            string expected=Path.Combine(storage,id.ToString("N"));
            Require(full==expected);
            return Path.Combine(expected,"Esiti.txt");
        }

        static string ReadResult(string file,DateTime started)
        {
            Plain(file);
            Require(Directory.GetCreationTimeUtc(Path.GetDirectoryName(file))>=started.AddSeconds(-2) &&
                File.GetCreationTimeUtc(file)>=started.AddSeconds(-2));
            using(var input=new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.Read)) {
                Require(input.Length>0 && input.Length<=MaxReport);
                using(var reader=new StreamReader(input,new UTF8Encoding(false,true)))return reader.ReadToEnd();
            }
        }

        static int Num(string text) {return Int32.Parse(text,NumberStyles.AllowLeadingSign,Inv);}
        static string Csv(long[] fields) {return String.Join(",",fields.Select(n=>n.ToString(Inv)));}
        static void Copy(Match match,long[] fields,int offset,params int[] limits)
        {
            Require(match.Success);
            for(int i=0;i<limits.Length;i++) {
                int value=Num(match.Groups[i+1].Value);
                Require(value>=-1 && value<=limits[i]);
                fields[offset+i]=value==-1 ? Missing : value;
            }
        }

        // Eight process exit codes followed by CPU before/after, high samples,
        // own load, sampling periods, CPU/RAM peaks and the four PnP counters.
        internal static string Suite(string text,int exit)
        {
            Require(text.Length<=MaxReport && (exit==0 || exit==1));
            var stats=Enumerable.Repeat(Missing,20).ToArray();
            int group=0, failed=0;
            bool pnp=false, cpu=false, closed=false;
            using(var reader=new StringReader(text)) {
                string line=reader.ReadLine();
                Require(line!=null && Regex.IsMatch(line,@"\AKernAid 0\.3\.0 / prova P[0-9]+ GemRouter / Windows "));
                while((line=reader.ReadLine())!=null) {
                    Require(!closed && line.Length<=8192);
                    var entry=Regex.Match(line,@"\A([A-Za-z]+Tests) code=(-?[0-9]{1,10})\z");
                    if(entry.Success) {
                        Require(group<Groups.Length && entry.Groups[1].Value==Groups[group]);
                        int code=Num(entry.Groups[2].Value);
                        if(code!=0)failed++;
                        stats[group++]=unchecked((uint)code);
                    } else if(group==6 && line.StartsWith("UI PnP ",StringComparison.Ordinal)) {
                        Require(!pnp);
                        Copy(Regex.Match(line,@"\AUI PnP complete=(-?[0-9]+) count=(-?[0-9]+) faults=(-?[0-9]+) offers=(-?[0-9]+)\z"),
                            stats,16,1,100000,100000,100000);
                        if(stats[16]==1)Require(stats[17]!=Missing && stats[17]>0 && stats[18]<=stats[17]);
                        pnp=true;
                    } else if(group==8 && (line.StartsWith("PASS CPU ",StringComparison.Ordinal) || line.StartsWith("FAIL CPU ",StringComparison.Ordinal))) {
                        Require(!cpu);
                        bool pass=stats[7]==0;
                        string prefix=(pass?"PASS":"FAIL")+" CPU code="+stats[7].ToString(Inv);
                        Require(line.StartsWith(prefix,StringComparison.Ordinal));
                        if(pass || line!=prefix) {
                            Copy(Regex.Match(line.Substring(prefix.Length),@"\A avg=(-?[0-9]+)/(-?[0-9]+) high=(-?[0-9]+) own=(-?[0-9]+) ms=(-?[0-9]+)/(-?[0-9]+) peak=(-?[0-9]+) ram=(-?[0-9]+)\z"),
                                stats,8,100,100,5,120,60000,60000,100,100);
                        }
                        if(pass)Require(!stats.Skip(8).Take(8).Contains(Missing) && stats[8]>=stats[9]+10 &&
                            stats[10]>=4 && stats[11]>=50 && stats[9]<=stats[14] && stats[14]<85 && stats[15]<85 &&
                            Math.Min(stats[12],stats[13])>=3500 && Math.Max(stats[12],stats[13])<=5000 &&
                            Math.Max(stats[12],stats[13])*4<=Math.Min(stats[12],stats[13])*5);
                        cpu=true;
                    } else if(line.StartsWith("Gruppi di test falliti",StringComparison.Ordinal)) {
                        Require(group==Groups.Length && line=="Gruppi di test falliti "+failed.ToString(Inv));
                        closed=true;
                    }
                }
            }
            Require(closed && (exit==0)==(failed==0) && (pnp || stats[5]!=0) && (cpu || stats[7]!=0));
            return Csv(stats);
        }

        internal static string Network(string line,bool waited,int exit)
        {
            if(line=="FAIL NET code=60" && exit==60)return "-";
            Require(exit>=0 && line!=null);
            string prefix=(exit==0?"PASS":"FAIL")+" NET code="+exit.ToString(Inv);
            Require(line.StartsWith(prefix,StringComparison.Ordinal));
            var stats=new long[7];
            Copy(Regex.Match(line.Substring(prefix.Length),@"\A configured=(-?[0-9]+)/(-?[0-9]+) polls=([0-9]+) same=([01]) fresh=([01]) verified=([01]) functional=([01])\z"),
                stats,0,128,128,200,1,1,1,1);
            if(exit==0)Require(waited && stats[0]==0 && stats[1]==1 && stats[2]>0 &&
                stats[3]==1 && stats[4]==1 && stats[5]==1 && stats[6]==0);
            return Csv(stats);
        }

        public static void Run(string mode,string sha256,Action<string,int,string> report,CancellationToken cancel)
        {
            int stage=900;
            try {
                cancel.ThrowIfCancellationRequested();
                bool network=mode=="network";
                Require((network || mode=="suite") && sha256!=null && Regex.IsMatch(sha256,@"\A[A-F0-9]{64}\z")
                    && sha256!=new string('0',64));
                stage=901;
                string disc=Disc();
                stage=902;
                string file=Target(disc,network);
                string storage=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"KernAid-Lab");
                Require(Path.IsPathRooted(storage) && new DriveInfo(Path.GetPathRoot(storage)).DriveType==DriveType.Fixed);
                Plain(Path.GetDirectoryName(storage));
                if(Directory.Exists(storage))Plain(storage);
                stage=903;
                using(var image=new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.Read))
                using(var sha=SHA256.Create()) {
                    Require(image.Length>0 && image.Length<=16*1024*1024 &&
                        BitConverter.ToString(sha.ComputeHash(image)).Replace("-","")==sha256);
                    report("RUNNING",0,"-");
                    stage=904;
                    DateTime started=DateTime.UtcNow;
                    string path=null,summary=null;
                    int group=0;
                    bool waited=false;
                    int exit=Execute(file,network,line=>{
                        Require(summary==null);
                        if(network) {
                            if(line==Waiting && !waited) {
                                waited=true;
                                report("WAIT_NET",0,"1,0,0,1,110");
                            } else summary=line;
                        } else if(path==null) {
                            path=ResultPath(line,storage);
                        } else if(group<Groups.Length) {
                            Require(line==Groups[group]);
                            report("RUNNING",0,(++group).ToString(Inv));
                        } else summary=line;
                    },cancel);
                    cancel.ThrowIfCancellationRequested();
                    stage=exit>0 ? exit : exit<0 ? 909 : 905;
                    string stats;
                    if(network)stats=Network(summary,waited,exit);
                    else {
                        Require(group==Groups.Length && summary==(exit==0 ? "Controlli completati." : "Controllare Esiti.txt"));
                        stage=exit>0 ? exit : 906;
                        stats=Suite(ReadResult(path,started),exit);
                    }
                    cancel.ThrowIfCancellationRequested();
                    report(exit==0 ? "DONE" : "FAILED",exit,stats);
                }
            } catch(OperationCanceledException) { report("FAILED",907,"-"); }
            catch(TimeoutException) { report("FAILED",908,"-"); }
            catch(Exception) { report("FAILED",stage,"-"); }
        }
    }
}
