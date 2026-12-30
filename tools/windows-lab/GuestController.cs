using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Pipes;
using System.Management;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;

namespace KernAid.Lab
{
    internal static class GuestController
    {
        const string GuestId="06946421-77db-4b33-9942-639e7ffd9aeb";
        const string Prefix="KernAid.LocalLab.";
        const string Kvp=@"SOFTWARE\Microsoft\Virtual Machine\";
        const int Hours=4;
        static readonly string Image=typeof(GuestController).Assembly.Location;
        [DllImport("kernel32.dll")] static extern bool SetDefaultDllDirectories(uint paths);
        static bool InGuest()
        {
            if(!Environment.Is64BitProcess || !Environment.UserInteractive || Process.GetCurrentProcess().SessionId==0)return false;
            var drive=new DriveInfo(Path.GetPathRoot(Image));
            if(drive.DriveType!=DriveType.CDRom || drive.VolumeLabel!="KERNAID_CTRL" ||
                !String.Equals(Image,Path.Combine(drive.RootDirectory.FullName,"AvviaLab.exe"),StringComparison.OrdinalIgnoreCase) || File.Exists(Image+".config"))return false;
            using(var query=new ManagementObjectSearcher("SELECT UUID FROM Win32_ComputerSystemProduct"))
            using(var rows=query.Get()) {
                int count=0;
                foreach(ManagementObject row in rows)using(row) {
                    if(!String.Equals(row["UUID"] as string,GuestId,StringComparison.OrdinalIgnoreCase))return false;
                    count++;
                }
                return count==1;
            }
        }
        static bool Elevated()
        {
            using(var id=WindowsIdentity.GetCurrent())
                return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }

        static string ReadJob()
        {
            using(var key=Registry.LocalMachine.OpenSubKey(Kvp+"External",false)) {
                if(key==null)return "-";
                var job=key.GetValue(Protocol.JobKey,null,RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                return Protocol.ValidJob(job) && key.GetValueKind(Protocol.JobKey)==RegistryValueKind.String ? job : "-";
            }
        }
        // The elevated role may only relay an existing host job and publish a
        // typed status to one registry value in THIS guest. No test launch here.
        static int Publish(Guid pipeId)
        {
            using(var client=new NamedPipeClientStream(".",Prefix+pipeId.ToString("N"),PipeDirection.InOut,
                PipeOptions.Asynchronous,TokenImpersonationLevel.Anonymous))
            using(var key=Registry.LocalMachine.OpenSubKey(Kvp+"Guest",RegistryKeyPermissionCheck.ReadWriteSubTree,
                RegistryRights.QueryValues|RegistryRights.SetValue)) {
                if(key==null)return 41;
                client.Connect(12000);
                using(var limit=new CancellationTokenSource(TimeSpan.FromHours(Hours)))
                using(limit.Token.Register(()=>client.Dispose())) {
                    string owned=null;
                    try {
                        if(key.GetValue(Protocol.ResultKey,null,RegistryValueOptions.DoNotExpandEnvironmentNames)!=null)return 42;
                        while(!limit.IsCancellationRequested) {
                            string job=ReadJob();
                            Protocol.Send(client,job);
                            var status=Protocol.Receive(client);
                            if(status=="close")return 0;
                            if(status!="-") {
                                if(!Protocol.ValidReply(job,status))return 43;
                                if(status!=owned && job==ReadJob()) {
                                    object present=key.GetValue(Protocol.ResultKey,null,RegistryValueOptions.DoNotExpandEnvironmentNames);
                                    if(!Object.Equals(present,owned))return 44;
                                    key.SetValue(Protocol.ResultKey,status,RegistryValueKind.String);
                                    owned=status;
                                }
                            }
                            if(limit.Token.WaitHandle.WaitOne(600))break;
                        }
                    } finally {
                        if(owned!=null && Object.Equals(key.GetValue(Protocol.ResultKey,null,RegistryValueOptions.DoNotExpandEnvironmentNames),owned))
                            key.DeleteValue(Protocol.ResultKey,false);
                    }
                }
            }
            return 0;
        }

        static PipeSecurity LocalOnly()
        {
            var acl=new PipeSecurity();
            acl.SetAccessRuleProtection(true,false);
            acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid,null),
                PipeAccessRights.FullControl,AccessControlType.Deny));
            using(var user=WindowsIdentity.GetCurrent())
                acl.AddAccessRule(new PipeAccessRule(user.User,PipeAccessRights.FullControl,AccessControlType.Allow));
            return acl;
        }

        sealed class RunState
        {
            public volatile string Last="-";
            public Task Task;
            public string Job;
            public CancellationTokenSource Stop;
        }
        static void Worker(Stream pipe,Action<string> progress,CancellationToken cancel)
        {
            var session=new Session();
            RunState run=null;
            string held=null,reply="-";
            bool stopping=false;
            try {
                while(!cancel.IsCancellationRequested) {
                    string job=Protocol.Receive(pipe);
                    if(job!="-" && !Protocol.ValidJob(job))throw new InvalidDataException();
                    if(run!=null && run.Job!=job && !run.Task.IsCompleted)run.Stop.Cancel();
                    if(stopping && job!=held){Protocol.Send(pipe,"close");return;}
                    if(job!="-" && job!=held && (run==null || run.Task.IsCompleted) && session.Take(job)) {
                        if(run!=null)run.Stop.Dispose();
                        run=null;held=job;
                        var fields=job.Split('|');
                        if(fields[2]=="probe") {
                            reply=Protocol.Reply(job,"READY",0,"-");
                            progress("Collegato · in attesa di una prova da Hyper-V.");
                        } else if(fields[2]=="stop") {
                            reply=Protocol.Reply(job,"STOPPED",0,"-");
                            stopping=true;
                            progress("Chiusura della sessione.");
                        } else {
                            var current=new RunState {Job=job,Stop=CancellationTokenSource.CreateLinkedTokenSource(cancel),
                                Last=Protocol.Reply(job,"RUNNING",0,"-")};
                            run=current;
                            current.Task=Task.Run(()=>{
                                try {
                                    LabTests.Run(fields[2],fields[3],(state,code,stats)=>{
                                        current.Last=Protocol.Reply(current.Job,state,code,stats);
                                        progress((fields[2]=="suite" ? "Diagnostica" : "Rete")+"  ·  "+state+"  ·  "+code);
                                    },current.Stop.Token);
                                    string stateName=current.Last.Split('|')[2];
                                    if(stateName!="DONE" && stateName!="FAILED")current.Last=Protocol.Reply(current.Job,"FAILED",910,"-");
                                } catch { current.Last=Protocol.Reply(current.Job,"FAILED",911,"-"); }
                            });
                        }
                    }
                    Protocol.Send(pipe,job!=held ? "-" : run==null ? reply : run.Last);
                }
            } finally {
                if(run!=null) {
                    run.Stop.Cancel();
                    if(run.Task.Wait(6000))run.Stop.Dispose();
                }
            }
        }

        static int Start(Action<string> progress,CancellationToken cancel)
        {
            Guid id=Guid.NewGuid();
            using(var pipe=new NamedPipeServerStream(Prefix+id.ToString("N"),PipeDirection.InOut,1,
                PipeTransmissionMode.Byte,PipeOptions.Asynchronous,1024,1024,LocalOnly()))
            using(cancel.Register(()=>pipe.Dispose())) {
                var ready=pipe.BeginWaitForConnection(null,null);
                var info=new ProcessStartInfo { FileName=Image,Arguments="--publish "+id.ToString("N"),
                    WorkingDirectory=Environment.SystemDirectory, UseShellExecute=true,Verb="runas" };
                progress("Consenti all’editore degli esiti di usare il canale Hyper-V della VM.");
                using(var bridge=Process.Start(info)) {
                    var clock=Stopwatch.StartNew();
                    while(!ready.AsyncWaitHandle.WaitOne(250)) {
                        if(bridge.HasExited)return bridge.ExitCode;
                        if(clock.ElapsedMilliseconds>35000)return 45;
                        cancel.ThrowIfCancellationRequested();
                    }
                    pipe.EndWaitForConnection(ready);
                    progress("Pronto · in attesa del controllo di Hyper-V.");
                    Worker(pipe,progress,cancel);
                }
            }
            return 0;
        }
        [STAThread]
        public static int Main(string[] args)
        {
            try {
                if(!SetDefaultDllDirectories(0x800) || !InGuest())return 10;
                if(Elevated()) {
                    Guid channel;
                    if(args.Length!=2 || args[0]!="--publish" || !Guid.TryParseExact(args[1],"N",out channel))return 11;
                    return Publish(channel);
                }
                if(args.Length!=0)return 12;
                bool first;
                using(var instance=new Mutex(true,@"Local\KernAid.Lab.Active",out first))
                using(var cts=new CancellationTokenSource(TimeSpan.FromHours(Hours))) {
                    if(!first)return 13;
                    Application.EnableVisualStyles();
                    var form=new Form {Text="KernAid · Laboratorio Hyper-V",Width=630,Height=245,StartPosition=FormStartPosition.CenterScreen,
                        Font=new Font("Segoe UI",11)};
                    var status=new Label {Dock=DockStyle.Fill,Padding=new Padding(20,12,20,5),Text="Verifica del laboratorio…"};
                    form.Controls.Add(status);
                    form.Controls.Add(new Label {Dock=DockStyle.Top,Height=96,Padding=new Padding(20,15,20,0),
                        Text="Solo in questa VM · sessione di 4 ore al massimo\r\nDiagnostica, carico CPU temporaneo e prova rete con Microsoft Learn.\r\nA Hyper-V vengono inviati solo lo stato e i contatori delle prove."});
                    var end=new Button {Dock=DockStyle.Bottom,Height=42,Text="Termina sessione"};
                    form.Controls.Add(end);
                    end.Click+=delegate {form.Close();};
                    bool done=false;
                    form.FormClosing+=(s,e)=>{if(!done){e.Cancel=true;end.Enabled=false;cts.Cancel();}};
                    form.Shown+=async delegate {
                        Action<string> show=message=>form.BeginInvoke((Action)(()=>status.Text=message));
                        int result;
                        try {result=await Task.Run(()=>Start(show,cts.Token));}
                        catch(System.ComponentModel.Win32Exception){result=46;}
                        catch{result=47;}
                        done=true;
                        if(result==0 || cts.IsCancellationRequested)form.Close();
                        else status.Text="Canale non disponibile · codice "+result+". Chiudi la finestra e controlla la VM.";
                    };
                    Application.Run(form);
                }
                return 0;
            } catch {return 20;}
        }
    }
}
