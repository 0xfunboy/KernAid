#if KERNAID_REGISTRATION_RECOVERY && KERNAID_SCM_TRIAL
using System;
using System.IO;
using System.Linq;
using System.Management;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

namespace KernAid.Maintenance
{
    // One-use recovery for trial 11 only. Full service name, image, disc,
    // interrupted transaction and host are independent of any caller input.
    internal sealed partial class ServiceRepair
    {
        const string Original="f036d1c6f0b942deac2518c476914d3a";
        const string TrialApp="4604d2be5e1668bb8c645ba8aae32c7525c07913d21f177e3e39a8482a20a9ed";
        const string Services=@"SYSTEM\CurrentControlSet\Services";
        [DllImport("kernel32.dll")]static extern bool SetDefaultDllDirectories(uint paths);
        [DllImport(Adv)]static extern int RegFlushKey(Microsoft.Win32.SafeHandles.SafeRegistryHandle key);

        internal static void VerifyRecovery()
        {
            var root=new DriveInfo(@"E:\");
            Check.Require(TrialBuild.Session==Original && root.DriveType==DriveType.CDRom &&
                root.VolumeLabel=="KERNAID_RCV" && Directory.GetFileSystemEntries(root.Name).Length==1 &&
                Same(TrialMedia.Image,@"E:\Recupero.exe") && Same(TrialMedia.Binary,@"F:\KaSvcf036d1c6f0b9.exe"),
                "Supporto di recupero non riconosciuto.");
            using(var exe=File.OpenRead(@"F:\AvviaProva.exe"))
            using(var sha=SHA256.Create())
                Check.Require(Check.Hex(sha.ComputeHash(exe))==TrialApp,"Applicazione di prova cambiata.");
            using(var key=Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Virtual Machine\Guest",false))
                Check.Require(key!=null && key.GetValue("KernAid.Lab.v1.Interrupt") as string==
                    "v1|"+Original+"|INTERRUPTED|70|16383","Sessione di interruzione diversa.");
        }

        static string ReadEvidence(TrialHistory log)
        {
            Check.Require(log.Read("registered")==TrialBuild.Name && log.Read("removed")==TrialBuild.Name,
                "Manca la prova di creazione o rimozione.");
            var prior=log.Read("boot");
            Check.Require(prior.Length==64 && prior!=Hardware.Boot(),"Riavvio non dimostrato.");
            System.Collections.Generic.List<Journal> entries;
            var cuts=Journal.Interrupted(out entries);
            Check.Require(entries.Count==6 && cuts.Count==1 && cuts[0].Stage==Stage.Cancelled && cuts[0].Index==1,
                "Attesi sei registri e una sola pubblicazione interrotta.");
            var entry=cuts[0];
            Check.Require(log.Read("power")==Check.Join("LAB Power 1",Original,prior,entry.Id,entry.PlanHash,
                entry.Stage,entry.Digest,entry.Ticket),"Sigillo diverso da quello precedente lo spegnimento.");
            string config=entries[0].Item.Config;
            Check.Require(entries.All(j=>j.Item.Target==TrialBuild.Name && j.Item.Config==config && j.Item.Kind==Plan.Service &&
                j.Token.Length==0) && entries.Count(j=>j.Last==Stage.Restored)==4 &&
                entries.Count(j=>j.Last==Stage.Unchanged)==1 && entries.Count(j=>j.Last==Stage.Conflict)==1,
                "Configurazione o esiti del collaudo discordanti.");
            return config;
        }

        static void ValidateDormant(ScHandle manager,ScHandle service,string config)
        {
            var profile=Find(TrialBuild.Name);
            var row=Capture(manager,service,profile);
            var st=StatusOf(service);
            int size,count;
            Check.Require(row.ConfigId==config && row.Stopped && !row.Running &&
                st.Basic.State==StateStopped && st.Pid==0 && st.Basic.Controls==0 &&
                (st.Basic.Exit==1077 || st.Basic.Exit==0) && st.Basic.Detail==0 &&
                EnumDependentServicesW(service,3,IntPtr.Zero,0,out size,out count) && count==0,
                "Servizio diverso, utilizzato, non fermo o con dipendenti. Nessuna rimozione.");
            using(var q=new ManagementObjectSearcher("SELECT Name,DisplayName,PathName,ProcessId,State,StartMode FROM Win32_Service WHERE Name='"+profile.Name+"'")) {
                q.Options.Timeout=TimeSpan.FromSeconds(6);
                using(var results=q.Get()) {
                    int total=0;
                    foreach(ManagementObject value in results)using(value) {
                        ++total;
                        Check.Require((string)value["Name"]==profile.Name &&
                            (string)value["DisplayName"]==profile.Title+" "+Original.Substring(0,8) &&
                            Same((string)value["PathName"],TrialMedia.Binary) && (uint)value["ProcessId"]==0 &&
                            (string)value["State"]=="Stopped" && (string)value["StartMode"]=="Manual",
                            "Identità WMI non confermata.");
                    }
                    Check.Require(total==1,"Servizio non univoco.");
                }
            }
            Check.Require(st.Equals(StatusOf(service)),"Stato cambiato.");
        }

        static void ConfirmAbsent()
        {
            using(var root=Registry.LocalMachine.OpenSubKey(Services,false)) {
                Check.Require(root!=null,"Archivio SYSTEM non disponibile.");
                using(var entry=root.OpenSubKey(TrialBuild.Name,false))
                    Check.Require(entry==null,"Chiave ancora presente.");
                Check.Require(RegFlushKey(root.Handle)==0,"Scrittura del registro SYSTEM non confermata.");
                using(var entry=root.OpenSubKey(TrialBuild.Name,false))
                    Check.Require(entry==null && TrialService.PriorAbsent(Original),"Assenza finale non confermata.");
            }
        }

        static string Recover()
        {
            TrialMedia.VerifyGuest();
            bool created;
            using(var session=new Mutex(false,@"Global\KernAid-Lab-Temporary-Service-Trial",out created)) {
                Check.Require(created,"Prova ancora aperta.");
                using(var hold=File.OpenRead(TrialMedia.Binary))
                using(var guard=Store.Lock())
                using(var scm=Connect()) {
                    var history=new TrialHistory(true);
                    string config=ReadEvidence(history);
                    using(var h=OpenServiceW(scm,TrialBuild.Name,QueryRights|0x10000)) {
                        int code=Marshal.GetLastWin32Error();
                        if(h.IsInvalid) {
                            Check.Require(code==1060,"Servizio non interrogabile. Errore Windows "+code+".");
                            ConfirmAbsent();
                            return "Registrazione assente e verificata. Nessuna rimozione.";
                        }
                        ValidateDormant(scm,h,config);
                        string plan="Dopo lo spegnimento è presente la registrazione già rimossa. SCM e WMI la confermano ferma, "+
                            "manuale, senza dipendenti. Configurazione identica ai sei registri protetti.\r\n\r\n"+
                            TrialBuild.Name+"   ·   "+TrialMedia.Binary+"\r\nConfigurazione   "+config+"\r\n\r\n"+
                            "Azione   ·   Rimuovere soltanto questa registrazione temporanea, senza avvii o arresti.\r\n"+
                            "Rischio   ·   La registrazione di prova andrà persa. Nessun altro servizio è ammesso.\r\n"+
                            "Backup   ·   Configurazione nei registri del DVD 11, checkpoint della VM conservato.\r\n"+
                            "Verifica   ·   Controllare servizio assente in SCM e SYSTEM dopo il salvataggio.\r\n"+
                            "Ripristino   ·   Tornare allo stato iniziale di assenza. Conservare il conflitto in caso di differenze.";
                        Check.Require(!history.Exists("cleanup-intent") && TrialController.Review("Recupero registrazione dopo spegnimento",
                            plan,"Rimuovi il servizio temporaneo"),"Rimozione annullata o già tentata.");
                        TrialMedia.VerifyGuest();
                        Check.Require(ReadEvidence(history)==config,"Prova cambiata.");
                        history.Record("cleanup-intent",plan);
                        ValidateDormant(scm,h,config);
                        Native(DeleteService(h),"Rimozione non riuscita");
                    }
                    for(int i=0;i<80 && !TrialService.PriorAbsent(Original);i++)Thread.Sleep(125);
                    ConfirmAbsent();
                    history.Record("cleanup-confirmed",Check.Join(Original,config,Hardware.Boot()));
                    return "Rimossa la sola registrazione "+TrialBuild.Name+". Assenza verificata in SCM e SYSTEM. Nessun avvio o arresto.";
                }
            }
        }

        [STAThread]
        public static int Main(string[] args)
        {
            if(args.Length!=0 || !SetDefaultDllDirectories(0x800))return 1;
            Application.EnableVisualStyles();
            try {
                string result=Recover();
                MessageBox.Show(result,"KernAid-LAB   ·   Recupero 11");
                return 0;
            } catch(Exception e) {
                MessageBox.Show(e is Refusal ? e.Message : e.GetType().Name+" "+e.HResult.ToString("X8"),
                    "KernAid-LAB   ·   Recupero sospeso");
                return 1;
            }
        }
    }
}
#endif
