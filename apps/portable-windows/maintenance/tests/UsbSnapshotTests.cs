using System;
using System.IO;
using System.Text;

namespace KernAid.Maintenance
{
    // No disk discovery, BitLocker operations, elevation, services or writes.
    internal static class UsbSnapshotTests
    {
        static void Denied(Action operation)
        {
            try {operation();}
            catch(Refusal){return;}
            throw new Exception("Unsafe snapshot request accepted.");
        }
        static void Require(bool ok)
        {
            if(!ok)throw new Exception("Invalid backup evidence.");
        }
        static string Hash(string value)
        {
            return Check.Digest(Encoding.UTF8.GetBytes(value));
        }
        static string Failure(Action action,string expected)
        {
            try {action();}
            catch(Refusal e){
                Require(e.Message.StartsWith("[IMG-"+expected+"]",StringComparison.Ordinal) &&
                    !e.Message.Contains("private-case") && !e.Message.Contains("client.vhdx"));
                return e.Message;
            }
            throw new Exception("Missing image failure code.");
        }
        static void Diagnostics()
        {
            var start=IntegrityBackup.BackupVerb.Start;
            var versions=IntegrityBackup.BackupVerb.Versions;
            var items=IntegrityBackup.BackupVerb.Items;
            IntegrityBackup.RequireSuccess(start,true,0,true);
            string error=Failure(()=>IntegrityBackup.RequireSuccess(start,true,unchecked((int)0x807800c5),true),"01");
            Require(error.Contains("0x807800C5"));
            string timeout=Failure(()=>IntegrityBackup.RequireSuccess(start,false,5,true),"01");
            Require(!timeout.Contains("0x"));
            Failure(()=>IntegrityBackup.RequireSuccess(versions,true,5,false),"02");
            Failure(()=>IntegrityBackup.RequireSuccess(items,true,0,false),"03");
            Failure(()=>IntegrityBackup.Version("private-case"),"02");
            Failure(()=>IntegrityBackup.Catalog("C:",@"private-case C:\Users\private-case"),"03");
            using(var bad=new MemoryStream())Failure(()=>IntegrityBackup.ImageDigest(bad,"client.vhdx","private-case"),"05");
            using(var text=new StringReader("Linea A\r\nLinea B\rLinea C\n")){
                var normalized=IntegrityBackup.Drain(text,true);
                Require(normalized=="Linea A\nLinea B\nLinea C\n");
                Require(IntegrityBackup.Catalog("C:","Volume (C:)\r\n"+normalized)==
                    IntegrityBackup.Catalog("C:","Volume (C:)\r\nLinea A\r\nLinea B\r\nLinea C\r\n"));
            }
            using(var text=new StringReader(new string('x',65536)))Require(IntegrityBackup.Drain(text,true).Length==65536);
            using(var text=new StringReader(new string('x',200000)))Require(IntegrityBackup.Drain(text,true)==null && text.Peek()==-1);
            using(var text=new StringReader("private-case"))Require(IntegrityBackup.Drain(text,false)=="" && text.Peek()==-1);
        }
        static void CriticalVolumes()
        {
            string a=Guid.NewGuid().ToString("B"),b=Guid.NewGuid().ToString("B"),c=Guid.NewGuid().ToString("B");
            string efi="Partizione di sistema EFI\r\n";
            string windows="ID volume = "+a+"\r\nVolume 'Windows', montato su C:\r\n"+
                "Dimensioni volume = 97.65 GB\r\nRipristino consentito = Volume completo\r\n";
            string recovery="ID volume = "+b+"\r\nVolume 'Recovery', montato su <non montato> "+
                "('Recovery', montato su <non montato> al momento\r\ndella creazione del backup)\r\n"+
                "Dimensioni volume = 2.01 GB\r\nRipristino consentito = Volume completo\r\n";
            string it=efi+windows+recovery+"Applicazione = Registry\r\nComponente = Registry (\\Registry)\r\n";
            IntegrityBackup.RequireCoverage("C:",it,3);
            IntegrityBackup.RequireCoverage("C:",efi+windows,2);
            IntegrityBackup.RequireCoverage("C:","EFI System Partition\n\nVolume ID = "+a+
                "\nVolume '', mounted at C: at the time the backup was created\n",2);
            IntegrityBackup.RequireCoverage("D:","Partition du système EFI\nID du volume = "+a+
                "\nVolume «Windows», monté sur D:\n"+recovery+"ID du volume = "+c+
                "\nVolume «Données», monté sur E:\n",4);
            Failure(()=>IntegrityBackup.RequireCoverage("C:",it,1),"04");
            Failure(()=>IntegrityBackup.RequireCoverage("C:",it,2),"04");
            Failure(()=>IntegrityBackup.RequireCoverage("C:",it,4),"04");
            Failure(()=>IntegrityBackup.RequireCoverage("C:",windows+recovery,2),"04");
            Failure(()=>IntegrityBackup.RequireCoverage("C:",efi+it,3),"04");
            Failure(()=>IntegrityBackup.RequireCoverage("C:",it.Replace("Windows","private-case").Replace("C:","D:"),3),"04");
            Failure(()=>IntegrityBackup.RequireCoverage("C:",it.Replace("C:","D: (prima su C:)"),3),"04");
            Failure(()=>IntegrityBackup.RequireCoverage("C:",it.Replace("C:","D:").Replace("Windows"," C: "),3),"04");
            Failure(()=>IntegrityBackup.RequireCoverage("C:",it.Replace(b,a.ToUpperInvariant()),3),"03");
            Failure(()=>IntegrityBackup.RequireCoverage("C:",it.Replace(a,"{private-case}"),3),"03");
            Failure(()=>IntegrityBackup.RequireCoverage("C:",it.Replace(a,Guid.Empty.ToString("B")),3),"03");
            Failure(()=>IntegrityBackup.RequireCoverage("C:",it+"ID volume = "+c,4),"03");
            Failure(()=>IntegrityBackup.RequireCoverage("C:",efi+windows+windows.Replace(a,b),3),"04");
            Failure(()=>IntegrityBackup.RequireCoverage("C:",it+"\0",3),"03");
        }
        static void RecoveryIdentity()
        {
            const string plan="Reviewed image bound to disk A";
            const string origin="PC and dedicated volume";
            const string version="12/30/2026-03:06";
            var header=IntegrityBackup.ReceiptHeader(origin,plan,version,Hash("Windows catalog"));
            string receipt=IntegrityBackup.Receipt(header,new[]{Hash("System image"),Hash("EFI image")});
            string id=Hash(plan),body=Hash(receipt);
            Require(receipt.Split('\n')[2]==version);
            IntegrityBackup.RequireRecoveryReceipt(origin,plan,receipt,id,body);
            Denied(()=>IntegrityBackup.RequireRecoveryReceipt(origin+"x",plan,receipt,id,body));
            Denied(()=>IntegrityBackup.RequireRecoveryReceipt(origin,plan+"x",receipt,Hash(plan+"x"),body));
            Denied(()=>IntegrityBackup.RequireRecoveryReceipt(origin,plan,receipt,Hash("other"),body));
            Denied(()=>IntegrityBackup.RequireRecoveryReceipt(origin,plan,receipt,id,Hash("other")));
            Denied(()=>IntegrityBackup.RequireRecoveryReceipt(origin,plan,receipt,id.ToUpperInvariant(),body));
            Denied(()=>IntegrityBackup.RequireRecoveryReceipt(origin,plan,
                IntegrityBackup.Receipt(header,new[]{Hash("System image")}),id,body));
            string single=IntegrityBackup.Receipt(header,new[]{Hash("System image")});
            Failure(()=>IntegrityBackup.RequireRecoveryReceipt(origin,plan,single,id,Hash(single)),"07");
            foreach(var bad in new[]{header.TrimEnd(),receipt+"\n",receipt+"\n"+receipt.Split('\n')[4],
                receipt.Replace(version,"30/02/2026-03:06"),receipt.Replace(version,"x"+version),
                receipt.Replace(Hash("Windows catalog"),"not a hash"),receipt.Replace(Hash("System image"),"")}) {
                string text=bad;
                Denied(()=>IntegrityBackup.RequireRecoveryReceipt(origin,plan,text,id,Hash(text)));
            }
        }
        static void Media()
        {
            const long gib=1024L*1024*1024;
            var os=new IntegrityBackup.Disk{Index=0,Bus=1,Guid="OS",Unique="primary",System=true,Boot=true,
                Capacity=100*gib,VirtualScsi=true};
            var backup=new IntegrityBackup.Disk{Index=1,Bus=1,Guid="USB",Unique="secondary",
                Capacity=120*gib,VirtualScsi=true};
            Require(IntegrityBackup.Space(os,backup,110*gib)==110*gib);
            Denied(()=>IntegrityBackup.Space(os,backup,110*gib-1));
            Action bad=()=>IntegrityBackup.Space(os,backup,115*gib);
            os.VirtualScsi=false;Denied(bad);os.VirtualScsi=true;
            backup.VirtualScsi=false;Denied(bad);backup.VirtualScsi=true;
            backup.Guid="os";Denied(bad);backup.Guid="USB";
            backup.Unique="PRIMARY";Denied(bad);backup.Unique="secondary";
            backup.Boot=true;Denied(bad);backup.Boot=false;
            backup.System=true;Denied(bad);backup.System=false;
            backup.Bus=9;Denied(bad);backup.Bus=1;
            os.Bus=17;Denied(bad);
            os.Bus=10;Denied(bad);
            backup.Bus=10;
            Require(IntegrityBackup.Space(os,backup,110*gib)==110*gib);
            os.VirtualScsi=false;Denied(bad);os.VirtualScsi=true;
            backup.VirtualScsi=false;Denied(bad);backup.VirtualScsi=true;
            os.Bus=1;Denied(bad);
            Require(IntegrityBackup.VirtualScsiDisk(1,"Msft Virtual Disk"));
            Require(IntegrityBackup.VirtualScsiDisk(10,"Msft Virtual Disk"));
            Require(!IntegrityBackup.VirtualScsiDisk(10,"SAS"));
            Require(!IntegrityBackup.VirtualScsiDisk(17,"Msft Virtual Disk"));
            Require(IntegrityBackup.VirtualDiskName("Msft Virtual Disk"));
            Require(!IntegrityBackup.VirtualDiskName("Msft Virtual Disk 2"));
            Require(!IntegrityBackup.VirtualDiskName(null));
            IntegrityBackup.RequirePrivateShare('G',"G$",@"G:\",0x80000000u);
            IntegrityBackup.RequirePrivateShare('G',"other",@"X:\shared",0);
            IntegrityBackup.RequirePrivateShare('G',"IPC$",null,0x80000003u);
            IntegrityBackup.RequirePrivateShare('G',"printer","queue",1);
            Denied(()=>IntegrityBackup.RequirePrivateShare('G',"Docs",@"g:\files",0));
            Denied(()=>IntegrityBackup.RequirePrivateShare('G',"Temp",@"G:\",0x40000000u));
            Denied(()=>IntegrityBackup.RequirePrivateShare('G',"Temp",null,0));
            Denied(()=>IntegrityBackup.RequirePrivateShare('G',"Alias",@"\\?\G:\",0));
            Denied(()=>IntegrityBackup.RequirePrivateShare('G',"Other$",@"g:\",0x80000000u));
            Denied(()=>IntegrityBackup.RequirePrivateShare('G',"G$",@"g:\files",0x80000000u));
            Denied(()=>IntegrityBackup.RequirePrivateShare('G',"G$",@"G:\",0));
        }
        static void RecoveryProtectors()
        {
            // These are synthetic protector identifiers, never key material.
            string a=Guid.NewGuid().ToString("B"),b=Guid.NewGuid().ToString("B");
            string first=IntegrityBackup.ProtectorSet(new[]{a,b});
            Require(first.Length==64 && first==IntegrityBackup.ProtectorSet(new[]{b,a.ToUpperInvariant()}));
            Require(first!=IntegrityBackup.ProtectorSet(new[]{a}));
            Denied(()=>IntegrityBackup.ProtectorSet(null));
            Denied(()=>IntegrityBackup.ProtectorSet(new string[0]));
            Denied(()=>IntegrityBackup.ProtectorSet(new[]{a,a.ToUpperInvariant()}));
            Denied(()=>IntegrityBackup.ProtectorSet(new[]{a+"x"}));
            Denied(()=>IntegrityBackup.ProtectorSet(new[]{Guid.Empty.ToString("B")}));
        }
        internal static void Run()
        {
            Diagnostics();
            CriticalVolumes();
            Media();
            RecoveryProtectors();
            RecoveryIdentity();
            Console.WriteLine("PASS dedicated image media, protector identity, GPT inventory, failure codes and recovery receipt. No host operations.");
        }
    }
}
