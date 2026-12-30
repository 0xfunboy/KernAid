using System;
using System.IO;
using System.Linq;
using System.Text;

namespace KernAid.Maintenance
{
    internal static class IntegrityBackupTests
    {
        static void Denied(Action operation)
        {
            try {operation();}
            catch(Refusal){return;}
            throw new Exception("Invalid image backup plan accepted.");
        }
        static void Require(bool ok)
        {
            if(!ok)throw new Exception("Invalid Windows image backup boundary.");
        }
        static void SystemVolume()
        {
            Require(IntegrityBackup.Destination('d',@"C:\")=='D');
            Require(IntegrityBackup.Destination('c',@"D:\")=='C');
            Denied(()=>IntegrityBackup.Destination('1',@"C:\"));
            Denied(()=>IntegrityBackup.Destination('d',@"\\host\share"));
            foreach(char drive in new[]{'c','C','W'}) {
                string os=Char.ToUpperInvariant(drive)+":";
                try {IntegrityBackup.Destination(drive,os+"\\");}
                catch(Refusal ex) {
                    Require(ex.Message.Contains(os) && ex.Message.Contains("Windows") && ex.Message.Contains("USB"));
                    continue;
                }
                throw new Exception("System drive accepted for image creation.");
            }
        }
        static void ImageReceipt()
        {
            const string version="12/28/2026-14:05";
            const string path=@"\WindowsImageBackup\LAB\Backup 1\system.vhdx";
            string catalog=IntegrityBackup.Catalog("C:","Volume (C:)\r\nEFI");
            Require(IntegrityBackup.Catalog("C:","Volume (C:)\nEFI\n")==catalog);
            IntegrityBackup.Catalog("C:",@"Volume (c:\)");
            foreach(string text in new[]{null,"","(D:)","ABC:","(C:old)",@"(C:\Logs)",@"\\host\C:"})
                Denied(()=>IntegrityBackup.Catalog("C:",text));
            string header=IntegrityBackup.ReceiptHeader("machine and media","plan",version,catalog);
            Denied(()=>IntegrityBackup.ReceiptHeader("machine and media","",version,catalog));
            Denied(()=>IntegrityBackup.ReceiptHeader("machine and media","plan",version+" suffix",catalog));
            Denied(()=>IntegrityBackup.ReceiptHeader("machine and media","plan",version,"raw catalog"));

            var bytes=new byte[1024*1024];
            using(var stream=new MemoryStream(bytes)) {
                Denied(()=>IntegrityBackup.ImageDigest(stream,path,"id"));
                Encoding.ASCII.GetBytes("vhdxfile").CopyTo(bytes,0);
                string first=IntegrityBackup.ImageDigest(stream,path,"id");
                string second=IntegrityBackup.ImageDigest(stream,path+"2.vhdx","id2");
                Require(first!=IntegrityBackup.ImageDigest(stream,path,"id2"));
                Require(first!=IntegrityBackup.ImageDigest(stream,path+"2.vhdx","id"));
                Denied(()=>IntegrityBackup.ImageDigest(stream,path+".tmp","id"));
                string original=IntegrityBackup.Receipt(header,new[]{first,second});
                IntegrityBackup.RequireBinding(original,"machine and media","plan");
                Denied(()=>IntegrityBackup.RequireBinding(original,"other media","plan"));
                Denied(()=>IntegrityBackup.RequireBinding(original,"machine and media","unrelated plan"));
                Denied(()=>IntegrityBackup.RequireBinding("prior\n"+version+"\n"+first,"machine and media","plan"));
                Require(original==IntegrityBackup.Receipt(header,new[]{second,first}));
                Require(original!=IntegrityBackup.Receipt(header,new[]{first}));
                Denied(()=>IntegrityBackup.Receipt(header,new string[0]));
                Denied(()=>IntegrityBackup.Receipt(header,new[]{first,first}));
                Denied(()=>IntegrityBackup.Receipt(header,new[]{first,"bad digest"}));
                var many=Enumerable.Range(0,33).Select(i=>Check.Join(i.ToString())).ToArray();
                IntegrityBackup.Receipt(header,many.Take(32));
                Denied(()=>IntegrityBackup.Receipt(header,many));
                string changed=IntegrityBackup.ReceiptHeader("machine and media","plan",version,
                    IntegrityBackup.Catalog("C:","Volume (C:)"));
                Require(original!=IntegrityBackup.Receipt(changed,new[]{first,second}));
                changed=IntegrityBackup.ReceiptHeader("machine and media","plan","12/28/2026-14:06",catalog);
                Require(original!=IntegrityBackup.Receipt(changed,new[]{first,second}));
                bytes[bytes.Length-1]=1;
                Require(original!=IntegrityBackup.Receipt(header,new[]{IntegrityBackup.ImageDigest(stream,path,"id"),second}));
                stream.SetLength(bytes.Length-1);
                Denied(()=>IntegrityBackup.ImageDigest(stream,path,"id"));
            }
            // Cover the last partial buffer as well as an exact MiB boundary.
            string scratch=Path.Combine(Path.GetTempPath(),Guid.NewGuid().ToString("N")+".vhdx");
            using(var disk=new FileStream(scratch,FileMode.CreateNew,FileAccess.ReadWrite,
                    FileShare.None,1024*1024,FileOptions.SequentialScan|FileOptions.DeleteOnClose)) {
                disk.Write(bytes,0,bytes.Length);
                disk.WriteByte(42);
                var before=IntegrityBackup.ImageDigest(disk,path,"id");
                using(var expected=new MemoryStream()) {
                    expected.Write(bytes,0,bytes.Length);
                    expected.WriteByte(42);
                    Require(before==IntegrityBackup.ImageDigest(expected,path,"id"));
                }
                disk.Position=bytes.Length;
                disk.WriteByte(43);
                Require(before!=IntegrityBackup.ImageDigest(disk,path,"id"));
            }
        }
        internal static void Run()
        {
            SystemVolume();
            ImageReceipt();
            const string volume=@"\\?\Volume{68f0ce10-5666-4f90-b60b-480c350b76ed}";
            Require(IntegrityBackup.Canonical(volume+"\\")==volume &&
                IntegrityBackup.Command("C:",volume)=="start backup -backupTarget:"+volume+" -include:C: -allCritical -vssCopy -quiet");
            foreach(string path in new[]{null,"","D:",@"\\host\share",volume+"\\","\\\\?\\Volume{00000000-0000-0000-0000-000000000000}",volume+" -noVerify"})
                Denied(()=>IntegrityBackup.Command("C:",path));
            Denied(()=>IntegrityBackup.Command("C: -exclude:D:",volume));
            Denied(()=>IntegrityBackup.Command("C:\n",volume));
            Require(IntegrityBackup.Version("Versione 28/12/2026-14:05\r\n")=="28/12/2026-14:05");
            Require(IntegrityBackup.Version("Version 12/28/2026-14:05\r\n")=="12/28/2026-14:05");
            Denied(()=>IntegrityBackup.Version("01/01/2026-09:00\n02/01/2026-09:00"));
            Denied(()=>IntegrityBackup.Version("29/02/2026-10:35"));
            Denied(()=>IntegrityBackup.Version(""));
            const long gib=1024L*1024*1024;
            var os=new IntegrityBackup.Disk{Index=0,Bus=17,Guid="system",Unique="a",System=true,Boot=true,Capacity=80*gib};
            var usb=new IntegrityBackup.Disk{Index=1,Bus=7,Guid="backup",Unique="b",Capacity=120*gib};
            Require(IntegrityBackup.Space(os,usb,90*gib)==88*gib);
            Denied(()=>IntegrityBackup.Space(os,usb,88*gib-1));
            Denied(()=>IntegrityBackup.Space(os,usb,121*gib));
            Action bad=()=>IntegrityBackup.Space(os,usb,90*gib);
            usb.System=true;Denied(bad);usb.System=false;
            usb.Boot=true;Denied(bad);usb.Boot=false;
            usb.Index=0;Denied(bad);usb.Index=1;
            usb.Unique="A";Denied(bad);usb.Unique="b";
            usb.Guid=os.Guid;Denied(bad);usb.Guid="backup";
            usb.Bus=17;Denied(bad);usb.Bus=7;
            os.Boot=false;Denied(bad);os.Boot=true;
            os.System=false;Denied(bad);os.System=true;
            os.Bus=15;Denied(bad);
            Console.WriteLine("PASS image destination, disk separation, size, inventory, VHDX fingerprints, receipt binding and command constraints. No backup launched.");
        }
    }
}
