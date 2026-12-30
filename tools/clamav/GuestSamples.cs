// Disposable, offline KernAid-LAB DVD only. No parameters, scanner, provider,
// downloads, installation, logs, deletion, replacement or restore operation.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Management;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Windows.Forms;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace KernAid.Lab
{
    internal static class GuestSamples
    {
        const string Guest="06946421-77db-4b33-9942-639e7ffd9aeb";
#if CLAMAV_VENDOR_TRIAL
        const string Image=@"F:\Campioni.exe";
        const string Sample="clam.pdf";
        const string SampleHash="C46D28B54A8EFE5821125E9002C6DE29F52F5AD736625637326E47CEB49A07E7";
        const string Title="KernAid LAB  ·  ClamAV 1.5.5  ·  "+VendorTrial.Folder;
        const string TestFolder=VendorTrial.Folder;
        const uint FileLimit=7277u;
#else
        const string Image=@"E:\Prova\Campioni.exe";
        const string Sample="Campione65.txt";
        const string Text="KernAid-P65-HARMLESS-7c917a41d82a43ad89f206309854c25d";
        const string SampleHash="38983356A0188641F029FFCAF4DA304A68D5CE32D74B313450193CEA4306BD48";
        const string Title="KernAid LAB  ·  P65";
        const string TestFolder="KernAidProva65";
        const uint FileLimit=64u;
#endif
        const string ControlHash="EAD9E627EC32D7F3B6E6E8886AAFD37CCA2DCB8BFF40AC9428961241AC3CB02A";
        static string stage="Sessione o supporto non ammessi";

        [DllImport("kernel32.dll")]static extern bool SetDefaultDllDirectories(uint mask);
        [DllImport("user32.dll")]static extern int GetSystemMetrics(int index);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern bool CreateDirectory(string path,IntPtr security);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern SafeFileHandle CreateFile(string path,uint access,uint share,IntPtr security,uint mode,uint flags,IntPtr template);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern uint GetFinalPathNameByHandle(SafeFileHandle h,StringBuilder name,int length,uint flags);
        [DllImport("kernel32.dll")]static extern bool GetFileInformationByHandle(SafeFileHandle h,out Info info);
        [StructLayout(LayoutKind.Sequential)]
        struct Info
        {
            public uint Attributes,C1,C2,A1,A2,W1,W2,Volume,High,Low,Links,IdHigh,IdLow;
        }
        static void Check(bool ok){if(!ok)throw new InvalidDataException();}
        static bool Same(string a,string b){return String.Equals(a,b,StringComparison.OrdinalIgnoreCase);}
        static void One(string query,Func<ManagementObject,bool> matches)
        {
            using(var search=new ManagementObjectSearcher(query)){
                search.Options.Timeout=TimeSpan.FromSeconds(6);
                int count=0;
                using(var rows=search.Get())
                    foreach(ManagementObject row in rows)using(row)Check(++count==1 && matches(row));
                Check(count==1);
            }
        }
        static void Disc(string root,string label)
        {
            var drive=new DriveInfo(root);
            Check(drive.DriveType==DriveType.CDRom && drive.IsReady && drive.VolumeLabel==label);
        }
        static void Guard()
        {
            Check(Environment.Is64BitProcess && Environment.UserInteractive && GetSystemMetrics(0x1000)==0 &&
                Same(typeof(GuestSamples).Assembly.Location,Image) && Same(Environment.UserName,"AiAgent"));
            using(var p=Process.GetCurrentProcess())Check(p.SessionId>0 && Same(p.MainModule.FileName,Image));
            using(var token=WindowsIdentity.GetCurrent())
                Check(!new WindowsPrincipal(token).IsInRole(WindowsBuiltInRole.Administrator));
            Disc(@"E:\","KERNAID_QA");
            Disc(@"D:\","KERNAID_CTRL");
#if CLAMAV_VENDOR_TRIAL
            Disc(@"F:\","KERNAID_FIX");
#endif
            Check(!File.Exists(Image+".config"));
            stage="Identità del banco non confermata";
            One("SELECT UUID FROM Win32_ComputerSystemProduct",r=>Same((string)r["UUID"],Guest));
            One("SELECT Manufacturer,Model FROM Win32_ComputerSystem",
                r=>Same((string)r["Manufacturer"],"Microsoft Corporation") && Same((string)r["Model"],"Virtual Machine"));
            One("SELECT BuildNumber,ProductType FROM Win32_OperatingSystem",
                r=>(uint)r["ProductType"]==1 && Int32.Parse((string)r["BuildNumber"],CultureInfo.InvariantCulture)>=22000);
            stage="Il banco deve essere scollegato e senza prove attive";
            var adapters=NetworkInterface.GetAllNetworkInterfaces().Where(n=>n.NetworkInterfaceType!=NetworkInterfaceType.Loopback).ToArray();
            Check(adapters.Length==1 && adapters[0].NetworkInterfaceType==NetworkInterfaceType.Ethernet &&
                (adapters[0].OperationalStatus==OperationalStatus.Down || adapters[0].OperationalStatus==OperationalStatus.LowerLayerDown));
            using(var key=Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Virtual Machine\External",false))
                Check(key!=null && key.GetValue("KernAid.Lab.v1.Job")==null);
        }

        // Pin each directory without delete sharing. Inspect files on the
        // opened handle, with no traversal through reparse points or aliases.
        static SafeFileHandle Pin(string path,bool directory)
        {
            var handle=CreateFile(path,directory?0x80u:0x80000000u,directory?3u:1u,
                IntPtr.Zero,3,directory?0x02200000u:0x00200000u,IntPtr.Zero);
            try {
                Info info;
                if(handle.IsInvalid || !GetFileInformationByHandle(handle,out info))throw new IOException();
                Check(((info.Attributes&16)!=0)==directory && (info.Attributes&0x441400)==0 &&
                    (directory || (info.Links==1 && info.High==0 && info.Low<=(Path.GetFileName(path)==Sample?FileLimit:64u))));
                var name=new StringBuilder(512);
                uint length=GetFinalPathNameByHandle(handle,name,name.Capacity,0);
                Check(length>0 && length<name.Capacity && Same(name.ToString(),@"\\?\"+path));
                return handle;
            }catch{handle.Dispose();throw;}
        }
        static string Hash(Stream bytes)
        {
            using(var sha=SHA256.Create())return BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-","");
        }
        static string Hash(string value)
        {
            using(var bytes=new MemoryStream(Encoding.ASCII.GetBytes(value)))return Hash(bytes);
        }
        static string Read(string path,List<FileStream> held)
        {
            var stream=new FileStream(Pin(path,false),FileAccess.Read);
            held.Add(stream);
            return Hash(stream);
        }
        static void Write(string path,string value)
        {
            var bytes=Encoding.ASCII.GetBytes(value);
            using(var f=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None,4096,FileOptions.WriteThrough)){
                f.Write(bytes,0,bytes.Length);
                f.Flush(true);
            }
        }
        static string[] Names(string folder)
        {
            return Directory.EnumerateFileSystemEntries(folder).Take(32).Select(Path.GetFileName)
                .OrderBy(x=>x,StringComparer.Ordinal).ToArray();
        }
        static string Verify(string folder,string[] numbers,bool created)
        {
            stage="Contenuto inatteso. Conserva la cartella per la verifica";
            var controls=numbers.Select(i=>"Documento"+i+".txt").ToArray();
            var names=Names(folder);
            bool present=names.Contains(Sample);
            Check((present || !created) && names.Where(n=>n!=Sample).SequenceEqual(controls));
            var held=new List<FileStream>();
            try {
                var hashes=controls.Select(file=>Read(Path.Combine(folder,file),held)).ToArray();
                Check(Hash(String.Concat(hashes))==ControlHash);
                if(present)Check(Read(Path.Combine(folder,Sample),held)==SampleHash);
                Check(Names(folder).SequenceEqual(names));
                return (created?"Creati e verificati":"Verifica in sola lettura")+"   ·   "+(present?"30 + 1":"30 + 0")+
                    "\r\n\r\nDocumenti integri   30/30   ·   "+ControlHash.Substring(0,12)+
                    "\r\n"+Sample+"   "+(present?"integro   ·   "+SampleHash.Substring(0,12):"assente")+
                    "\r\n\r\nDownloads\\"+TestFolder;
            }finally{foreach(var stream in held)stream.Dispose();}
        }
        static string Run()
        {
            Guard();
            stage="Percorso di prova non disponibile";
            string home=Environment.GetFolderPath(Environment.SpecialFolder.UserProfile,Environment.SpecialFolderOption.DoNotVerify);
            Check(Same(home,@"C:\Users\AiAgent") && Same(home,Environment.GetEnvironmentVariable("USERPROFILE")) &&
                new DriveInfo(@"C:\").DriveFormat=="NTFS");
            string downloads=Path.Combine(home,"Downloads");
            string folder=Path.Combine(downloads,TestFolder);
            var numbers=Enumerable.Range(1,30).Select(i=>i.ToString("D2",CultureInfo.InvariantCulture)).ToArray();
#if CLAMAV_VENDOR_TRIAL
            // Read only the upstream benign PDF fixture from the pinned test DVD.
            // Never open it in a viewer, interpret it or modify scanner settings.
            stage="Controllo PDF di prova ClamAV non riuscito";
            byte[] pdf=File.ReadAllBytes(@"F:\clam.pdf");
            using(var src=new MemoryStream(pdf,false))Check(pdf.Length==7277 && Hash(src)==SampleHash);
#else
            Check(Hash(Text)==SampleHash);
#endif
            using(Pin(@"C:\Users",true))
            using(Pin(home,true))
            using(Pin(downloads,true)){
                bool create=!Directory.Exists(folder);
                if(create)Check(CreateDirectory(folder,IntPtr.Zero));
                using(Pin(folder,true)){
                    if(create){
                        stage="Creazione incompleta. Conserva la cartella";
                        Check(!Directory.EnumerateFileSystemEntries(folder).Any());
                        // Create the marker first. A failed initialization must
                        // never look like the valid 30-only observation.
#if CLAMAV_VENDOR_TRIAL
                        using(var f=new FileStream(Path.Combine(folder,Sample),FileMode.CreateNew,FileAccess.Write,
                            FileShare.None,4096,FileOptions.WriteThrough)){
                            f.Write(pdf,0,pdf.Length);
                            f.Flush(true);
                        }
#else
                        Write(Path.Combine(folder,Sample),Text);
#endif
                        foreach(string i in numbers)
                            Write(Path.Combine(folder,"Documento"+i+".txt"),"KernAid-P65-BENIGN-DOCUMENT-"+i);
                    }
                    return Verify(folder,numbers,create);
                }
            }
        }

        [STAThread]
        static int Main(string[] args)
        {
            if(args.Length!=0 || !SetDefaultDllDirectories(0x800))return 2;
            try {
                MessageBox.Show(Run(),Title,MessageBoxButtons.OK,MessageBoxIcon.Information);
                return 0;
            } catch(Exception e) {
                MessageBox.Show(stage+".\r\nCodice "+e.HResult.ToString("X8"),Title,MessageBoxButtons.OK,MessageBoxIcon.Warning);
                return 1;
            }
        }
    }
}
