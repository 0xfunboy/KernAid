// Optical-disc verifier only. All names, services, printer, page and query
// are fixed here. An existing session can only be verified, never printed again.
using System;
using System.Data.OleDb;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Printing;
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
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using Windows.Data.Pdf;
using Windows.Storage.Streams;

namespace KernAid.Lab
{
    internal static class FunctionalLab
    {
        const string Guest="06946421-77db-4b33-9942-639e7ffd9aeb",Image=@"F:\Funzioni.exe";
        const string Printer="Microsoft Print to PDF",Title="KernAid-LAB   /   Prova funzionale";
        const string Home=@"C:\Users\AiAgent",Documents=Home+@"\Documents";
        const string Session=TrialBuild.Session;
        const string Folder=Documents+@"\KernAid-"+Session;
        const string Note="Ricerca-"+Session+".txt";
        const string Marker=Folder+@"\Prova.bin",Receipt=Folder+@"\Esito.bin";
        static readonly byte[] Text=Encoding.ASCII.GetBytes("KernAid Windows Search test document "+Session+"\r\n");
        static readonly byte[] Entropy=Encoding.ASCII.GetBytes("KernAid.Functional.1."+Session);
        static volatile string stage="Verifica del banco",result;
        static volatile int code=1;
        static volatile bool expired;
        static string services;

        [DllImport("kernel32.dll")]static extern bool SetDefaultDllDirectories(uint paths);
        [DllImport("user32.dll")]static extern int GetSystemMetrics(int index);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern bool CreateDirectory(string path,ref SecurityAttributes security);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern SafeFileHandle CreateFile(string path,uint access,uint share,IntPtr security,uint mode,uint flags,IntPtr template);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern uint GetFinalPathNameByHandle(SafeFileHandle h,StringBuilder name,int length,uint flags);
        [DllImport("kernel32.dll")]static extern bool GetFileInformationByHandle(SafeFileHandle h,out Info info);
        [StructLayout(LayoutKind.Sequential)]struct SecurityAttributes {public int Length;public IntPtr Descriptor;public int Inherit;}
        [StructLayout(LayoutKind.Sequential)]struct Info {
            public uint Attributes,C1,C2,A1,A2,W1,W2,Volume,High,Low,Links,IdHigh,IdLow;
        }
        static void Check(bool ok){if(!ok)throw new InvalidDataException();}
        static bool Same(string a,string b){return String.Equals(a,b,StringComparison.OrdinalIgnoreCase);}
        static void One(string sql,Func<ManagementObject,bool> valid)
        {
            using(var query=new ManagementObjectSearcher(sql)){
                query.Options.Timeout=TimeSpan.FromSeconds(5);
                int count=0;
                using(var rows=query.Get())foreach(ManagementObject row in rows)using(row)Check(++count==1 && valid(row));
                Check(count==1);
            }
        }
        static void Disc(string root,string label)
        {
            var drive=new DriveInfo(root);
            Check(drive.IsReady && drive.DriveType==DriveType.CDRom && drive.VolumeLabel==label);
        }
        static void Offline()
        {
            Check(!expired);
            stage="Isolamento, supporti e canale di laboratorio";
            Disc(@"F:\","KERNAID_FIX");
            Disc(@"E:\","KERNAID_QA");
            Disc(@"D:\","KERNAID_CTRL");
#if KERNAID_WITH_FUNCTIONAL
            Check(Directory.GetFileSystemEntries(@"F:\").Length==2 &&
                Directory.GetFiles(@"F:\").OrderBy(p=>p,StringComparer.OrdinalIgnoreCase)
                    .SequenceEqual(new[]{Image,@"F:\IndiceLab.exe"},StringComparer.OrdinalIgnoreCase));
#else
            Check(Directory.GetFileSystemEntries(@"F:\").Length==1 && File.Exists(Image));
#endif
            var net=NetworkInterface.GetAllNetworkInterfaces().Where(n=>n.NetworkInterfaceType!=NetworkInterfaceType.Loopback).ToArray();
            Check(net.Length==1 && net[0].NetworkInterfaceType==NetworkInterfaceType.Ethernet &&
                (net[0].OperationalStatus==OperationalStatus.Down || net[0].OperationalStatus==OperationalStatus.LowerLayerDown));
            using(var key=Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Virtual Machine\External",false))
                Check(key!=null && key.GetValue("KernAid.Lab.v1.Job")==null);
        }
        static void Guard()
        {
            Guid id;
            Check(Guid.TryParseExact(Session,"N",out id) && id!=Guid.Empty && Session==id.ToString("N"));
            Check(Environment.Is64BitProcess && Environment.UserInteractive && GetSystemMetrics(0x1000)==0 &&
                Same(typeof(FunctionalLab).Assembly.Location,Image) && Same(Environment.UserName,"AiAgent"));
            using(var self=Process.GetCurrentProcess())Check(self.SessionId>0 && Same(self.MainModule.FileName,Image));
            using(var token=WindowsIdentity.GetCurrent())
                Check(!new WindowsPrincipal(token).IsInRole(WindowsBuiltInRole.Administrator));
            One("SELECT UUID FROM Win32_ComputerSystemProduct",r=>Same((string)r["UUID"],Guest));
            One("SELECT Manufacturer,Model FROM Win32_ComputerSystem",
                r=>Same((string)r["Manufacturer"],"Microsoft Corporation") && Same((string)r["Model"],"Virtual Machine"));
            One("SELECT BuildNumber,ProductType FROM Win32_OperatingSystem",
                r=>(uint)r["ProductType"]==1 && Int32.Parse((string)r["BuildNumber"],CultureInfo.InvariantCulture)>=22000);
            Offline();
            stage="Documenti locali NTFS richiesti";
            var opt=Environment.SpecialFolderOption.DoNotVerify;
            Check(Same(Home,Environment.GetFolderPath(Environment.SpecialFolder.UserProfile,opt)) &&
                Same(Home,Environment.GetEnvironmentVariable("USERPROFILE")) &&
                Same(Documents,Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments,opt)) &&
                new DriveInfo(@"C:\").DriveFormat=="NTFS");
        }

        static uint Pid(string name)
        {
            uint pid=0;
            One("SELECT State,StartMode,ServiceType,ProcessId FROM Win32_Service WHERE Name='"+name+"'",
                r=>(string)r["State"]=="Running" && (string)r["StartMode"]=="Auto" &&
                    (string)r["ServiceType"]=="Own Process" && (pid=(uint)r["ProcessId"])!=0);
            return pid;
        }
        static void Active()
        {
            stage="Verifica di Spooler e WSearch";
            uint print=Pid("Spooler"),search=Pid("WSearch");
            string now="Spooler PID "+print+"   /   WSearch PID "+search;
            if(services==null)services=now;
            Check(print!=search && now==services);
        }
        static bool QueueEmpty()
        {
            stage="Verifica della sola stampante PDF locale";
            using(var k=Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Print\Printers",false)){
                Check(k!=null && k.SubKeyCount==1);
                using(var p=k.OpenSubKey(Printer,false))Check(p!=null &&
                    Same((string)p.GetValue("Printer Driver"),Printer) && Same((string)p.GetValue("Port"),"PORTPROMPT:") &&
                    Same((string)p.GetValue("Print Processor"),"winprint") && (int)p.GetValue("Attributes")==512 &&
                    String.IsNullOrEmpty((string)p.GetValue("Separator File","")) && String.IsNullOrEmpty((string)p.GetValue("Share Name","")));
            }
            One("SELECT Local,Shared,Name,PortName,DriverName FROM Win32_Printer",r=>(bool)r["Local"] && !(bool)r["Shared"] &&
                Same((string)r["Name"],Printer) && Same((string)r["DriverName"],Printer) && Same((string)r["PortName"],"PORTPROMPT:"));
            stage="Verifica della coda di stampa";
            using(var query=new ManagementObjectSearcher("SELECT JobId FROM Win32_PrintJob")){
                query.Options.Timeout=TimeSpan.FromSeconds(5);
                using(var rows=query.Get())foreach(ManagementObject row in rows)using(row)return false;
            }
            return true;
        }

        static void NewFolder()
        {
            // New NTFS directory with a private inheritable ACL. Grant the
            // Windows indexer and spooler access without broadening the parent.
            var acl=new DirectorySecurity();
            acl.SetAccessRuleProtection(true,false);
            using(var user=WindowsIdentity.GetCurrent()){
                acl.SetOwner(user.User);
                foreach(var sid in new[]{user.User,new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null),
                    new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null)})
                    acl.AddAccessRule(new FileSystemAccessRule(sid,FileSystemRights.FullControl,
                        InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
            }
            var buf=GCHandle.Alloc(acl.GetSecurityDescriptorBinaryForm(),GCHandleType.Pinned);
            try {
                var sa=new SecurityAttributes {Length=Marshal.SizeOf(typeof(SecurityAttributes)),Descriptor=buf.AddrOfPinnedObject()};
                Check(!expired && CreateDirectory(Folder,ref sa));
            }finally{buf.Free();}
        }
        static SafeFileHandle Pin(string path,bool directory,out string identity)
        {
            var h=CreateFile(path,directory?0x80u:0x80000000u,directory?3u:1u,
                IntPtr.Zero,3,directory?0x02200000u:0x00200000u,IntPtr.Zero);
            try {
                Info info;
                if(h.IsInvalid || !GetFileInformationByHandle(h,out info))throw new IOException();
                Check(((info.Attributes&16)!=0)==directory && (info.Attributes&0x441400)==0 && info.IdLow!=0 &&
                    (directory || (info.Links==1 && info.High==0 && info.Low<=4194304)));
                var name=new StringBuilder(512);
                uint length=GetFinalPathNameByHandle(h,name,name.Capacity,0);
                Check(length>0 && length<name.Capacity && Same(name.ToString(),@"\\?\"+path));
                identity=info.Volume.ToString("X8")+info.IdHigh.ToString("X8")+info.IdLow.ToString("X8");
                return h;
            }catch{h.Dispose();throw;}
        }
        static byte[] Read(string path)
        {
            string unused;
            using(var f=new FileStream(Pin(path,false,out unused),FileAccess.Read)){
                var bytes=new byte[f.Length];
                int n=0;
                while(n<bytes.Length){
                    int part=f.Read(bytes,n,bytes.Length-n);
                    Check(part>0);
                    n+=part;
                }
                return bytes;
            }
        }
        static void WriteNew(string path,byte[] data)
        {
            Check(!expired);
            using(var f=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None,4096,FileOptions.WriteThrough)){
                f.Write(data,0,data.Length);
                f.Flush(true);
            }
            Check(Read(path).SequenceEqual(data));
        }
        static string Hash(byte[] data)
        {
            using(var sha=SHA256.Create())return BitConverter.ToString(sha.ComputeHash(data)).Replace("-","");
        }
        static byte[] Seal(string message)
        {
            return ProtectedData.Protect(Encoding.ASCII.GetBytes(message),Entropy,DataProtectionScope.CurrentUser);
        }
        static string OpenSeal(string path)
        {
            return Encoding.ASCII.GetString(ProtectedData.Unprotect(Read(path),Entropy,DataProtectionScope.CurrentUser));
        }

        // A 16-bit session pattern surrounded by guard bars must survive
        // printing and rendering. A valid but blank PDF cannot pass.
        internal static string Bars(string session)
        {
            return "1010"+Convert.ToString(Convert.ToInt32(session.Substring(0,4),16),2).PadLeft(16,'0')+"0101";
        }
        internal static bool Matches(bool[] row,string session)
        {
            int left=Array.IndexOf(row,true),right=Array.LastIndexOf(row,true);
            if(left<0 || right-left<row.Length/3)return false;
            string pattern=Bars(session);
            for(int i=0;i<pattern.Length;i++){
                int x=left+(int)((i+0.5)*(right+1-left)/pattern.Length);
                if(row[x]!=(pattern[i]=='1'))return false;
            }
            return true;
        }
        static void PrintPage(string path)
        {
            using(var doc=new PrintDocument()){
                doc.PrintController=new StandardPrintController();
                doc.DocumentName="KernAid "+Session;
                doc.PrinterSettings.PrinterName=Printer;
                doc.PrinterSettings.PrintToFile=true;
                doc.PrinterSettings.PrintFileName=path;
                doc.PrinterSettings.Copies=1;
                Check(doc.PrinterSettings.IsValid && doc.PrinterSettings.PrintToFile &&
                    Same(doc.PrinterSettings.PrintFileName,path) && Same(doc.PrinterSettings.PrinterName,Printer));
                int pages=0;
                doc.PrintPage+=delegate(object sender,PrintPageEventArgs e){
                    Check(++pages==1);
                    using(var heading=new Font("Segoe UI",24,FontStyle.Bold))
                    using(var small=new Font("Segoe UI",12)){
                        e.Graphics.DrawString("KernAid   /   Prova di stampa",heading,Brushes.Black,96,96);
                        e.Graphics.DrawString("Documento sintetico   "+Session,small,Brushes.Black,96,170);
                    }
                    string pattern=Bars(Session);
                    for(int i=0;i<pattern.Length;i++)
                        if(pattern[i]=='1')e.Graphics.FillRectangle(Brushes.Black,96+22*i,254,22,96);
                    e.HasMorePages=false;
                };
                Active();
                Check(QueueEmpty());
                Offline();
                stage="Stampa dell’unica pagina in PDF";
                Check(!File.Exists(path) && !Directory.Exists(path) && Directory.GetFileSystemEntries(Folder).Length==2);
                Check(!expired);
                doc.Print();
                Check(pages==1);
            }
        }
        static void VerifyPdf(byte[] bytes)
        {
            stage="Lettura e rendering della pagina PDF";
            Check(bytes.Length>512 && Encoding.ASCII.GetString(bytes,0,5)=="%PDF-" &&
                Encoding.ASCII.GetString(bytes,bytes.Length-256,256).TrimEnd().EndsWith("%%EOF",StringComparison.Ordinal));
            using(var data=new MemoryStream(bytes,false))
            using(var src=data.AsRandomAccessStream())
            using(var target=new InMemoryRandomAccessStream()){
                var doc=PdfDocument.LoadFromStreamAsync(src).AsTask().GetAwaiter().GetResult();
                Check(doc.PageCount==1 && !doc.IsPasswordProtected);
                using(var page=doc.GetPage(0)){
                    Check(page.Size.Width>0 && page.Size.Height/page.Size.Width<2);
                    page.RenderToStreamAsync(target,new PdfPageRenderOptions{DestinationWidth=640}).AsTask().GetAwaiter().GetResult();
                }
                target.Seek(0);
                stage="Verifica del codice grafico della sessione";
                using(var stream=target.AsStreamForRead())
                using(var bitmap=new Bitmap(stream)){
                    var row=new bool[bitmap.Width];
                    int hits=0;
                    for(int y=0;y<bitmap.Height;y+=8){
                        for(int x=0;x<row.Length;x++){
                            var pixel=bitmap.GetPixel(x,y);
                            row[x]=pixel.A>200 && pixel.R<96 && pixel.G<96 && pixel.B<96;
                        }
                        if(Matches(row,Session))++hits;
                    }
                    Check(hits>=3);
                }
            }
        }

        // Restrict SYSTEMINDEX to the one generated name and its parent.
        // Never open a URL returned by Windows Search.
        internal static bool SameUrl(string url,string path)
        {
            string p=path.Replace('\\','/');
            return Same(url,"file:"+p) || Same(url,"file:///"+p);
        }
        static bool Indexed()
        {
            stage="Interrogazione mirata di Windows Search";
            string sql="SELECT TOP 2 System.FileName, System.ItemUrl, System.Size FROM SYSTEMINDEX "+
                "WHERE DIRECTORY='file:"+Folder.Replace('\\','/')+"' AND System.FileName='"+Note+"'";
            using(var db=new OleDbConnection("Provider=Search.CollatorDSO.1;Extended Properties='Application=Windows';"))
            using(var query=new OleDbCommand(sql,db)){
                db.Open();
                using(var rows=query.ExecuteReader()){
                    if(!rows.Read())return false;
                    stage="Nome, URL o dimensione non corrispondenti";
                    Check(Same(rows.GetValue(0) as string,Note) &&
                        SameUrl(rows.GetValue(1) as string,Path.Combine(Folder,Note)) &&
                        Convert.ToInt64(rows.GetValue(2),CultureInfo.InvariantCulture)==Text.Length && !rows.Read());
                    return true;
                }
            }
        }
        static string Run()
        {
            Guard();
            Active();
            Check(QueueEmpty());
            string ignored,folderId;
            stage="Controllo dei percorsi locali";
            using(Pin(@"C:\Users",true,out ignored))
            using(Pin(Home,true,out ignored))
            using(Pin(Documents,true,out ignored)){
                bool create=!Directory.Exists(Folder);
                if(create){
                    Check(!Indexed());
                    Offline();
                    stage="Creazione della cartella esclusiva";
                    NewFolder();
                }
                using(Pin(Folder,true,out folderId)){
                    string prefix=folderId+"|"+services+"|"+Hash(Text)+"|";
                    string note=Path.Combine(Folder,Note);
                    string suffix;
                    if(create){
                        Check(!Directory.EnumerateFileSystemEntries(Folder).Any());
                        suffix=Guid.NewGuid().ToString("N");
                        WriteNew(Marker,Seal(prefix+suffix));
                        Check(OpenSeal(Marker)==prefix+suffix);
                        WriteNew(note,Text);
                    }else{
                        stage="Lettura del registro di prova. Nessuna ristampa";
                        string saved=OpenSeal(Marker);
                        Check(saved.StartsWith(prefix,StringComparison.Ordinal));
                        suffix=saved.Substring(prefix.Length);
                        Guid guid;
                        Check(Guid.TryParseExact(suffix,"N",out guid) && guid.ToString("N")==suffix);
                    }
                    Check(Read(note).SequenceEqual(Text));
                    string pdf=Path.Combine(Folder,"Pagina-"+suffix+".pdf");
                    if(create){
                        PrintPage(pdf);
                        var wait=Stopwatch.StartNew();
                        while(!File.Exists(pdf) || !QueueEmpty()){
                            Check(wait.Elapsed<TimeSpan.FromSeconds(16));
                            Thread.Sleep(500);
                        }
                    }
                    stage="Conferma del file prodotto. Nessuna ristampa";
                    byte[] data=Read(pdf);
                    string output=prefix+suffix+"|"+Hash(data);
                    if(create)WriteNew(Receipt,Seal(output));
                    Check(OpenSeal(Receipt)==output && Directory.GetFileSystemEntries(Folder).Length==4);
                    VerifyPdf(data);
                    bool found=false;
                    var watch=Stopwatch.StartNew();
                    int tries=0;
                    do {
                        if(tries++>0)Thread.Sleep(2000);
                        Offline();
                        found=Indexed();
                    }while(!found && watch.Elapsed<TimeSpan.FromSeconds(34));
                    Active();
                    Check(QueueEmpty());
                    Offline();
                    stage="Rilettura delle prove";
                    Check(OpenSeal(Marker)==prefix+suffix && OpenSeal(Receipt)==output && Read(note).SequenceEqual(Text) &&
                        Read(pdf).SequenceEqual(data) && Directory.GetFileSystemEntries(Folder).Length==4);
                    code=found?0:3;
                    return "Sessione   "+Session+"\r\n"+services+"\r\n\r\n"+
                        (create?"Microsoft Print to PDF   /   una pagina stampata":"Rilettura dello stesso PDF   /   nessuna ristampa")+
                        "\r\nCodice grafico verificato nel rendering. Coda vuota.\r\n"+
                        data.Length+" byte   /   SHA-256   "+Hash(data).Substring(0,20)+"\r\n\r\n"+
                        "Windows Search   /   "+tries+" interrogazioni\r\n"+Note+"\r\n"+
                        (found?"Trovato nel catalogo. Nome, URL e dimensione verificati.":
                        "Indicizzazione non confermata. Riapri Funzioni.exe dallo stesso DVD.")+
                        "\r\n\r\nProve sintetiche conservate. Nessuna stampa su carta.";
                }
            }
        }
        static void Work()
        {
            try {result=Run();}
            catch(Exception e){
                code=1;
                result=stage+".\r\n"+e.GetType().Name+"   "+e.HResult.ToString("X8")+
                    "\r\nProva non confermata. Conserva gli eventuali file. Nessuna ristampa.";
            }
        }
        [STAThread]
        static int Main(string[] args)
        {
            if(args.Length!=0 || !SetDefaultDllDirectories(0x800))return 2;
            Environment.CurrentDirectory=Environment.SystemDirectory;
            // Do not block on a print provider, WMI or an indexer indefinitely.
            bool owner;
            using(var gate=new Mutex(true,@"Local\KernAid.Functional."+Session,out owner)){
                if(!owner)return 2;
                try {
                    var worker=new Thread(Work){IsBackground=true};
                    worker.SetApartmentState(ApartmentState.MTA);
                    worker.Start();
                    if(!worker.Join(85000)){
                        expired=true;
                        MessageBox.Show("Tempo scaduto. "+stage+".\r\nConserva i file e controlla la coda. Nessuna ristampa.",
                            Title,MessageBoxButtons.OK,MessageBoxIcon.Warning);
                        return 1;
                    }
                    MessageBox.Show(result,Title,MessageBoxButtons.OK,code==0?MessageBoxIcon.Information:MessageBoxIcon.Warning);
                    return code;
                }finally{gate.ReleaseMutex();}
            }
        }
    }
}
