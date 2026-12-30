using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32;

namespace KernAid.Maintenance
{
    // Narrow workstation profile. Never open a document, purge a job, change
    // the printer configuration or contact a remote print server. While the
    // service is stopped, calling even a query API could trigger its start.
    internal static class SpoolGuard
    {
        const string Print=@"SYSTEM\CurrentControlSet\Control\Print";
        const string Printer="Microsoft Print To PDF",Port="PORTPROMPT:",Processor="winprint";
        const string Folder=@"spool\PRINTERS";
        const string Unknown="Profilo di stampa non riconosciuto. Richiesta una sola coda Microsoft Print to PDF locale.";
        const string Busy="La coda contiene dati o non è verificabile. Nessun documento rimosso.";
        static bool Same(string left,string right)
        {
            return String.Equals(left,right,StringComparison.OrdinalIgnoreCase);
        }

        internal static void RequireDirectory(string value,bool perPrinter)
        {
            Check.Require((perPrinter && value=="") || Same(value,Path.Combine(Environment.SystemDirectory,Folder)) ||
                Same(value,@"%SystemRoot%\System32\"+Folder),"Cartella della coda di stampa personalizzata o non verificabile.");
        }
        internal static void RequireQueue(uint attributes,uint jobs)
        {
            // The persisted PDF queue has BIDI set. The live local-only
            // enumeration may add LOCAL. Never accept DIRECT, SHARED or NETWORK.
            const uint Bidi=512,Local=64;
            Check.Require(attributes==Bidi || attributes==(Bidi|Local),Unknown);
            Check.Require(jobs==0,Busy);
        }
        static RegistryKey Open(RegistryKey parent,string path)
        {
            var key=parent.OpenSubKey(path,false);
            Check.Require(key!=null,"Profilo di stampa incompleto. Manca una voce prevista.");
            return key;
        }
        static string Read(RegistryKey key,string name,string missing=null)
        {
            string value=key.GetValue(name,missing,RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
            Check.Require(value!=null && value.Length<512 && value.IndexOf('\0')<0,
                "Impostazione di stampa non verificabile ("+name+").");
            return value;
        }
        internal static bool MatchesLibrary(string name,string expected,bool processor)
        {
            string relative=processor ? @"spool\prtprocs\x64\"+expected : expected;
            return Same(name,expected) || Same(name,Path.Combine(Environment.SystemDirectory,relative)) ||
                Same(name,@"%SystemRoot%\System32\"+relative);
        }
        static void Libraries(RegistryKey root,List<string> profile,string path,string field,params string[] pairs)
        {
            using(var group=Open(root,path)) {
                Check.Require(group.SubKeyCount==pairs.Length/2,"Componenti di stampa diversi da quelli previsti ("+path+").");
                for(int i=0;i<pairs.Length;i+=2)
                    using(var key=Open(group,pairs[i])) {
                        string name=Read(key,field);
                        Check.Require(MatchesLibrary(name,pairs[i+1],pairs[i]==Processor),
                            "Libreria di stampa inattesa per "+pairs[i]+".");
                        profile.Add(name);
                    }
            }
        }
        static void Drivers(RegistryKey root,List<string> profile,string version,params string[] names)
        {
            using(var group=Open(root,@"Environments\Windows x64\Drivers\Version-"+version)) {
                Check.Require(group.SubKeyCount==names.Length,"Altri driver di stampa installati. Verifica manuale richiesta.");
                foreach(string name in names)using(var key=Open(group,name)) {
                    string image=Read(key,"Driver","");
                    const string v3=@"spool\drivers\x64\3\mxdwdrv.dll";
                    bool legacy=Same(image,"mxdwdrv.dll") || Same(image,Path.Combine(Environment.SystemDirectory,v3)) ||
                        Same(image,@"%SystemRoot%\System32\"+v3);
                    Check.Require(version=="3"?legacy:image=="","Driver di stampa fuori profilo (v"+version+").");
                    profile.Add(image);
                }
            }
        }
        static string Profile()
        {
            var profile=new List<string>{"Spooler.PDF.1",Printer,Port,Processor};
            using(var root=Open(Registry.LocalMachine,Print))
            using(var printers=Open(root,"Printers"))
            using(var pdf=Open(printers,Printer)) {
                Check.Require(Environment.Is64BitProcess && printers.SubKeyCount==1 &&
                    Same(Read(pdf,"Printer Driver"),Printer) && Same(Read(pdf,"Port"),Port) &&
                    Same(Read(pdf,"Print Processor"),Processor) && Read(pdf,"Separator File","")=="" &&
                    Read(pdf,"Share Name","")=="",Unknown);
                object flags=pdf.GetValue("Attributes");
                Check.Require(flags is int && (int)flags==512,"Attributi della stampante PDF inattesi.");
                RequireQueue(unchecked((uint)(int)flags),0);
                string path=Read(printers,"DefaultSpoolDirectory"),custom=Read(pdf,"SpoolDirectory","");
                RequireDirectory(path,false);
                RequireDirectory(custom,true);
                profile.Add(path);
                profile.Add(custom);
                profile.Add(((int)flags).ToString(System.Globalization.CultureInfo.InvariantCulture));
                Libraries(root,profile,"Monitors","Driver",
                    "Appmon","AppMon.dll","Local Port","localspl.dll","Standard TCP/IP Port","tcpmon.dll",
                    "USB Monitor","usbmon.dll","Virtual Port Monitor","VirtualMon.dll","WSD Port","APMon.dll");
                Libraries(root,profile,"Providers","Name",
                    "Internet Print Provider","inetpp.dll","LanMan Print Services","win32spl.dll");
                Libraries(root,profile,@"Environments\Windows x64\Print Processors","Driver",Processor,"winprint.dll");
                Drivers(root,profile,"3","Microsoft enhanced Point and Print compatibility driver","Remote Desktop Easy Print");
                Drivers(root,profile,"4","Microsoft IPP Class Driver",Printer,"Microsoft Virtual Print Class Driver",
                    "Universal Print Class Driver");
            }
            return Check.Join(profile.ToArray());
        }
        internal static void RequireNoEntries(IEnumerable<string> entries)
        {
            // Even a zero-length pair can belong to a job being prepared.
            Check.Require(!entries.Any(),"La cartella di stampa contiene ancora file o cartelle. Anche con zero lavori visibili, attendi e ricontrolla. Nessun elemento rimosso.");
        }
        static void RequireEmptyFolder()
        {
            string system=Environment.SystemDirectory,folder=Path.Combine(system,Folder);
            Store.Plain(Directory.GetParent(system).FullName);
            Store.Plain(system);
            Store.Plain(Path.Combine(system,"spool"));
            Store.Plain(folder);
            RequireNoEntries(Directory.EnumerateFileSystemEntries(folder));
        }
        internal static string Inspect(bool running)
        {
            try {
                string proof=Profile();
                RequireEmptyFolder();
                if(running) {
                    // EnumPrinters is synchronous. Do not block recovery if a
                    // provider hangs. A timeout is never proof of an idle queue.
                    bool idle=false;
                    var worker=new Thread(new ThreadStart(delegate {
                        try { CheckLocalQueue();idle=true; }
                        catch(Exception) { idle=false; }
                    }));
                    worker.IsBackground=true;
                    worker.Start();
                    Check.Require(worker.Join(4000) && idle,Busy);
                }
                Check.Require(Profile()==proof,"Configurazione di stampa cambiata.");
                RequireEmptyFolder();
                return proof;
            }
            catch(Refusal) { throw; }
            catch(Exception) { throw new Refusal("Controllo della coda di stampa non riuscito. Operazione sospesa."); }
        }

        [StructLayout(LayoutKind.Sequential)]
        struct PrinterInfo2
        {
            public IntPtr Server,Name,Share,Port,Driver,Comment,Location,DevMode,Separator,Processor,Datatype,Parameters,Security;
            public uint Attributes,Priority,DefaultPriority,StartTime,UntilTime,Status,Jobs,Average;
        }
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("winspool.drv",ExactSpelling=true)]
        static extern bool EnumPrintersW(uint flags,IntPtr name,uint level,IntPtr data,uint size,out uint needed,out uint returned);

        static void RequireText(IntPtr buffer,uint size,IntPtr value,string expected)
        {
            long first=buffer.ToInt64(),address=value.ToInt64();
            Check.Require(address>=first && address<=first+size-2*(expected.Length+1) &&
                Same(Marshal.PtrToStringUni(value,expected.Length),expected) &&
                Marshal.ReadInt16(value,expected.Length*2)==0,Unknown);
        }
        static void CheckLocalQueue()
        {
            const uint Local=2,Size=512*1024;
            IntPtr data=Marshal.AllocHGlobal((int)Size);
            try {
                uint bytes,returned;
                Check.Require(EnumPrintersW(Local,IntPtr.Zero,2,data,Size,out bytes,out returned) &&
                    returned==1 && bytes>=Marshal.SizeOf(typeof(PrinterInfo2)) && bytes<=Size,Unknown);
                var row=(PrinterInfo2)Marshal.PtrToStructure(data,typeof(PrinterInfo2));
                RequireText(data,Size,row.Name,Printer);
                RequireText(data,Size,row.Driver,Printer);
                RequireText(data,Size,row.Port,Port);
                RequireText(data,Size,row.Processor,Processor);
                RequireQueue(row.Attributes,row.Jobs);
            }
            finally {Marshal.FreeHGlobal(data);}
        }
    }
}
