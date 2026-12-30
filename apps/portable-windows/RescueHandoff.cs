using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace KernAid.Portable
{
    // Historical evidence only. A matching digest does not authenticate a
    // journal, prove the running state, authorize a change or resume a case.
    internal static class RescueHandoff
    {
        const int MiB=1024*1024;
        const string HashPattern=@"[0-9a-f]{64}";
        const string Common=@"\nfile=[0-9a-f]{64}:[0-9]{1,20}:[0-9]{1,20}\nbytes=(?<length>[1-9][0-9]{0,8})\nbefore=(?<before>[0-9a-f]{64})\nafter=(?<after>[0-9a-f]{64})\n";
        const string Logs=@"log1="+HashPattern+@"\nlog2="+HashPattern+@"\n";

        sealed class Store
        {
            public readonly string Name,Folder,Backup,Pattern,Check;
            public readonly int Limit;
            public Store(string name,string folder,string file,int limit,string header,string tail,string check)
            {
                Name=name; Folder=folder; Backup=file+".before"; Limit=limit;
                Pattern=@"\AKernAid\.windows\."+header+@"\.v1"+Common+tail+@"\z";
                Check=check;
            }
        }

        static readonly Store[] Stores={
            new Store("Ethernet",@"config\KernAid-ETH-v1","SYSTEM",32*MiB,"link",
                @"operation=ethernet\nedits=1\n"+Logs,"Verifica scheda, collegamento, DHCP e accesso HTTPS."),
            new Store("WinHTTP",@"config\KernAid-PROXY-v1","SOFTWARE",128*MiB,"link",
                @"operation=proxy\nedits=[1-8]\n"+Logs,"Controlla il proxy richiesto e cerca aggiornamenti senza installarli."),
            new Store("Stampa",@"config\KernAid-SVC-v1","SYSTEM",32*MiB,"service",
                @"service=Spooler\nstart_offset=(?<offset>[0-9]{1,8})\n(?:"+Logs+@")?",
                "Controlla lo Spooler e stampa una pagina di prova."),
            new Store("Ricerca",@"config\KernAid-SEARCH-v1","SYSTEM",32*MiB,"service",
                @"service=WSearch\nstart_offset=(?<offset>[0-9]{1,8})\n(?:"+Logs+@")?",
                "Controlla Windows Search e cerca un file già indicizzato."),
            new Store("Windows Update",@"drivers\etc\KernAid-WU-v1","hosts",256*1024,@"hosts\.wu",
                @"lines=(?:[1-9]|1[0-6])\n","Controlla hosts e prova la ricerca degli aggiornamenti.")
        };

        static void Require(bool ok) { if(!ok)throw new InvalidDataException(); }
        static string Hash(Stream stream)
        {
            using(var sha=SHA256.Create())return BitConverter.ToString(sha.ComputeHash(stream)).Replace("-","");
        }

        // Accept exactly the sealed, bounded schemas in offline/hosts.rs.
        // Never reflect a string, path or instruction from the journal.
        static string Describe(Store store,byte[] plan,byte[] phases,Stream backup)
        {
            Require(plan.Length>0 && plan.Length<=1024 && phases.Length>0 && phases.Length<=256);
            var m=Regex.Match(Encoding.ASCII.GetString(plan),store.Pattern,RegexOptions.CultureInvariant);
            Require(m.Success && m.Groups["before"].Value!=m.Groups["after"].Value);
            int length=Int32.Parse(m.Groups["length"].Value,CultureInfo.InvariantCulture);
            Require(length<=store.Limit && backup.Length==length);
            if(m.Groups["offset"].Success) {
                int offset=Int32.Parse(m.Groups["offset"].Value,CultureInfo.InvariantCulture);
                Require(offset>=4096 && offset<=length-4);
            }
            Require(String.Equals(m.Groups["before"].Value,Hash(backup),StringComparison.OrdinalIgnoreCase));
            char phase='R';
            foreach(byte b in phases) {
                char next=(char)b;
                Require(phase=='R' && next=='A' || phase=='A' && (next=='V' || next=='U' || next=='R')
                    || phase=='V' && next=='U' || phase=='U' && next=='R');
                phase=next;
            }
            string reference;
            using(var input=new MemoryStream(plan,false))reference="KA-"+Hash(input).Substring(0,12);
            string state=phase=='V'?"Modifica registrata come verificata prima del riavvio.":
                phase=='R'?"Annullamento registrato. Il problema iniziale può ripresentarsi.":
                "Operazione interrotta. Conserva il backup e controlla il volume con Rescue prima di altri interventi.";
            return store.Name+"   ·   "+reference+"\r\n"+state+"\r\n"+
                (phase=='V' || phase=='R'?store.Check:"Stato attuale da verificare.");
        }

        [StructLayout(LayoutKind.Sequential)]
        struct Info
        {
            public uint Attributes,C1,C2,A1,A2,W1,W2,Volume,SizeHi,SizeLo,Links,IdHi,IdLo;
        }
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern SafeFileHandle CreateFile(string path,uint access,uint share,IntPtr security,
            uint mode,uint flags,IntPtr template);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool GetFileInformationByHandle(SafeFileHandle h,out Info info);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern uint GetFinalPathNameByHandle(SafeFileHandle h,StringBuilder name,int size,uint flags);

        // Keep each parent fixed until all three inputs have been verified.
        // Files cannot be shared for writing or deletion while being read.
        static SafeFileHandle Open(string path,bool directory,bool optional)
        {
            string expected=@"\\?\"+path;
            var handle=CreateFile(expected,directory?0x80u:0x80000000u,directory?3u:1u,
                IntPtr.Zero,3,0x00300000u|(directory?0x02000000u:0u),IntPtr.Zero);
            try {
                if(handle.IsInvalid) {
                    int error=Marshal.GetLastWin32Error();
                    if(optional && (error==2 || error==3)){handle.Dispose();return null;}
                    if(error==5)throw new UnauthorizedAccessException();
                    throw new IOException();
                }
                Info info;
                Require(GetFileInformationByHandle(handle,out info) && ((info.Attributes&16)!=0)==directory
                    && (info.Attributes & (0x400|0x1000|0x4000|0x40000|0x400000))==0
                    && (directory || info.Links==1));
                var name=new StringBuilder(512);
                uint length=GetFinalPathNameByHandle(handle,name,name.Capacity,0);
                Require(length>0 && length<name.Capacity &&
                    String.Equals(expected,name.ToString(),StringComparison.OrdinalIgnoreCase));
                return handle;
            } catch {handle.Dispose();throw;}
        }

        static byte[] Bytes(Stream file,int maximum)
        {
            Require(file.Length>0 && file.Length<=maximum);
            var data=new byte[(int)file.Length];
            for(int i=0;i<data.Length;) {
                int n=file.Read(data,i,data.Length-i);
                Require(n>0);
                i+=n;
            }
            return data;
        }

        static string ReadStore(string system,Store store)
        {
            Require(Regex.IsMatch(system,@"\A[A-Za-z]:\\[^:]+\\System32\z",RegexOptions.IgnoreCase|RegexOptions.CultureInvariant)
                && Path.GetFullPath(system)==system && new DriveInfo(system.Substring(0,3)).DriveType==DriveType.Fixed);
            string target=Path.Combine(system,store.Folder);
            string current=system.Substring(0,3);
            var parents=new List<SafeFileHandle>();
            try {
                foreach(string part in target.Substring(3).Split('\\')) {
                    current=Path.Combine(current,part);
                    var folder=Open(current,true,current==target);
                    if(folder==null)return null;
                    parents.Add(folder);
                }
                using(var manifest=Open(Path.Combine(target,"plan.v1"),false,false))
                using(var phases=Open(Path.Combine(target,"phases.v1"),false,false))
                using(var original=Open(Path.Combine(target,store.Backup),false,false))
                using(var plan=new FileStream(manifest,FileAccess.Read))
                using(var log=new FileStream(phases,FileAccess.Read))
                using(var backup=new FileStream(original,FileAccess.Read))
                    return Describe(store,Bytes(plan,1024),Bytes(log,256),backup);
            } finally {foreach(var h in parents)h.Dispose();}
        }

        internal static string Read(CancellationToken token)
        {
            string system=Environment.SystemDirectory;
            var rows=new List<string>();
            bool denied=false;
            foreach(var store in Stores) {
                token.ThrowIfCancellationRequested();
                try {
                    string record=ReadStore(system,store);
                    if(record!=null)rows.Add(record);
                } catch(UnauthorizedAccessException) {denied=true;}
                  catch(IOException) {rows.Add(store.Name+" · Registro o backup non verificabile. Conserva la copia originale.");}
                  catch(InvalidDataException) {rows.Add(store.Name+" · Dati incoerenti. Conserva la copia originale.");}
            }
            if(rows.Count==0)rows.Add("Nessun intervento Rescue verificabile nei percorsi accessibili a questo account.");
            if(denied)rows.Add("Accesso limitato. Confronta il rapporto annotato in Rescue e ripeti i controlli in Windows.");
            return "Confronta i codici KA con quelli annotati prima del riavvio. I dati locali sono storici. "+
                "Il controllo SHA-256 confronta il backup con il piano. Non dimostra lo stato attuale del PC.\r\n\r\n"+
                String.Join("\r\n\r\n",rows)+"\r\n\r\nPer avvio e BCD fai riferimento al rapporto Rescue. Nessuna pratica ripresa automaticamente.";
        }
    }
}
