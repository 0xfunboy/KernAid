using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Management;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace KernAid.Maintenance
{
    internal sealed class Hardware
    {
        static readonly Dictionary<string,string> Classes=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase) {
            {"media","4d36e96c-e325-11ce-bfc1-08002be10318"},
            {"display","4d36e968-e325-11ce-bfc1-08002be10318"},
            {"monitor","4d36e96e-e325-11ce-bfc1-08002be10318"},
            {"printer","4d36e979-e325-11ce-bfc1-08002be10318"},
            {"camera","ca3e7ab9-b4c3-4ae6-8251-579ef933890f"},
            {"image","6bdd1fc6-810f-11d0-bec7-08002be2092f"},
            {"bluetooth","e0cbf06c-cd8b-4647-bb8a-263b43f0f974"},
            {"net","4d36e972-e325-11ce-bfc1-08002be10318"}
        };
        public string Instance,Category,ClassGuid,Name,Version,Inf;
        public string[] Ids,Compatible;
        public bool Signed;
        public int Problem;
        public string Config { get {return Check.Join(Instance,ClassGuid,Check.Join(Ids));} }
        public string Before { get {return Check.Join(Config,Inf,Version,Problem.ToString(System.Globalization.CultureInfo.InvariantCulture));} }

        static void Query(string text,Action<ManagementBaseObject> visit)
        {
            using(var q=new ManagementObjectSearcher(@"root\cimv2",text,new EnumerationOptions{
                Rewindable=false,ReturnImmediately=true,BlockSize=32,Timeout=TimeSpan.FromSeconds(7)}))
            using(var rows=q.Get()) {
                int count=0;
                foreach(ManagementBaseObject row in rows) using(row) {
                    Check.Require(++count<=8192,"Inventario troppo esteso. Selezione interrotta.");visit(row);
                }
            }
        }
        public static string Boot()
        {
            string stamp=null;
            Query("SELECT LastBootUpTime FROM Win32_OperatingSystem",r=>stamp=r["LastBootUpTime"] as string);
            Check.Require(!String.IsNullOrEmpty(stamp),"Ora di avvio non leggibile.");
            return Check.Join(stamp);
        }
        public static void CheckRestart()
        {
            using(var root=RegistryKey.OpenBaseKey(RegistryHive.LocalMachine,RegistryView.Registry64))
            foreach(string k in new[]{@"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
                    @"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired"})
                using(var key=root.OpenSubKey(k,false)) Check.Require(key==null,"È già richiesto un riavvio di Windows. Riprova dopo il riavvio.");
        }

        public static List<Hardware> Read()
        {
            var present=new Dictionary<string,Hardware>(StringComparer.OrdinalIgnoreCase);
            Query("SELECT DeviceID, Name, PNPClass, ClassGuid, HardwareID, CompatibleID, ConfigManagerErrorCode FROM Win32_PnPEntity WHERE Present=True",row=>{
                string instance=row["DeviceID"] as string;
                Check.Require(!String.IsNullOrWhiteSpace(instance) && !present.ContainsKey(instance), "Inventario non univoco.");
                Guid id;
                present.Add(instance,new Hardware{
                    Instance=instance,Name=Check.Display(row["Name"] as string,120),
                    Category=(row["PNPClass"] as string??"").Trim(),
                    ClassGuid=Guid.TryParse(row["ClassGuid"] as string,out id)?id.ToString("D"):"",
                    Ids=(row["HardwareID"] as string[])??new string[0],
                    Compatible=(row["CompatibleID"] as string[])??new string[0],
                    Problem=row["ConfigManagerErrorCode"]==null?-1:Convert.ToInt32(row["ConfigManagerErrorCode"])
                });
            });
            var seen=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            Query("SELECT DeviceID, DriverVersion, InfName, IsSigned FROM Win32_PnPSignedDriver",row=>{
                Hardware h;
                if(!present.TryGetValue(row["DeviceID"] as string??"",out h)) return;
                if(!seen.Add(h.Instance)){h.Signed=false;return;}
                h.Inf=(row["InfName"] as string??"").ToLowerInvariant();
                h.Signed=true.Equals(row["IsSigned"]);
                h.Version=row["DriverVersion"] as string;
            });
            return present.Values.ToList();
        }
        public bool Eligible
        {
            get {
                string guid;
                Version version;
                return Classes.TryGetValue(Category,out guid) && guid==ClassGuid && Signed &&
                    Regex.IsMatch(Inf??"",@"\Aoem[0-9]{1,10}\.inf\z") &&
                    System.Version.TryParse(Version,out version) && version.Revision>=0 &&
                    Ids.Length>0 && Ids.Length<128 && (Problem==0 || Problem==10 || Problem==31 || Problem==39 || Problem==43);
            }
        }

        static bool Has(string[] list,string hardware)
        {
            return list.Contains(hardware,StringComparer.OrdinalIgnoreCase);
        }
        public static bool Direct(List<Hardware> rows, Hardware h,string hardware)
        {
            return !String.IsNullOrWhiteSpace(hardware) && Has(h.Ids,hardware) &&
                !rows.Any(v=>v.Instance!=h.Instance && (Has(v.Ids,hardware)||Has(v.Compatible,hardware)));
        }
        public static Hardware Match(List<Hardware> rows,DriverSource source)
        {
            string category=String.Equals(source.Category,"Sound",StringComparison.OrdinalIgnoreCase)?"MEDIA":source.Category;
            return rows.SingleOrDefault(h=>h.Eligible && String.Equals(h.Category,category,StringComparison.OrdinalIgnoreCase)
                && Direct(rows,h,source.HardwareId));
        }
        public static Hardware Unique(string instance,string hardware)
        {
            var rows=Read();
            var h=rows.SingleOrDefault(v=>v.Instance==instance);
            Check.Require(h!=null && Direct(rows,h,hardware),"Dispositivo assente o corrispondenza ambigua.");
            return h;
        }
        public void CheckNetwork()
        {
            if(!String.Equals(Category,"net",StringComparison.OrdinalIgnoreCase))return;
            int match=0;
            Query("SELECT PNPDeviceID, PhysicalAdapter, NetConnectionStatus FROM Win32_NetworkAdapter",row=>{
                if(!String.Equals(row["PNPDeviceID"] as string,Instance,StringComparison.OrdinalIgnoreCase))return;
                var status=row["NetConnectionStatus"];
                if(true.Equals(row["PhysicalAdapter"]) && status!=null && (Convert.ToInt32(status)==0||Convert.ToInt32(status)==7))match++;
                else throw new Refusal("Intervento non consentito su una scheda connessa, virtuale o in uso.");
            });
            Check.Require(match==1,"Scheda non identificabile con certezza.");
        }

        public string InstalledHash()
        {
            string path=DriverBinding.InstalledInf(Instance);
            Check.Require(String.Equals(Path.GetFileName(path),Inf,StringComparison.OrdinalIgnoreCase),"Il driver è cambiato durante il controllo.");
            string hash=Packages.Hash(path);
            Check.Require(hash==Packages.Hash(DriverBinding.StoreInf(Inf)),"L’INF pubblicato non corrisponde all’archivio.");
            return hash;
        }
    }
}
