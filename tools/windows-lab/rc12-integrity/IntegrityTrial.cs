// Compiled only by the restricted Hyper-V qualification controller.
// Neither the portable GUI nor the elevated retail broker contain this entry point.
#if KERNAID_INTEGRITY_TRIAL
using System;
using System.IO;
using System.Linq;
using System.Management;
using System.Net.NetworkInformation;
using System.Security.Principal;
using System.Web.Script.Serialization;
using Microsoft.Win32;

namespace KernAid.Maintenance
{
    public static class IntegrityTrial
    {
        internal static void Guest()
        {
            const string id="06946421-77db-4b33-9942-639e7ffd9aeb";
            const string wrong="WrongGuest";
            const string parameters=@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters";
            const string windows=@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion";
            Check.Require(Environment.Is64BitProcess && Environment.MachineName=="KERNAID-RC10" &&
                Environment.UserName.Equals("AiAgent",StringComparison.OrdinalIgnoreCase) &&
                Environment.SystemDirectory.Equals(@"C:\Windows\System32",StringComparison.OrdinalIgnoreCase) &&
                new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator) &&
                Object.Equals(Registry.GetValue(parameters,"VirtualMachineName",null),"KernAid-LAB") &&
                Object.Equals(Registry.GetValue(windows,"CurrentBuildNumber",null),"26300") &&
                Object.Equals(Registry.GetValue(windows,"EditionID",null),"EnterpriseEval"),wrong);
            using(var query=new ManagementObjectSearcher("SELECT UUID FROM Win32_ComputerSystemProduct"))
            using(var rows=query.Get()){
                int n=0;
                foreach(ManagementObject row in rows)using(row)Check.Require(++n==1 &&
                    id.Equals(row["UUID"] as string,StringComparison.OrdinalIgnoreCase),wrong);
                Check.Require(n==1,wrong);
            }
            var adapters=NetworkInterface.GetAllNetworkInterfaces().Where(n=>n.NetworkInterfaceType!=NetworkInterfaceType.Loopback).ToArray();
            Check.Require(adapters.Length==1 && adapters[0].NetworkInterfaceType==NetworkInterfaceType.Ethernet &&
                adapters[0].GetPhysicalAddress().ToString()=="00155DB27703" &&
                (adapters[0].OperationalStatus==OperationalStatus.Down || adapters[0].OperationalStatus==OperationalStatus.LowerLayerDown),
                "GuestNetworkNotIsolated");
        }
        internal static string Encode(object result){return new JavaScriptSerializer().Serialize(result);}
#if KERNAID_INTEGRITY_LAB
        public static string Service(string packet,string signature){return IntegrityAuthority.Execute(packet,signature);}
#endif
        public static string Diagnose(string action,string caseId)
        {
            Guest();
            Guid id;
            Check.Require(Guid.TryParseExact(caseId,"N",out id) && id!=Guid.Empty && (action=="VerifyOnly" || action=="ScanHealth"),"Request");
            using(var operation=Store.Lock()){
                var probe=action=="VerifyOnly"?IntegrityCheck.Probe.ProtectedFiles:IntegrityCheck.Probe.ComponentStore;
                var result=IntegrityCheck.Run(probe);
                Guest();
                return Encode(new {Action=action,CaseId=caseId,State=result.State.ToString(),Exit=result.Exit,
                    ElapsedMs=result.ElapsedMs,OutputSha256=result.Digest,RepairRequested=false,
                    Healthy=result.State==IntegrityCheck.Finding.Healthy});
            }
        }
    }
}
#endif
