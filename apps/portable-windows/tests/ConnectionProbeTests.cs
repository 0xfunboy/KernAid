using System;
using System.Net;

namespace KernAid.Portable
{
    internal static class ConnectionProbeTests
    {
        static void Assert(bool ok)
        {
            if(!ok)throw new InvalidOperationException("Profilo PnP o WinHTTP inatteso.");
        }
        internal static void Run()
        {
            const string synthetic=@"VMBUS\KERN_TEST_NIC";
            var devices=new ConnectionProbe.Inventory();
            devices.Add(@"ROOT\KDNIC","kdnic",true,0u);
            devices.Add(@"VMBUS\OTHER","other",true,22u);
            devices.Add(@"PCI\OFFLINE_DEVICE","ethernet",false,22u);
            Assert(devices.Found=="0" && devices.Disabled=="nd");
            devices.Add(synthetic,"netvsc",true,22u);
            Assert(devices.Found=="1" && devices.Disabled=="1");
            var stale=ConnectionProbe.Describe(devices,"1");
            Assert(stale.Id=="connectivity" && stale.Status=="warning" &&
                stale.SafeFacts=="nic_disabled=1 nic_found=1 proxy_stale=1" &&
                !(stale.Summary+stale.Details+stale.SafeFacts).Contains("KERN_TEST_NIC"));
            devices.Add(@"PCI\SECOND","Ethernet",true,0u);
            Assert(devices.Found=="nd" && devices.Disabled=="nd");
            devices=new ConnectionProbe.Inventory();
            devices.Add(@"PCI\ONLY","Ethernet",true,0u);
            Assert(ConnectionProbe.Describe(devices,"0").SafeFacts=="nic_disabled=0 nic_found=1 proxy_stale=0");
            devices.Invalidate();
            Assert(ConnectionProbe.Describe(devices,"unknown").Status=="unknown");
            Assert(ConnectionProbe.Describe(devices,"1").Status=="warning");
            foreach(object code in new object[]{null,"22",22,31u,1u}) {
                devices=new ConnectionProbe.Inventory();
                devices.Add(synthetic,"NETVSC",true,code);
                Assert(devices.Found=="1" && devices.Disabled=="nd");
            }
            devices=new ConnectionProbe.Inventory();
            devices.Add(synthetic,"netvsc",null,22u);
            Assert(devices.Found=="nd" && devices.Disabled=="nd");
            foreach(string proxy in new[]{null,"","127.0.0.1:1023","127.0.0.1:65536","127.0.0.1:49149\n",
                "127.0.0.1:01024","127.0.0.2:3128","10.0.0.1:3128","http=127.0.0.1:49149","127.0.0.1:1234;"})
                Assert(ConnectionProbe.LocalEndpoint(3,proxy,null)==-1);
            const int port=49149;
            const string loop="127.0.0.1:49149";
            Assert(ConnectionProbe.LocalEndpoint(3,loop,null)==port &&
                ConnectionProbe.LocalEndpoint(3,loop,"<local>")==-1 &&
                ConnectionProbe.LocalEndpoint(1,null,null)==0 &&
                ConnectionProbe.LocalEndpoint(1,loop,null)==-1);
            var quiet=new IPEndPoint[0];
            var heard=new[]{new IPEndPoint(IPAddress.Any,port)};
            Assert(ConnectionProbe.ProxyObservation(port,port,quiet,quiet)=="1" &&
                ConnectionProbe.ProxyObservation(port,port,heard,heard)=="0" &&
                ConnectionProbe.ProxyObservation(port,port,heard,quiet)=="nd" &&
                ConnectionProbe.ProxyObservation(port,port,quiet,heard)=="nd" &&
                ConnectionProbe.ProxyObservation(port,port,null,quiet)=="nd" &&
                ConnectionProbe.ProxyObservation(port,port+1,quiet,quiet)=="nd" &&
                ConnectionProbe.ProxyObservation(0,0,null,null)=="0");
            Console.WriteLine("PASS bounded PnP network candidate, WinHTTP static localhost checks, ambiguity and redaction (isolated)");
        }
    }
}
