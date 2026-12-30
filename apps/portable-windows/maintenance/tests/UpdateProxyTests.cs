using System;
using System.Net;

namespace KernAid.Maintenance
{
    // Test only the closed profile and the transitions. Never read or
    // alter the networking configuration of the machine running this suite.
    internal static class UpdateProxyTests
    {
        static void Assert(bool ok)
        {
            if(!ok)throw new InvalidOperationException("Profilo WinHTTP o ripristino non valido.");
        }
        static void Reject(Action operation)
        {
            try {operation();}
            catch(Refusal){return;}
            throw new InvalidOperationException("Profilo WinHTTP ambiguo ammesso.");
        }

        internal static void Run()
        {
            string host=new String('a',64),second=new String('b',64);
            const string address="127.0.0.1:49149";
            foreach(int hr in new[]{0,1,2,-1,unchecked((int)0x80070005)}) {
                Assert(UpdateProxy.NoCloudJoin(hr,IntPtr.Zero)==(hr==0 || hr==1));
                Assert(!UpdateProxy.NoCloudJoin(hr,new IntPtr(1)));
            }
            string direct=UpdateProxy.Describe(host,1,null,null),stale=UpdateProxy.Describe(host,3,address,"");
            string other=UpdateProxy.Describe(second,1,null,null);
            string program=UpdateProxy.Describe(host,3,"127.0.0.1:8888",null);
            Assert(direct==UpdateProxy.Describe(host,1,"","") && stale==UpdateProxy.Describe(host,3,address,null));
            Assert(!UpdateProxy.Broken(direct) && UpdateProxy.Broken(stale) && direct==UpdateProxy.Fixed(stale));
            Assert(UpdateProxy.Allowed(stale,direct) && UpdateProxy.Allowed(direct,stale));
            Assert(!UpdateProxy.Allowed(stale,other) && !UpdateProxy.Allowed(other,stale) &&
                !UpdateProxy.Allowed(direct,direct) && !UpdateProxy.Allowed(stale,program) &&
                !UpdateProxy.Allowed(stale,stale) && !UpdateProxy.Allowed(null,program));
            Reject(()=>UpdateProxy.Fixed(direct));
            Reject(()=>UpdateProxy.Describe(second,1,address,null));
            Reject(()=>UpdateProxy.Describe(host,3,address,"<local>"));
            Reject(()=>UpdateProxy.Describe(host,3,address," "));
            Reject(()=>UpdateProxy.Describe(host,0,null,null));
            Reject(()=>UpdateProxy.Describe(host,4,null,null));
            Reject(()=>UpdateProxy.Describe(new string('0',64),3,address,null));
            foreach(var bad in new[]{null,"","DIRECT","127.0.0.1:0","127.0.0.1:1023","127.0.0.1:65536",
                "127.0.0.1:049149","127.0.0.1:+1080","127.0.0.1: 1080","127.0.0.1:01024",
                "127.0.0.1:1080\n","127.0.0.1:1080|DIRECT","127.0.0.1:1080/","127.0.0.1:1080;",
                "10.0.0.1:49149","[::1]:49149","localhost:49149","127.0.0.2:49149","http://"+address,
                "https="+address,"http="+address+";https="+address,"0.0.0.0:8080","127.0.0.1:１０８０"}) {
                Reject(()=>UpdateProxy.Describe(host,3,bad,null));
                Assert(!UpdateProxy.Broken("WU1|"+host+"|"+bad));
            }
            foreach(var bad in new[]{null,"",stale+" ",stale+"\n",stale+"|",stale.Replace("WU1","WU2"),
                stale.ToUpperInvariant(),stale.Replace(host,host+"0"),stale.Replace(host,new string('0',64))}) {
                Assert(!UpdateProxy.Broken(bad) && !UpdateProxy.Allowed(bad,direct) && !UpdateProxy.Allowed(direct,bad));
                Reject(()=>UpdateProxy.Fixed(bad));
            }
            int port;
            Assert(UpdateProxy.Port("127.0.0.1:1024",out port) && port==1024 &&
                UpdateProxy.Port("127.0.0.1:65535",out port) && port==65535);
            Assert(UpdateProxy.Quiet(49149,new IPEndPoint[0]) &&
                UpdateProxy.Quiet(49149,new[]{new IPEndPoint(IPAddress.Any,49150)}));
            foreach(var ip in new[]{IPAddress.Any,IPAddress.IPv6Any,IPAddress.Loopback,IPAddress.IPv6Loopback})
                Assert(!UpdateProxy.Quiet(49149,new[]{new IPEndPoint(ip,49149)}));
            Assert(!UpdateProxy.Quiet(49149,null) && !UpdateProxy.Quiet(49149,new IPEndPoint[]{null}));
            Assert(UpdateProxy.Standalone(2,false,0) && !UpdateProxy.Standalone(2,true,0) &&
                !UpdateProxy.Standalone(2,false,1) && !UpdateProxy.Standalone(3,false,0) &&
                !UpdateProxy.Standalone(0,false,0) && !UpdateProxy.Standalone(1,false,0));
#if KERNAID_LINK_LAB
            Assert(UpdateProxy.CanInject(direct) && !UpdateProxy.CanInject(stale) && UpdateProxy.Fault(direct)==stale);
            Reject(()=>UpdateProxy.Fault(stale));
#endif
            Console.WriteLine("PASS bounded WinHTTP defaults, unmanaged identity, listener and restore guards (isolated)");
        }
    }
}
