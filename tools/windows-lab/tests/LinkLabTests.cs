#if KERNAID_LINK_LAB
using System;

namespace KernAid.Maintenance
{
    // /main:KernAid.Maintenance.LinkLabTests. Synthetic in-memory records
    // only. Never invoke the DVD entry point or inspect a real connection.
    internal static class LinkLabTests
    {
        static readonly string Host=Check.Join("synthetic host");
        static readonly string Nic="NIC1|"+Host+"|"+Check.Join("device")+"|0";
        static readonly string Proxy=UpdateProxy.Describe(Host,1,null,null);
        static readonly string Nt=Check.Join("nic generation"),Pt=Check.Join("proxy generation");
        static readonly string A=Check.Join("ethernet event"),B=Check.Join("proxy event");
        static readonly string[] Both={Stage.Restored,Stage.Restored};
        static int count;

        static Plan Change(bool nic)
        {
            string kind=nic?Plan.Link:Plan.Proxy;
            string before=nic?LinkOperation.Other(Nic):UpdateProxy.Fault(Proxy);
            string after=nic?Nic:Proxy;
            var p=new Plan {Id=Guid.NewGuid().ToString("N"),Host=Host,Kind=kind,
                Target=nic?"Ethernet":"WinHTTP",Before=before,Desired=after,
                Config=Check.Join(kind,Host,before,after),BackupTree=nic?Nt:Pt,
                Title="test",Evidence="test",Risk="test",Backup="test",Validation="test",
                Rollback="test",Preconditions="test"};
            p.Validate();
            return p;
        }
        static void Expect(bool value)
        {
            if(!value)throw new Exception("Unexpected result in test "+(count+1));
            count++;
        }
        static void Refuses(Action f)
        {
            try {f();} catch(Refusal){count++;return;}
            throw new Exception("Invalid proof accepted in test "+(count+1));
        }
        static IndexLab.LinkResult Result(Plan[] plans,string[] stages,params string[] heads)
        {
            return IndexLab.LinkOutcome(Nic,Proxy,Nt,Pt,plans,stages,heads);
        }
        static int Main()
        {
            var n=Change(true);
            var p=Change(false);
            var pair=new[]{n,p};
            Expect(Result(new Plan[0],new string[0])==IndexLab.LinkResult.BenchOnly);
            Expect(Result(pair,Both,A,B)==IndexLab.LinkResult.Complete);
            Expect(Result(new[]{p,n},Both,B,A)==IndexLab.LinkResult.Complete);
            Expect(Result(new[]{n},new[]{Stage.Restored},A)==IndexLab.LinkResult.Partial);
            Expect(Result(new[]{p},new[]{Stage.Restored},B)==IndexLab.LinkResult.Partial);
            Expect(Result(new[]{n,Change(true)},Both,A,B)==IndexLab.LinkResult.Partial);
            Expect(Result(new[]{p,Change(false)},Both,A,B)==IndexLab.LinkResult.Partial);
            Expect(Result(new[]{p,n,Change(true)},new[]{Stage.Restored,Stage.Restored,Stage.Cancelled},
                B,A,null)==IndexLab.LinkResult.Partial);
            Expect(Result(pair,Both,A,null)==IndexLab.LinkResult.Partial);
            Expect(Result(pair,Both,null,B)==IndexLab.LinkResult.Partial);
            Expect(Result(pair,Both,A,A)==IndexLab.LinkResult.Partial);
            foreach(var stage in new[]{Stage.Verified,Stage.Cancelled,Stage.Unchanged,Stage.Conflict,Stage.Restoring})
                Expect(Result(pair,new[]{Stage.Restored,stage},A,B)==IndexLab.LinkResult.Partial);
            Expect(IndexLab.LinkOutcome(Nic,Proxy,Pt,Nt,pair,Both,new[]{A,B})==IndexLab.LinkResult.Partial);
            Expect(IndexLab.LinkOutcome(Nic,Proxy,Nt,null,pair,Both,new[]{A,B})==IndexLab.LinkResult.Partial);
            var duplicate=Change(false);
            duplicate.Id=n.Id;
            Refuses(()=>Result(new[]{n,duplicate},Both,A,B));
            Refuses(()=>Result(pair,Both,A));
            string session=Check.Join("session");
            string witness=IndexLab.LinkWitness(session,n,A,Check.Join("verified generation"));
            string[] chain={Check.Join("pending"),A,Check.Join("restored")};
            Expect(IndexLab.CheckLinkWitness(session,n,witness,chain)==A);
            Refuses(()=>IndexLab.CheckLinkWitness(session,p,witness,chain));
            Refuses(()=>IndexLab.CheckLinkWitness("other session",n,witness,chain));
            Refuses(()=>IndexLab.CheckLinkWitness(session,n,witness,new[]{B}));
            Refuses(()=>IndexLab.CheckLinkWitness(session,n,witness,new[]{A,A}));
            Refuses(()=>IndexLab.CheckLinkWitness(session,n,witness+"x",chain));
            Refuses(()=>IndexLab.CheckLinkWitness(session,n,A,chain));
            n.Before="NIC1|"+Host+"|"+Check.Join("other device")+"|22";
            Refuses(()=>IndexLab.CheckLinkWitness(session,n,witness,chain));
            Expect(Result(pair,Both,A,B)==IndexLab.LinkResult.Partial);
            p.Before=UpdateProxy.Describe(Host,3,"127.0.0.1:49150",null);
            Expect(Result(new[]{Change(true),p},Both,A,B)==IndexLab.LinkResult.Partial);
            Console.WriteLine("PASS "+count+" isolated LinkLab cases");
            return 0;
        }
    }
}
#endif
