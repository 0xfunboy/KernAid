using System;
using System.Reflection;

namespace KernAid.Maintenance
{
    // Keep these probes entirely in memory. In particular, never call a
    // live reader, the Windows device APIs, Store.Host or Journal.Prepare.
    internal static class LinkOperationTests
    {
        static readonly string Host=Check.Join("synthetic host");
        static readonly string Device=Check.Join("synthetic NIC");
        static readonly string OtherHost=Check.Join("other synthetic host");
        static readonly string OtherDevice=Check.Join("other synthetic NIC");

        static void Assert(bool condition,string why)
        {
            if(!condition)throw new InvalidOperationException("Piano di connessione · "+why);
        }
        static void Reject(Action action)
        {
            try {action();}
            catch(Refusal){return;}
            throw new InvalidOperationException("Piano di connessione incoerente ammesso.");
        }

        static Plan Example(string kind)
        {
            var nic=kind==Plan.Link;
            string original=nic ? "NIC1|"+Host+"|"+Device+"|22" : UpdateProxy.Describe(Host,3,"127.0.0.1:49149",null);
            string target=nic ? "NIC1|"+Host+"|"+Device+"|0" : UpdateProxy.Describe(Host,1,null,null);
            return new Plan {
                Kind=kind,Id=Guid.NewGuid().ToString("N"),Host=Host,Created=DateTime.UtcNow.Ticks,
                Target=nic?"Ethernet":"WinHTTP",Origin=nic?"Windows Plug and Play":"Windows HTTP Services",
                Title="Piano sintetico",Before=original,Desired=target,
                Config=Check.Join(kind,Host,original,target),BackupTree=Check.Join(original,"generation A"),
                Evidence="Rilevamento sintetico",Preconditions="Profilo sintetico",Risk="Nessun servizio reale",
                Validation="Confronto sintetico",Backup="Immagine fittizia",Rollback="Ripristino fittizio"
            };
        }

        static void Tamper(string kind,Action<Plan> alter,bool updateDigest)
        {
            var p=Example(kind);
            p.Validate();
            string approved=p.Digest();
            alter(p);
            if(updateDigest)p.Config=Check.Join(p.Kind,p.Host,p.Before,p.Desired);
            Assert(approved!=p.Digest(),"variazione non rilevata");
            Reject(()=>p.Validate());
        }

        // Inspect the same private ownership predicate used by Apply, Undo
        // and Reconcile against a synthetic head. Never write this head out.
        static Journal Memory(Plan plan,string stage,string token)
        {
            const BindingFlags flags=BindingFlags.Instance|BindingFlags.NonPublic;
            var constructor=typeof(Journal).GetConstructor(flags,null,new[]{typeof(string),typeof(Plan)},null);
            Assert(constructor!=null,"costruttore registro");
            var result=(Journal)constructor.Invoke(new object[]{null,plan});
            typeof(Journal).GetProperty("Last").SetValue(result,stage,null);
            typeof(Journal).GetProperty("Token").SetValue(result,token,null);
            return result;
        }
        static bool Owns(Journal j,Position position,string token)
        {
            var method=typeof(Engine).GetMethod("Owned",BindingFlags.Static|BindingFlags.NonPublic);
            Assert(method!=null,"criterio di attribuzione");
            return (bool)method.Invoke(null,new object[]{j,new Observation(position,token,true)});
        }
        static void Ownership(Plan p)
        {
            string witness=Check.Join(p.Desired,"generation B","boot A");
            string later=Check.Join(p.Desired,"generation C","boot A");
            string reboot=Check.Join(p.Desired,"generation B","boot B");
            var pending=Memory(p,Stage.Pending,"");
            Assert(!Owns(pending,Position.Candidate,witness) && !Owns(pending,Position.Candidate,p.Desired) &&
                !Owns(pending,Position.Candidate,""),"una modifica interrotta non assegna il controllo");
            var verified=Memory(p,Stage.Verified,witness);
            Assert(Operations.From(verified) is LinkOperation,"gestore di rete");
            Assert(Owns(verified,Position.Candidate,witness),"prova assente");
            Assert(!Owns(verified,Position.Candidate,later) && !Owns(verified,Position.Candidate,reboot) &&
                !Owns(verified,Position.Candidate,p.Desired) && !Owns(verified,Position.Other,witness) &&
                !Owns(verified,Position.Original,witness),"stato estraneo attribuito");
            var conflict=Memory(p,Stage.Conflict,"");
            Assert(!Owns(conflict,Position.Candidate,witness) && !conflict.CanArchiveResume,
                "riattribuzione dopo la revoca");
            var approval=new Approval(verified,true);
            approval.Consume(verified,true);
            Reject(()=>approval.Consume(verified,true));
            var wrongWay=new Approval(verified,false);
            Reject(()=>wrongWay.Consume(verified,true));
            var stale=new Approval(verified,true);
            p.BackupTree=Check.Join(p.Before,"generation changed");
            Reject(()=>stale.Consume(verified,true));
        }
        internal static void Run()
        {
            var nic=Example(Plan.Link);
            var proxyPlan=Example(Plan.Proxy);
            ConsoleWindow.VerifyScope(ConsoleWindow.View.Ethernet,nic);
            ConsoleWindow.VerifyScope(ConsoleWindow.View.UpdateProxy,proxyPlan);
            Reject(()=>ConsoleWindow.VerifyScope(ConsoleWindow.View.UpdateProxy,nic));
            Reject(()=>ConsoleWindow.VerifyScope(ConsoleWindow.View.Ethernet,proxyPlan));
            Reject(()=>ConsoleWindow.VerifyScope(ConsoleWindow.View.ResumeSearch,proxyPlan));
            Assert(LinkOperation.IsDown(nic.Before) && !LinkOperation.IsEnabled(nic.Before) &&
                LinkOperation.IsEnabled(nic.Desired) && !LinkOperation.IsDown(nic.Desired) &&
                LinkOperation.Other(nic.Before)==nic.Desired && LinkOperation.Other(nic.Desired)==nic.Before,
                "transizione per codice 22");
            foreach(var bad in new[]{null,"",nic.Before+"\n",nic.Before+"|0",nic.Before.Replace("NIC1","NIC2"),
                nic.Before.Replace("|22","|31"),nic.Before.Replace("|22","|022"),nic.Before.Replace("|22","|"),
                nic.Before.Replace(Device,"a"),nic.Before.Replace(Host,"?"),Example(Plan.Proxy).Before})
                Reject(()=>LinkOperation.Other(bad));
            Tamper(Plan.Link,p=>p.Desired=p.Desired.Replace(Device,OtherDevice),true);
            Tamper(Plan.Link,p=>p.Before=p.Before.Replace("|22","|31"),true);
            Tamper(Plan.Proxy,p=>p.Desired=UpdateProxy.Describe(Host,3,"127.0.0.1:3128",null),true);
            Tamper(Plan.Proxy,p=>p.Before=p.Before.Replace("127.0.0.1","192.0.2.1"),true);
            foreach(var kind in new[]{Plan.Link,Plan.Proxy}) {
                var sample=Example(kind);
                sample.Validate();
                Assert(sample.IsConnection && !sample.IsExplicitResume(),"categoria impropria");
                Tamper(kind,p=>p.Target=kind==Plan.Proxy?"Ethernet":"WinHTTP",true);
                Tamper(kind,p=>p.Host=OtherHost,true);
                Tamper(kind,p=>p.Desired=p.Desired.Replace(Host,OtherHost),true);
                Tamper(kind,p=>p.Config=Check.Join("other"),false);
                Tamper(kind,p=>p.Desired=p.Before,true);
                Tamper(kind,p=>{string original=p.Before;p.Before=p.Desired;p.Desired=original;},true);
                Tamper(kind,p=>p.BackupTree="",false);
                Tamper(kind,p=>p.Before+="\r\n",true);
                Ownership(sample);
            }
            Console.WriteLine("PASS Ethernet and WinHTTP exact plans, changed target, expired ownership and tokenless recovery (isolated)");
        }
    }
}
