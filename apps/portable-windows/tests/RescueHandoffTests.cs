using System;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;

namespace KernAid.Portable
{
    // Exercise the real private parser without adding a production entry
    // point for arbitrary paths. Every input is synthetic and stays in RAM.
    internal static class RescueHandoffTests
    {
        const BindingFlags Private=BindingFlags.Static|BindingFlags.NonPublic;
        static readonly Type Reader=typeof(RescueHandoff);
        static readonly MethodInfo Describe=Reader.GetMethod("Describe",Private);
        static readonly object[] Stores=(object[])Reader.GetField("Stores",Private).GetValue(null);
        static int checks;

        static string Hash(byte[] bytes)
        {
            using(var h=SHA256.Create())return BitConverter.ToString(h.ComputeHash(bytes)).Replace("-","").ToLowerInvariant();
        }

        static void Check(bool valid)
        {
            if(!valid)throw new InvalidOperationException("Unexpected Rescue handoff result at "+checks);
            checks++;
        }

        static string Read(int index,string plan,string history,byte[] before,bool reject=false)
        {
            using(var stream=new MemoryStream(before,false)) {
                try {
                    var result=(string)Describe.Invoke(null,new object[]{Stores[index],
                        Encoding.ASCII.GetBytes(plan),Encoding.ASCII.GetBytes(history),stream});
                    Check(!reject);
                    return result;
                } catch(TargetInvocationException ex) {
                    if(!reject || !(ex.InnerException is InvalidDataException))throw;
                    checks++;
                    return "";
                }
            }
        }

        internal static void Run()
        {
            checks=0;
            byte[] before=new byte[12288];
            Encoding.ASCII.GetBytes("regf").CopyTo(before,0);
            before[4400]=4;
            byte[] after=(byte[])before.Clone();
            after[4400]=2;
            string sha=Hash(before),changed=Hash(after);
            string logs="log1="+Hash(Encoding.ASCII.GetBytes("log1"))+"\nlog2="+Hash(Encoding.ASCII.GetBytes("log2"))+"\n";
            var headers=new[]{"link","link","service","service","hosts.wu"};
            var tails=new[]{"operation=ethernet\nedits=1\n"+logs,"operation=proxy\nedits=7\n"+logs,
                "service=Spooler\nstart_offset=4400\n","service=WSearch\nstart_offset=4400\n"+logs,"lines=2\n"};
            // Independent SHA-256 prefixes of the exact LF-terminated bytes.
            var ids=new[]{"E2A2AA0A7C1E","780856A34077","14CB530E3E70","5CB7746C12AD","B689DB8CDD03"};
            Check(Stores.Length==ids.Length);
            for(int i=0;i<ids.Length;i++) {
                string plan="KernAid.windows."+headers[i]+".v1\nfile="+new string('f',64)+":83:211\nbytes=12288\nbefore="+
                    sha+"\nafter="+changed+"\n"+tails[i];
                string code="KA-"+ids[i];
                string record=Read(i,plan,"AV",before);
                Check(record.Contains(code) && record.Contains("verificata") && !record.Contains(sha) && !record.Contains(changed));
                Check(Read(i,plan,"AVUR",before).Contains("Annullamento"));
                Check(Read(i,plan,"AVURA",before).Contains("interrotta"));
                Check(Read(i,plan,"AVU",before).Contains("interrotta"));
                Check(Read(i,plan,"AR",before).Contains("Annullamento"));
                Check(Read(i,plan,"AVURAV",before)==record);
                foreach(string invalid in new[]{"","AA","AVR","AVVU","AVURL","VV","AVU\n","AVUARR",new string('A',257)})
                    Read(i,plan,invalid,before,true);
                Read(i,plan,"AV",after,true);
                foreach(string invalid in new[]{plan+"extra\n",plan.Replace("v1","v2"),plan.Replace("bytes=12288","bytes=1"),
                    plan.Replace(tails[i],tails[(i+1)%tails.Length]),plan.Replace("\n","\r\n"),plan.Replace(sha,changed),
                    plan.TrimEnd('\n'),new string('a',1025)})Read(i,invalid,"AV",before,true);
                Read((i+1)%ids.Length,plan,"AV",before,true);
            }
            Console.WriteLine("PASS Rescue handoff in RAM, five schemas, references, redaction, undo and rejection · "+checks);
        }
    }
}
