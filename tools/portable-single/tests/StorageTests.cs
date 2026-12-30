using System;
using System.IO;
using System.Reflection;
using System.Collections.Generic;

namespace KernAid.Single
{
    // Packaging fixtures only. No UI, child processes, real executable, mounted
    // media, account material, network or target application data.
    internal static class Bundle
    {
        public const string Digest="0000000000000000";
        public const long Bytes=1;
        public static readonly Dictionary<string,string> Files=new Dictionary<string,string>();
    }
    internal static class StorageTests
    {
        static readonly byte[] payload={54,23,156,3,111};
        const string Entry="Antivirus/Engine/test.bin";
        static string PathToPayload(Storage s)
        {
            return Path.Combine(s.Root,Entry.Replace('/','\\'));
        }
        static void Validate(Storage s,bool create)
        {
            var path=PathToPayload(s);
            s.Subdirectory(Path.GetDirectoryName(path),create);
            if(create)using(var data=new MemoryStream(payload))s.Write(path,data,payload.Length);
            s.Check(path,Bundle.Files[Entry],payload.Length);
        }
        static void Assert(bool passed)
        {
            if(!passed)throw new InvalidOperationException("Packaging fixture failed.");
        }
        static void CheckRoot(Storage s)
        {
            typeof(Launcher).GetMethod("CheckRoot",BindingFlags.Static|BindingFlags.NonPublic).Invoke(null,new object[]{s});
        }

        public static void Main()
        {
            string root=Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);
            Assert(root.StartsWith(@"D:\ailab\TestData\KernAid-0.2.0\Roadmap\KernAid-Signing\",StringComparison.Ordinal)
                && Path.GetFileName(root).StartsWith("StorageTest-",StringComparison.Ordinal)
                && (File.GetAttributes(root)&FileAttributes.ReparsePoint)==0);
            using(var data=new MemoryStream(payload))Bundle.Files.Add(Entry,Storage.Hash(data));
            string temporary=Path.Combine(root,"session");
            using(var s=new Storage(temporary,false,true)){
                Validate(s,true);
                bool locked=false;
                try{using(File.Open(PathToPayload(s),FileMode.Open,FileAccess.Write,FileShare.ReadWrite)){}}
                catch(IOException){locked=true;}
                Assert(locked);
            }
            Assert(!Directory.Exists(temporary));
            Console.WriteLine("PASS session ACL, retained handles, validated file and directory cleanup");

            string another=Path.Combine(root,"preserve");
            using(var s=new Storage(another,false,true)){
                Validate(s,true);
                File.WriteAllText(Path.Combine(s.Root,"customer.txt"),"unrelated");
            }
            Assert(File.ReadAllText(Path.Combine(another,"customer.txt"))=="unrelated");
            Assert(!Directory.Exists(Path.Combine(another,"Antivirus")));
            Console.WriteLine("PASS preserves unrelated session content, no recursive removal");

            string pending=Path.Combine(root,"stage");
            string ready=Path.Combine(root,".KernAid-"+Bundle.Digest);
            using(var s=new Storage(pending,true,true))Validate(s,true);
            Directory.Move(pending,ready);
            Assert((File.GetAttributes(ready)&FileAttributes.Hidden)!=0);
            using(var s=new Storage(ready,true,false)){
                Validate(s,false);
                File.WriteAllBytes(Path.Combine(ready,"KernAid.preferenze.v1"),new byte[8192]);
                CheckRoot(s);
                File.WriteAllText(Path.Combine(ready,"KernAid.exe.config"),"unexpected");
                bool rejected=false;
                try{CheckRoot(s);}catch(TargetInvocationException ex){rejected=ex.InnerException is InvalidDataException;}
                Assert(rejected);
            }
            Console.WriteLine("PASS cache publication, reuse, preferences, rejection of unexpected app config");
            string file=Path.Combine(ready,Entry.Replace('/','\\'));
            File.WriteAllBytes(file,new byte[payload.Length]);
            bool refused=false;
            try{using(var s=new Storage(ready,true,false))Validate(s,false);}
            catch(InvalidDataException){refused=true;}
            Assert(refused && File.ReadAllBytes(file)[0]==0);
            Console.WriteLine("PASS detects changed content of identical length without overwriting it");
        }
    }
}
