using System;
using System.IO;
using System.Text;
namespace KernAid.Lab
{
    internal static class ProtocolTests
    {
        static void Check(bool b){if(!b)throw new Exception("Invalid lab protocol decision");}
        public static int Main()
        {
            string zero=new string('0',64),pin=new string('A',64);
            string start="v1|"+Guid.NewGuid().ToString("N")+"|probe|"+zero;
            string suite="v1|"+Guid.NewGuid().ToString("N")+"|suite|"+pin;
            string net="v1|"+Guid.NewGuid().ToString("N")+"|network|"+pin;
            string stop="v1|"+Guid.NewGuid().ToString("N")+"|stop|"+zero;
            var instance=new Session();
            Check(!instance.Take(net) && instance.Take(start) && !instance.Take(start) && !instance.Take(net));
            Check(!instance.Take(start.Replace("probe","suite")) && !instance.Take(suite.Replace("suite","shell")));
            Check(instance.Take(suite) && !instance.Take(suite) && instance.Take(stop));
            Check(!Protocol.ValidJob(net+"\r\n") && !Protocol.ValidJob(net.Replace(pin,pin.ToLowerInvariant())));
            string ready=Protocol.Reply(start,"READY",0,"-");
            string wait=Protocol.Reply(net,"WAIT_NET",0,"1,0,0,1,110");
            string done=Protocol.Reply(net,"DONE",0,"0,1,4,1,1,1,0");
            Check(!Protocol.ValidReply(net,ready) && !Protocol.ValidReply(net,wait.Replace("110","100")));
            Check(!Protocol.ValidReply(net,done.Replace(",1,1,1,0",",1,0,1,0")));
            Check(!Protocol.ValidReply(net,done.Replace("DONE","UNKNOWN")) && !Protocol.ValidReply(net,done+"\n"));
            Check(!Protocol.ValidReply(suite,done) && !Protocol.ValidReply(suite,done.Replace("0,1,4","secret")));
            Check(Protocol.Reply(suite,"DONE",0,"0,0,0,0,0,0,0,0,95,11,5,91,3750,3760,12,60,1,79,0,1").Length<300);
            Check(Protocol.Reply(suite,"FAILED",906,"-").EndsWith("906|-"));
            using(var pipe=new MemoryStream()) {
                Protocol.Send(pipe,ready);Protocol.Send(pipe,wait);pipe.Position=0;
                Check(Protocol.Receive(pipe)==ready && Protocol.Receive(pipe)==wait);
            }
            foreach(string bad in new[]{"","\n","value","xx\r\n",new string('a',400)+"\n"}) {
                bool blocked=false;
                try {using(var pipe=new MemoryStream(Encoding.ASCII.GetBytes(bad)))Protocol.Receive(pipe);}
                catch(InvalidDataException){blocked=true;}
                Check(blocked);
            }
            Console.WriteLine("PASS lab session handshake, typed data, old replies, malformed pipes and duplicate jobs");
            return 0;
        }
    }
}
