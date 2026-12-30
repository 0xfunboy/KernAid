using System;
using System.IO;
using System.Reflection;
using System.Text;
using System.Threading;

namespace KernAid.Lab
{
    // Exercise the real worker loop. Only the two session-control verbs are
    // supplied. Neither the publisher nor a test execution path is entered.
    internal static class WorkerTests
    {
        delegate void WorkerLoop(Stream pipe,Action<string> progress,CancellationToken cancel);
        static readonly WorkerLoop Worker=(WorkerLoop)Delegate.CreateDelegate(typeof(WorkerLoop),
            typeof(GuestController).GetMethod("Worker",BindingFlags.Static|BindingFlags.NonPublic));

        static void Check(bool ok,string reason)
        {
            if(!ok)throw new InvalidOperationException(reason);
        }

        // A request isn't available until the entire previous reply has
        // been written and flushed. Each read yields at most one byte.
        sealed class Duplex : Stream
        {
            readonly string[] requests,replies;
            readonly int[] expectedNotices;
            readonly StringBuilder output=new StringBuilder();
            int step,offset,notices;
            internal Duplex(string[] requests,string[] replies,int[] expectedNotices)
            {
                this.requests=requests;
                this.replies=replies;
                this.expectedNotices=expectedNotices;
            }
            internal void Notice(string text)
            {
                Check(!String.IsNullOrEmpty(text),"Empty progress message");
                notices++;
            }
            internal void Verify(int expectedSteps,int expectedCount)
            {
                Check(step==expectedSteps && notices==expectedCount && output.Length==0,"Incomplete exchange");
            }
            public override int ReadByte()
            {
                Check(step<requests.Length,"Worker continued after shutdown");
                Check(offset<requests[step].Length,"Worker read before flushing its reply");
                return requests[step][offset++];
            }
            public override int Read(byte[] data,int index,int count)
            {
                if(count==0)return 0;
                data[index]=(byte)ReadByte();
                return 1;
            }
            public override void Write(byte[] data,int index,int count)
            {
                Check(step<replies.Length && offset==requests[step].Length,"Unsolicited or premature reply");
                output.Append(Encoding.ASCII.GetString(data,index,count));
            }
            public override void Flush()
            {
                Check(step<replies.Length && output.ToString()==replies[step]+"\n","Reply mismatch at step "+step);
                Check(notices==expectedNotices[step],"Unexpected state transition at step "+step);
                output.Clear();
                offset=0;
                step++;
            }
            public override bool CanRead {get{return true;}}
            public override bool CanWrite {get{return true;}}
            public override bool CanSeek {get{return false;}}
            public override long Length {get{throw new NotSupportedException();}}
            public override long Position {get{throw new NotSupportedException();}set{throw new NotSupportedException();}}
            public override long Seek(long offset,SeekOrigin origin){throw new NotSupportedException();}
            public override void SetLength(long value){throw new NotSupportedException();}
        }

        static readonly string Zero=new string('0',64);
        static string Frame(char nonce,string verb)
        {
            return "v1|"+new string(nonce,32)+"|"+verb+"|"+Zero+"\n";
        }

        static void Session(string release)
        {
            string a=Frame('a',"probe"), b=Frame('b',"probe"), stop=Frame('c',"stop");
            string readyA="v1|"+new string('a',32)+"|READY|0|-";
            string readyB="v1|"+new string('b',32)+"|READY|0|-";
            string stopped="v1|"+new string('c',32)+"|STOPPED|0|-";
            // The held request can be polled. A stale nonce and a stop using
            // an already-held probe nonce cannot change the active session.
            using(var pipe=new Duplex(
                new[]{"-\n",a,a,"-\n",b,a,Frame('b',"stop"),b,stop,stop,release},
                new[]{"-",readyA,readyA,"-",readyB,"-","-",readyB,stopped,stopped,"close"},
                new[]{0,1,1,1,2,2,2,2,3,3,3})) {
                Worker(pipe,pipe.Notice,CancellationToken.None);
                pipe.Verify(11,3);
            }
        }

        static void Reject(string malformed)
        {
            using(var pipe=new Duplex(new[]{Frame('d',"probe"),malformed},
                new[]{"v1|"+new string('d',32)+"|READY|0|-"},new[]{1})) {
                try { Worker(pipe,pipe.Notice,CancellationToken.None); }
                catch(InvalidDataException) { pipe.Verify(1,1);return; }
                throw new Exception("Worker accepted malformed input");
            }
        }

        public static int Main()
        {
            Session("-\n");
            Session(Frame('e',"probe"));
            Reject(Frame('f',"unknown"));
            Reject(Frame('f',"probe").Replace(Zero,new string('A',64)));
            Reject(Frame('f',"stop").Replace("\n","|unexpected\n"));
            Reject("\n");
            Reject("v1|\0\n");
            Reject(new string('x',361)+"\n");
            using(var empty=new Duplex(new string[0],new string[0],new int[0])) {
                Worker(empty,empty.Notice,new CancellationToken(true));
                empty.Verify(0,0);
            }
            Console.WriteLine("PASS guest worker duplex probe, polling, stale nonce, idle, stop, shutdown, cancellation and malformed frames");
            return 0;
        }
    }
}
