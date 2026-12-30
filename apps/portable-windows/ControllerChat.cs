// An explicitly opened, single-use, private lab session. The controller
// cannot supply an executable path or an operation to the app. An operator
// request goes through Prompt -> Submit -> Begin -> WorkOrder, as in the
// ordinary window. A disconnected session cannot fall back to the host.
#if KERNAID_INTEGRITY_PRIVATE
using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Controls;

namespace KernAid.Portable
{
    internal sealed class ControllerChat
    {
        const string Wim="45d0a6aa3901230affd7e931c00b6d2251e5541841ae0990b7c42fdfa14d301e";
        static readonly Encoding Utf8=new UTF8Encoding(false,true);
        internal readonly string Target,RequestHash,Request;
        ControllerChat(WorkOrder order,BenchPolicy.IntegritySubject scope)
        {
            Target=scope.ToString();
            Request=order.Question;
            RequestHash=Digest(Request);
        }
        static void Require(bool ok){if(!ok)throw new InvalidDataException();}
        static string Hash(byte[] bytes){return BitConverter.ToString(bytes).Replace("-","").ToLowerInvariant();}
        static string Digest(string value){using(var sha=SHA256.Create())return Hash(sha.ComputeHash(Utf8.GetBytes(value)));}
        static string FileDigest(string path){
            using(var file=File.OpenRead(path))
            using(var sha=SHA256.Create())return Hash(sha.ComputeHash(file));
        }
        static bool Hex(string value,int length)
        {
            return value.Length==length && value!=new string('0',length) && Regex.IsMatch(value,@"\A[0-9a-f]+\z");
        }
        internal static ControllerChat Capture(WorkOrder order,bool single,bool ask,bool onlineAllowed,bool provider)
        {
            Require(order!=null && single && !ask && (!provider || onlineAllowed));
            var scope=BenchPolicy.IntegrityScope(order);
            Require(scope!=BenchPolicy.IntegritySubject.Unspecified && scope==IntegrityAdvice.Scope(order.Question));
            return new ControllerChat(order,scope);
        }
        internal static string[] Verify(string frame,byte[] modulus)
        {
            Require(frame!=null && frame.Length<=4096);
            var pair=frame.Split('.');
            Require(pair.Length==2 && modulus.Length==384);
            var bytes=Convert.FromBase64String(pair[0]);
            var seal=Convert.FromBase64String(pair[1]);
            Require(seal.Length==384 && bytes.Length<=2048);
            using(var rsa=new RSACng()){
                rsa.ImportParameters(new RSAParameters{Modulus=modulus,Exponent=new byte[]{1,0,1}});
                Require(rsa.VerifyData(bytes,seal,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1));
            }
            return Utf8.GetString(bytes).Split('|');
        }
        static bool Fresh(string stamp,long now){
            long ticks;
            return Int64.TryParse(stamp,System.Globalization.NumberStyles.None,System.Globalization.CultureInfo.InvariantCulture,out ticks)
                && ticks>0 && ticks<=now+TimeSpan.FromSeconds(10).Ticks && now-ticks<=TimeSpan.FromSeconds(60).Ticks;
        }
        internal static void Open(string[] p,string challenge,string app,string broker,long now)
        {
            Require(p.Length==12 && p[0]=="KernAid.Integrity.Open.v2" && p[1]==challenge && Hex(challenge,32) &&
                Hex(p[2],32) && Hex(p[3],32) && Hex(p[4],64) && Hex(p[5],64) && Fresh(p[6],now) &&
                p[7]==app && p[8]==broker && Hex(app,64) && Hex(broker,64) &&
                (p[9]=="GemRouter" || p[9]=="Local") && (p[11]=="-" || Regex.IsMatch(p[11],@"\A[D-Z]\z")));
        }
        internal bool Review(string[] p,string[] open,long now)
        {
            bool files=Target=="ProtectedFiles";
            Require(p.Length==17 && p[0]=="KernAid.Integrity.Review.v2" &&
                p[1]==(files?"Scannow":"RestoreHealth") && p[2]==Target && p[3]==open[2] &&
                p[4]==open[3] && p[5]==open[4] && p[6]==open[5] && p[7]==open[11] &&
                (files?p[7]=="-":Regex.IsMatch(p[7],@"\A[D-Z]\z")) && p[8]==(files?"-":Wim) &&
                Fresh(p[9],now) && p[10]=="BootVerified+RecoveryVerified" && p[11]==RequestHash &&
                p[12]==open[1] && p[13]==open[7] && p[14]==open[8] && Hex(p[15],64) &&
                (p[16]=="Damaged" || p[16]=="Healthy" || p[16]=="Unrepairable"));
            return p[16]=="Damaged";
        }
        internal static string Receipt(string[] p,string[] open,bool authorized)
        {
            Require(p.Length==6 && p[0]=="KernAid.Integrity.Outcome.v2" && p[1]==open[1] && p[2]==open[2] &&
                Fresh(p[3],DateTime.UtcNow.Ticks) && (p[4]=="NoChange" || authorized));
            switch(p[4]){
                case "NoChange":return p[5]=="Healthy"?"Controllo concluso. Nessun danno rilevato.":"Windows non ha confermato un danno riparabile. Nessuna modifica.";
                case "AwaitingColdBoot":return "Controllo riuscito dopo la riparazione. Riavvia la VM e verifica la stessa pratica.";
                case "RestartRequired":return "Windows richiede un riavvio. La verifica della riparazione è ancora aperta.";
                case "RecoveryRequired":case "Interrupted":return "Verifica sospesa. Conserva lo stato e usa il recupero del checkpoint della pratica.";
                default:throw new InvalidDataException();
            }
        }
        static string[] Read(StreamReader input)
        {
            var frame=new StringBuilder();
            while(frame.Length<=4096){
                int c=input.Read();
                if(c=='\n')return Verify(frame.ToString().TrimEnd('\r'),Convert.FromBase64String(ControllerPin.Modulus));
                Require(c>=0 && c<128);
                frame.Append((char)c);
            }
            throw new InvalidDataException();
        }
        static int Session()
        {
            using(var input=new StreamReader(Console.OpenStandardInput(),Utf8,false))
            using(var output=new StreamWriter(Console.OpenStandardOutput(),Utf8){AutoFlush=true}){
                string nonce=Guid.NewGuid().ToString("N");
                output.WriteLine("Ready|"+nonce);
                var open=Read(input);
                string folder=AppDomain.CurrentDomain.BaseDirectory;
                Open(open,nonce,FileDigest(Path.Combine(folder,"KernAid.exe")),
                    FileDigest(Path.Combine(folder,"KernAid.Maintenance.exe")),DateTime.UtcNow.Ticks);
                bool manual=open[10]=="Interactive";
                var desk=new Desktop();
                try {
                    var order=desk.ControlledSubmit(manual?null:Utf8.GetString(Convert.FromBase64String(open[10])),open[9]=="GemRouter");
                    Require(order!=null);
                    output.WriteLine("Intent|"+nonce+"|"+order.Target+"|"+order.RequestHash);
                    var review=Read(input);
                    bool accept=order.Review(review,open,DateTime.UtcNow.Ticks);
                    string advisory=open[9]=="GemRouter"?IntegrityAdvice.Advisor(order.Request,review[16]):"";
                    output.WriteLine((accept?"Commit":"Decline")+"|"+nonce+"|"+Digest(String.Join("|",review))+advisory);
                    string[] receipt=Read(input);
                    string text=Receipt(receipt,open,accept);
                    desk.ControlledResult(order,text);
                    output.WriteLine("Recorded|"+nonce+"|"+receipt[4]);
                    if(manual)MessageBox.Show(text,"KernAid-LAB · "+open[2].Substring(0,8));
                    return 0;
                }finally{desk.MainWindow.Close();}
            }
        }
        internal static int Run()
        {
            try {
                if(!Console.IsInputRedirected || !Console.IsOutputRedirected)return 2;
                return MaintenanceLink.WithSignedPair(Session);
            }catch{return 3;}
        }
    }

    internal sealed partial class Desktop
    {
        bool controlledSession,controlledProvider;
        ControllerChat captured;
        internal ControllerChat ControlledSubmit(string text,bool provider)
        {
            if(controlledSession || !MaintenanceLink.Included || Mode!=WorkMode.Automatic || askChecks || MediaSelected ||
                (provider && (sharing!=Sharing.Automatic || !wantAI || !Ready)))return null;
            controlledSession=true;controlledProvider=provider;
            if(text==null){
                var panel=new StackPanel{Margin=new Thickness(22)};
                panel.Children.Add(Label("KernAid-LAB · Windows 11 · Full Auto",18,"#19354C",true));
                panel.Children.Add(Label("Destinazione esclusiva della riparazione: la VM del laboratorio. Una sola operazione, SFC oppure DISM.",14));
                panel.Children.Add(Label(provider?"GemRouter riceve la richiesta e il dato aggregato del controllo.":"Solo locale.",13));
                var question=new TextBox{MaxLength=240,Margin=new Thickness(0,15,0,15),FontSize=15,Padding=new Thickness(8)};
                panel.Children.Add(question);
                var window=new Window{Title="KernAid · Sessione controllata",Content=panel,Width=570,SizeToContent=SizeToContent.Height};
                var send=new Button{Content="Invia alla VM",IsDefault=true,Padding=new Thickness(8)};
                send.Click+=delegate{window.DialogResult=true;};
                panel.Children.Add(send);
                if(window.ShowDialog()!=true)return null;
                text=question.Text.Trim();
            }
            Prompt.Text=text;
            Submit();
            return captured;
        }
        void CaptureControllerRequest(WorkOrder order,bool standalone)
        {
            try{
                if(captured!=null)return;
                captured=ControllerChat.Capture(order,standalone,askChecks,sharing==Sharing.Automatic && wantAI && Ready,controlledProvider);
            }catch{captured=null;}
        }
        internal void ControlledResult(ControllerChat request,string message)
        {
            if(!controlledSession || captured!=request)throw new InvalidOperationException();
            Last=new CaseFile{Topic="generic",Question=request.Request,Mode=WorkMode.Automatic,BenchNote=message};
            Last.Activity.Add("KernAid-LAB · "+message);
            currentWork.Clear();currentWork.Add(Last);
            orderNotice=message;incomplete=true;
            RefreshSummary();
        }
    }
}
#endif
