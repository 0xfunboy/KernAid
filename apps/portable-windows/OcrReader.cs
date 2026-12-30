using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Windows.Graphics.Imaging;
using Windows.Media.Ocr;

namespace KernAid.Portable
{
    // This worker receives bytes, never a path. Only bounded ASCII identifiers
    // can cross its output pipe. An OCR match is a candidate for human review.
    internal static class OcrReader
    {
        private const int MaxBytes = 6 * 1024 * 1024, MaxCodes = 8;
        private static readonly Regex Candidate = new Regex(@"[kK][bB][1-9][0-9]{5,7}|0[xX][0-9a-fA-F]{8}",
            RegexOptions.CultureInvariant);

        private static bool Delimited(string text,int start,int end)
        {
            if(start>0 && !Char.IsWhiteSpace(text[start-1]) && "([{\"'«“,:;".IndexOf(text[start-1])<0)
                return false;
            if(end==text.Length || Char.IsWhiteSpace(text[end])) return true;
            if(text[end]=='.') return end+1==text.Length || Char.IsWhiteSpace(text[end+1]);
            return ")]}\"'»”,:;!?".IndexOf(text[end])>=0;
        }

        private static void AppendCodes(string text,List<string> output)
        {
            if(String.IsNullOrEmpty(text)) return;
            for(Match m=Candidate.Match(text); m.Success && output.Count<MaxCodes; m=m.NextMatch())
            {
                if(!Delimited(text,m.Index,m.Index+m.Length)) continue;
                string code=(m.Value[0]=='0' ? "0x" : "KB")+m.Value.Substring(2).ToUpperInvariant();
                if(code!="0x00000000" && !output.Contains(code)) output.Add(code);
            }
        }

        internal static string[] Codes(string text)
        {
            var result=new List<string>();
            AppendCodes(text,result);
            return result.ToArray();
        }

        private static bool Png(byte[] b,int length)
        {
            return length>=45 && b[0]==137 && b[1]==80 && b[2]==78 && b[3]==71 &&
                b[4]==13 && b[5]==10 && b[6]==26 && b[7]==10 &&
                b[8]==0 && b[9]==0 && b[10]==0 && b[11]==13 &&
                b[12]=='I' && b[13]=='H' && b[14]=='D' && b[15]=='R' &&
                b[length-8]=='I' && b[length-7]=='E' && b[length-6]=='N' && b[length-5]=='D';
        }

        private static bool Jpeg(byte[] b,int length)
        {
            return length>=12 && b[0]==255 && b[1]==216 && b[2]==255 && b[length-2]==255 && b[length-1]==217;
        }

        private static string[] Recognize(byte[] bytes,int count,bool png)
        {
            // Pin the built-in decoder. Inspect the header before allocating
            // pixels and decline multi-frame input rather than reading a subset.
            using(var memory=new MemoryStream(bytes,0,count,false))
            using(var input=memory.AsRandomAccessStream())
            {
                Guid codec=png ? BitmapDecoder.PngDecoderId : BitmapDecoder.JpegDecoderId;
                var decoder=BitmapDecoder.CreateAsync(codec,input).AsTask().GetAwaiter().GetResult();
                uint limit=Math.Min(4096u,OcrEngine.MaxImageDimension);
                if(decoder.FrameCount!=1 || decoder.PixelWidth==0 || decoder.PixelHeight==0 ||
                    decoder.PixelWidth>limit || decoder.PixelHeight>limit) throw new InvalidDataException();
                var engine=OcrEngine.TryCreateFromUserProfileLanguages();
                if(engine==null)
                {
                    foreach(var language in OcrEngine.AvailableRecognizerLanguages)
                    {
                        engine=OcrEngine.TryCreateFromLanguage(language);
                        if(engine!=null) break;
                    }
                }
                if(engine==null) throw new NotSupportedException();
                // Large glyphs can lose their prefix at both native size
                // and higher magnification. Also try a smaller raster if no
                // valid identifier was recognized. Never reconstruct digits.
                uint second=Math.Max(decoder.PixelWidth,decoder.PixelHeight)*3/2<=limit ? 150u : 80u;
                foreach(uint scale in new uint[]{100,second,60,40})
                using(var bitmap=decoder.GetSoftwareBitmapAsync(BitmapPixelFormat.Bgra8,BitmapAlphaMode.Premultiplied,
                    new BitmapTransform { ScaledWidth=Math.Max(1u,decoder.PixelWidth*scale/100),
                        ScaledHeight=Math.Max(1u,decoder.PixelHeight*scale/100) },
                    ExifOrientationMode.RespectExifOrientation,ColorManagementMode.DoNotColorManage)
                    .AsTask().GetAwaiter().GetResult())
                {
                    if(bitmap.PixelWidth<1 || bitmap.PixelHeight<1 ||
                        bitmap.PixelWidth>limit || bitmap.PixelHeight>limit) throw new InvalidDataException();
                    var result=engine.RecognizeAsync(bitmap).AsTask().GetAwaiter().GetResult();
                    var codes=new List<string>();
                    foreach(var line in result.Lines)
                    {
                        AppendCodes(line.Text,codes);
                        if(codes.Count==MaxCodes) break;
                    }
                    if(codes.Count>0)return codes.ToArray();
                }
                return new string[0];
            }
        }

        public static int Child()
        {
            byte[] buffer=new byte[MaxBytes];
            try
            {
                int count=0;
                using(var input=Console.OpenStandardInput())
                {
                    while(count<MaxBytes)
                    {
                        int n=input.Read(buffer,count,MaxBytes-count);
                        if(n==0) break;
                        count+=n;
                    }
                    if(count==MaxBytes && input.ReadByte()!=-1) return 2;
                }
                bool png=Png(buffer,count);
                if(!png && !Jpeg(buffer,count)) return 2;
                // The WPF entry point can be STA. Keep WinRT work on an MTA
                // thread with no UI dispatcher or synchronization context.
                string[] codes=Task.Run(()=>Recognize(buffer,count,png)).GetAwaiter().GetResult();
                if(codes.Length!=0)
                {
                    byte[] ascii=Encoding.ASCII.GetBytes(String.Join("\n",codes)+"\n");
                    using(var output=Console.OpenStandardOutput()) output.Write(ascii,0,ascii.Length);
                }
                return 0;
            }
            catch(InvalidDataException) { return 2; }
            catch(Exception) { return 3; } // Never project native errors or OCR text.
            finally { Array.Clear(buffer,0,buffer.Length); }
        }
    }
}
