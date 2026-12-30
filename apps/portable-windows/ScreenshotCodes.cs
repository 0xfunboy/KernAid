using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace KernAid.Portable
{
    // One operator-selected local image. No filename in the child command,
    // no OCR text in a transcript, provider request or practice file.
    internal static class ScreenshotCodes
    {
        internal static string[] Parse(string output)
        {
            var codes=output.Split(new[]{'\n','\r'},StringSplitOptions.RemoveEmptyEntries);
            if(codes.Length>8 || codes.Distinct(StringComparer.OrdinalIgnoreCase).Count()!=codes.Length ||
               codes.Any(s=>!Regex.IsMatch(s,@"\A(?:KB[1-9][0-9]{5,7}|0x[A-F0-9]{8})\z") || s=="0x00000000"))
                throw new InvalidDataException();
            return codes;
        }

        public static string[] Read(string path,CancellationToken cancel)
        {
            cancel.ThrowIfCancellationRequested();
            string ext=Path.GetExtension(path).ToLowerInvariant();
            if(!new[]{".jpg",".jpeg",".png"}.Contains(ext) || !Regex.IsMatch(path,@"\A[A-Za-z]:\\") || path.IndexOf(':',2)>=0)
                throw new InvalidDataException();
            string full=Path.GetFullPath(path);
            DriveType drive=new DriveInfo(Path.GetPathRoot(full)).DriveType;
            if(drive!=DriveType.Fixed && drive!=DriveType.Removable)throw new InvalidDataException();
            for(string p=full;!String.IsNullOrEmpty(p);p=Path.GetDirectoryName(p))
                if((File.GetAttributes(p)&FileAttributes.ReparsePoint)!=0)throw new InvalidDataException();
            using(var file=new FileStream(full,FileMode.Open,FileAccess.Read,FileShare.Read)) {
                if(file.Length<16 || file.Length>6*1024*1024)throw new InvalidDataException();
                var info=new ProcessStartInfo {FileName=typeof(ScreenshotCodes).Assembly.Location,Arguments="--image-code",
                    WorkingDirectory=Environment.SystemDirectory, UseShellExecute=false,CreateNoWindow=true,
                    RedirectStandardInput=true,RedirectStandardOutput=true};
                Workers.Restrict(info);
                using(var child=Process.Start(info)) {
                    try {
                        var output=Task.Run(()=>Wire.Read(child.StandardOutput.BaseStream,256));
                        var send=Task.Run(()=>{
                            using(var input=child.StandardInput.BaseStream)file.CopyTo(input);
                        });
                        var clock=Stopwatch.StartNew();
                        while(!child.WaitForExit(90)) {
                            cancel.ThrowIfCancellationRequested();
                            if(clock.ElapsedMilliseconds>18000 || output.IsFaulted || send.IsFaulted)throw new InvalidDataException();
                        }
                        if(child.ExitCode==3)throw new NotSupportedException();
                        if(child.ExitCode!=0 || !Task.WaitAll(new Task[]{send,output},1500))throw new InvalidDataException();
                        cancel.ThrowIfCancellationRequested();
                        return Parse(output.Result);
                    } finally {
                        try { if(!child.HasExited){child.Kill();child.WaitForExit(1500);} }catch{}
                    }
                }
            }
        }
    }
}
