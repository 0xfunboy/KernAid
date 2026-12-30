using System;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using Microsoft.Win32;

namespace KernAid.Maintenance
{
    // An optional *local Windows installation DVD*. Metadata establishes
    // compatibility only. The technician selects trusted media and reviews
    // its digest. DISM performs Windows component / catalog validation.
    internal sealed class IntegrityMedia : IDisposable
    {
        const string Invalid="Serve un DVD o una ISO Windows montata con un solo indice install.wim della stessa edizione, lingua, build e revisione del PC.";
        readonly FileStream image;
        readonly string identity;
        readonly char letter;
        internal readonly int Index;
        internal readonly string Description;
        internal readonly string Hash;
        static string Number(int n){return n.ToString(CultureInfo.InvariantCulture);}
        static byte[] Read(Stream source,int n)
        {
            byte[] data=new byte[n];
            int pos=0;
            while(pos<n){
                int got=source.Read(data,pos,n-pos);
                Check.Require(got>0,Invalid);
                pos+=got;
            }
            return data;
        }
        // Only unspanned WIM with an uncompressed, bounded UTF-16LE XML resource.
        internal static int Match(Stream source,string edition,string language,int build,int revision)
        {
            Check.Require(source.Length>208 && build>=10240 && revision>=0 &&
                Regex.IsMatch(edition??"",@"\A[a-zA-Z0-9]{2,64}\z") &&
                Regex.IsMatch(language??"",@"\A[a-zA-Z-]{4,24}\z"),Invalid);
            source.Position=0;
            var header=Read(source,208);
            int count=BitConverter.ToInt32(header,44);
            long offset=BitConverter.ToInt64(header,80),size=BitConverter.ToInt64(header,88);
            Check.Require(Encoding.ASCII.GetString(header,0,8)=="MSWIM\0\0\0" &&
                BitConverter.ToUInt32(header,40)==0x00010001 && count>=1 && count<=64 &&
                size>=2 && size<=1048576 && (size%2)==0 && offset>=208 && offset<=source.Length-size &&
                BitConverter.ToInt64(header,72)==((2L<<56)|size),Invalid);
            source.Position=offset;
            string xml=new UnicodeEncoding(false,false,true).GetString(Read(source,(int)size)).TrimStart('\ufeff').TrimEnd('\0');
            var doc=new XmlDocument{XmlResolver=null};
            using(var sr=new StringReader(xml))
            using(var reader=XmlReader.Create(sr,new XmlReaderSettings{
                    XmlResolver=null,DtdProcessing=DtdProcessing.Prohibit,MaxCharactersInDocument=1048576}))
                doc.Load(reader);
            var images=doc.SelectNodes("/WIM/IMAGE");
            Check.Require(images.Count==count,Invalid);
            int index=0;
            for(int i=1;i<=count;i++) {
                var item=images[i-1];
                Check.Require(item.Attributes["INDEX"]!=null && item.Attributes["INDEX"].Value==Number(i),Invalid);
                Func<string,string> value=path=>{
                    var nodes=item.SelectNodes("WINDOWS/"+path);
                    return nodes.Count==1 ? nodes[0].InnerText : "";
                };
                if(value("ARCH")!="9" || value("INSTALLATIONTYPE")!="Client" || value("PRODUCTTYPE")!="WinNT" ||
                    value("VERSION/MAJOR")!="10" || value("VERSION/MINOR")!="0" ||
                    value("VERSION/BUILD")!=Number(build) || value("VERSION/SPBUILD")!=Number(revision) ||
                    value("EDITIONID")!=edition || value("LANGUAGES/DEFAULT")!=language)continue;
                Check.Require(index==0,Invalid);
                index=i;
            }
            Check.Require(index!=0,Invalid);
            return index;
        }
        static FileStream Open(char drive)
        {
            Check.Require(drive>='A' && drive<='Z',Invalid);
            var root=drive+@":\";
            var device=new DriveInfo(root);
            Check.Require(device.DriveType==DriveType.CDRom && device.IsReady && device.DriveFormat=="UDF",Invalid);
            var file=Path.Combine(root,@"sources\install.wim");
            Store.Plain(root);Store.Plain(Path.GetDirectoryName(file));Store.Plain(file);
            return new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.Read,
                1024*1024,FileOptions.SequentialScan);
        }
        internal IntegrityMedia(char drive)
        {
            letter=drive;
            image=Open(drive);
            try {
                string edition,language;
                int build,revision;
                using(var root=RegistryKey.OpenBaseKey(RegistryHive.LocalMachine,RegistryView.Registry64))
                using(var os=root.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion"))
                using(var lang=root.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Nls\Language"))
                {
                    Check.Require(os!=null && lang!=null && Object.Equals(os.GetValue("InstallationType"),"Client"),Invalid);
                    edition=os.GetValue("EditionID") as string;
                    build=Int32.Parse(os.GetValue("CurrentBuildNumber") as string,CultureInfo.InvariantCulture);
                    revision=(int)os.GetValue("UBR");
                    language=CultureInfo.GetCultureInfo(Int32.Parse(lang.GetValue("InstallLanguage") as string,
                        NumberStyles.HexNumber,CultureInfo.InvariantCulture)).Name;
                }
                Index=Match(image,edition,language,build,revision);
                identity=Store.Identity(image);
                image.Position=0;
                using(var sha=SHA256.Create())Hash=Check.Hex(sha.ComputeHash(image));
                Description=edition+" "+Number(build)+"."+Number(revision)+" "+language+" x64 · indice "+Number(Index)+
                    "\r\nSHA-256 install.wim    "+Hash+"\r\nVerifica la provenienza del supporto. DISM userà solo questa sorgente e i componenti locali.";
            } catch {image.Dispose();throw;}
        }
        internal void Recheck()
        {
            using(var current=Open(letter))Check.Require(identity==Store.Identity(current) && image.Length==current.Length,Invalid);
        }
        public void Dispose(){image.Dispose();}
    }
}
