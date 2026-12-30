using System;
using System.IO;

namespace KernAid.Portable
{
    // Test the launch gate and exit receipts. Never call Open or
    // load either product binary as code.
    internal static class MaintenanceLinkTests
    {
        internal static void CheckIntegrityNotices()
        {
            foreach(var code in new[]{89101,89102,89103,89104,89201,89202,89203,89204}) {
                var response=MaintenanceLink.Decode("image_backup",code);
                if(response.Matched || response.Result!="" || !response.Note.Contains(code<89200?"SFC":"DISM") ||
                   !response.Note.Contains("Nessuna riparazione richiesta.") || response.Note.Contains("Nessun danno")!=(code%100==1))
                    throw new Exception("An integrity probe was promoted to a repair or misreported.");
            }
            foreach(var view in new[]{"integrity_sfc","integrity_dism","integrity_both","image_backup"}) {
                string arg=view=="image_backup" ? "--review-integrity-backup" : "--review-"+view.Replace('_','-');
                byte scope=MaintenanceLink.AutoView(view);
                if(scope!=(view=="integrity_sfc"?91:view=="integrity_dism"?92:view=="integrity_both"?93:0))
                    throw new Exception("Unexpected integrity scope.");
                if(scope!=0) {
                    int receipt=89305+(scope-91)*100;
                    var frame=new byte[33];frame[0]=scope;
                    if(MaintenanceLink.AcceptFrame(scope,frame))throw new Exception("Empty integrity digest.");
                    frame[21]=17;
                    if(!MaintenanceLink.AcceptFrame(scope,frame) || MaintenanceLink.AcceptFrame((byte)(scope+1),frame) ||
                        !MaintenanceLink.AutomaticResult(view,receipt,false).Uncertain ||
                        MaintenanceLink.AutomaticResult(view,receipt,true).Uncertain ||
                        !MaintenanceLink.AutomaticResult(view,receipt+1,true).Uncertain ||
                        !MaintenanceLink.AutomaticResult(view,receipt+100,true).Uncertain ||
                        !MaintenanceLink.AutomaticResult(view,receipt-100,true).Uncertain)
                        throw new Exception("Cross-scope or pre-boot receipt accepted.");
                }
                if(MaintenanceLink.ViewArgument(view)!=arg ||
                    MaintenanceLink.ViewArgument(view+" --apply")!=null || MaintenanceLink.Decode(view,0).Invalidate ||
                    !MaintenanceLink.Decode(view,89003).Uncertain)throw new Exception("Unexpected write route for image review.");
                foreach(int basis in new[]{89300,89400,89500}) {
                    for(int i=1;i<=6;i++){
                        var receipt=MaintenanceLink.Decode(view,basis+i);
                        if(receipt.Matched || receipt.Result!="" || receipt.Invalidate!=(i>=3) || receipt.Uncertain!=(i==3) ||
                            receipt.IntegrityHeadline=="" || !receipt.Note.StartsWith(basis==89300 ? "SFC · " : basis==89400 ? "DISM · " : "DISM e SFC · ") ||
                            (i==4)!=receipt.Note.Contains("WinRE") || (i==5)!=receipt.Note.Contains("Riavvia") ||
                            (i==6)!=receipt.Note.Contains("verificato l’intervento precedente"))
                            throw new Exception("Unbound integrity notice attributed to this case, or wrong recovery guidance.");
                    }
                }
                foreach(int code in new[]{-1,71,76,89072,89105,89200,89300,89307,89407,89507,89606})
                    if(!MaintenanceLink.Decode(view,code).Uncertain || MaintenanceLink.Decode(view,code).Matched)
                        throw new Exception("Unknown integrity result accepted.");
            }
        }
        public static int Main(string[] args)
        {
            CheckIntegrityNotices();
            if(args.Length!=2 || !MaintenanceLink.Included)return 2;
            byte code=81;
            foreach(var key in new[]{"audio","scanner","search","resume_search","resume_audio","resume_spooler","enable_link","update_proxy"}) {
                var frame=new byte[33];frame[0]=code;
                if(MaintenanceLink.AutoView(key)!=code || MaintenanceLink.AcceptFrame(code,frame) ||
                    MaintenanceLink.AcceptFrame(code,new byte[32]))return 21;
                frame[9]=42;
                if(!MaintenanceLink.AcceptFrame(code,frame) || MaintenanceLink.AcceptFrame((byte)(code+1),frame) ||
                    !MaintenanceLink.AutomaticResult(key,code*1000+71,false).Uncertain ||
                    MaintenanceLink.AutomaticResult(key,code*1000+71,true).Result!="Applied" ||
                    MaintenanceLink.AutomaticResult(key,79005,false).Invalidate ||
                    MaintenanceLink.AutomaticResult(key,code*1000+5,false).Invalidate)return 22;
                code++;
            }
            foreach(var invalid in new[]{null,"","drivers","online","image_backup","--auto","resume_search ","delete","rollback"})
                if(MaintenanceLink.AutoView(invalid)!=0)return 23;
            if(MaintenanceLink.ViewArgument("")!="" ||
                MaintenanceLink.ViewArgument("audio")!="--review-audio" ||
                MaintenanceLink.ViewArgument("scanner")!="--review-scanner" ||
                MaintenanceLink.ViewArgument("search")!="--review-search" ||
                MaintenanceLink.ViewArgument("resume_search")!="--review-resume-search" ||
                MaintenanceLink.ViewArgument("resume_audio")!="--review-resume-audio" ||
                MaintenanceLink.ViewArgument("resume_spooler")!="--review-resume-spooler" ||
                MaintenanceLink.ViewArgument("enable_link")!="--review-ethernet" ||
                MaintenanceLink.ViewArgument("update_proxy")!="--review-update-proxy" ||
                MaintenanceLink.ViewArgument("image_backup")!="--review-integrity-backup" ||
                MaintenanceLink.Decode("enable_link",88071).Matched ||
                MaintenanceLink.Decode("update_proxy",87071).Matched ||
                !MaintenanceLink.Decode("enable_link",87071).Matched ||
                !MaintenanceLink.Decode("update_proxy",88071).Matched ||
                MaintenanceLink.Decode("image_backup",89071).Matched ||
                MaintenanceLink.Decode("image_backup",89076).Matched ||
                !MaintenanceLink.Decode("image_backup",89076).Note.Contains("riletta") ||
                MaintenanceLink.Decode("image_backup",89076).Result!="" ||
                MaintenanceLink.ViewArgument("online")!="--review-driver-online" ||
                MaintenanceLink.ViewArgument("drivers")!="--review-driver-cache")return 5;
            foreach(var bad in new[]{null,"audio ","Audiosrv","--review-audio","audio --apply","drivers-online","scanner\0","history",
                "Spooler","spooler","resume_spooler ","resume_spooler --apply","resume_spooler\0"})
                if(MaintenanceLink.ViewArgument(bad)!=null || MaintenanceLink.Decode(bad,71).Result!="")return 6;
            string[] results={"Applied","Restored","Conflict","Pending","Failed","StopObserved1061"};
            foreach(var view in new[]{"audio","scanner","search","resume_search","resume_audio","resume_spooler"}) {
                int basis=view=="audio"?81000:view=="scanner"?82000:view=="search"?83000:view=="resume_search"?84000:view=="resume_audio"?85000:86000;
                for(int i=0;i<results.Length;i++) {
                    var exact=MaintenanceLink.Decode(view,basis+71+i);
                    if(!exact.Matched || exact.Result!=results[i])return 7;
                    foreach(var other in new[]{"audio","scanner","search","resume_search","resume_audio","resume_spooler","","drivers","online"}) {
                        if(other==view)continue;
                        var foreign=MaintenanceLink.Decode(other,basis+71+i);
                        if(foreign.Matched || foreign.Result!="")return 8;
                    }
                }
                foreach(int value in new[]{0,1,71,72,73,74,75,76,basis+1,basis+2,basis+3,basis+4,basis+70,basis+77}) {
                    var unconfirmed=MaintenanceLink.Decode(view,value);
                    if(unconfirmed.Matched || unconfirmed.Result!="" || String.IsNullOrEmpty(unconfirmed.Note))return 9;
                    if(unconfirmed.Uncertain!=(value!=basis+1 && value!=basis+2 && value!=basis+4))return 11;
                }
            }
            foreach(var view in new[]{"","drivers","online"}) {
                var general=MaintenanceLink.Decode(view,71);
                if(general.Matched || general.Result!="Applied")return 10;
                if(!MaintenanceLink.Decode(view,-1).Invalidate || MaintenanceLink.Decode(view,0).Invalidate)return 12;
            }
            using(var file=File.OpenRead(args[0])) {
                try { MaintenanceLink.Verify(args[0],file); }
                catch(InvalidDataException) { return args[1]=="reject"?0:3; }
                return args[1]=="accept"?0:4;
            }
        }
    }
}
