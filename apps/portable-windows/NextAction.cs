using System;
using System.Linq;
using System.Text.RegularExpressions;

namespace KernAid.Portable
{
    // Local presentation only. A draft comes from a fixed catalog, never from
    // the provider, free text in a report or the contents of a device name.
    // Accepting it only edits the composer. Submission is a new request.
    internal sealed class NextAction
    {
        internal const string ScanPrompt="Avvia una scansione completa con ClamAV sulle unità fisse.";
        internal const string DriverPrompt="Cerca online i driver per le periferiche presenti.";
        internal const string CrashPrompt="Verifica i riavvii con Kernel-Power 41, WHEA e bugcheck degli ultimi 7 giorni.";
        internal const string UpdatePrompt="Verifica Windows Update. Cerca gli aggiornamenti software.";
        internal readonly string Summary,Draft;
        static readonly NextAction None=new NextAction("");

        NextAction(string summary,string draft="")
        {
            Summary=summary;
            Draft=draft;
        }

        // A missing value is never a measured zero. Reject a duplicated
        // observation or field instead of letting the first value win.
        static int Number(CaseFile c,string id,string name)
        {
            var e=c.Find(id);
            if(e==null || !e.Usable || e.SafeFacts==null || c.Items.Count(x=>x.Id==id)!=1 ||
                e.SafeFacts.Split(' ').Count(t=>t.StartsWith(name+"=",StringComparison.Ordinal))!=1)return -1;
            return c.Count(id,name);
        }

        static string Quantity(int count,string singular,string plural)
        {
            return count+" "+(count==1?singular:plural);
        }

        static NextAction Drivers(CaseFile c,bool online)
        {
            int present=Number(c,"devices","present"), faults=Number(c,"devices","faults"), disabled=Number(c,"devices","disabled");
            bool known=present>0 && present<=2048 && faults>=0 && disabled>=0 && faults<=present-disabled &&
                Number(c,"devices","complete")==1 && Number(c,"devices","unknown")==0;
            string lead=!known ? "Inventario dei dispositivi incompleto." :
                faults>0 ? "Windows segnala "+Quantity(faults,"dispositivo con errori","dispositivi con errori")+"." :
                "Nessun errore PnP sui dispositivi esaminati.";
            if(known && disabled>0)lead+=" "+Quantity(disabled,"dispositivo disabilitato","dispositivi disabilitati")+".";
            bool live=c.Find("driver_online")!=null;
            string source=live?"driver_online":"driver_cache";
            int count=Number(c,source,"offers");
            if(count>=0 && Triage.CompleteOffers(c,live)==count)
                lead+=" "+(count==0?"Nessun pacchetto":Quantity(count,"pacchetto","pacchetti"))+
                    (live?" nel catalogo online.":" nella cache locale.");
            else if(live)lead+=" Ricerca online incompleta.";
            return new NextAction(lead,known && online && !live && c.Mode!=WorkMode.Diagnosis?DriverPrompt:"");
        }

        static NextAction Crashes(CaseFile c)
        {
            int critical=Number(c,"events","critical"),errors=Number(c,"events","errors");
            if(Number(c,"events","days")!=7 || Number(c,"events","complete")!=1 ||
                Number(c,"events","logs")!=2 || critical<0 || errors<0 || critical>1024-errors)
                return new NextAction("Lettura dei registri incompleta. La causa del blocco resta da verificare.",CrashPrompt);
            int power=Number(c,"events","unexpected_power"),whea=Number(c,"events","whea"),apps=Number(c,"events","app_errors");
            if(SameRequest(c.Question,CrashPrompt) && power>=0 && whea>=0 && apps>=0 &&
                (long)power+whea+apps<=critical+errors) {
                int bugchecks=Number(c,"boot_history","days")==7 && Number(c,"boot_history","crash_complete")==1 ?
                    Number(c,"boot_history","bugchecks") : -1;
                return new NextAction("In 7 giorni ho rilevato "+Quantity(power,"evento Kernel-Power 41","eventi Kernel-Power 41")+
                    " e "+Quantity(whea,"evento WHEA","eventi WHEA")+". "+
                    (bugchecks<0 || bugchecks>128?"Conteggio dei bugcheck incompleto.":Quantity(bugchecks,"bugcheck registrato","bugcheck registrati")+".")+
                    " La causa resta da verificare.");
            }
            return new NextAction("In 7 giorni ho rilevato "+Quantity(critical,"evento critico","eventi critici")+
                " e "+Quantity(errors,"errore","errori")+". La causa resta da verificare.",CrashPrompt);
        }

        static NextAction Protection(CaseFile c)
        {
            // The scan's scoped, local result takes priority over an earlier
            // Windows Security Center observation, including after a stop.
            if(c.Find("clam_scan")!=null || !String.IsNullOrEmpty(c.BenchNote))return None;
            int health=Number(c,"antivirus","health"),bundle=Number(c,"antivirus","clam_bundle");
            bool complete=Number(c,"antivirus","complete")==1;
            string lead=complete && health==0 ? "Windows non segnala problemi antivirus." :
                complete && health==2 ? "Windows segnala un problema con la protezione antivirus." :
                complete && health==3 ? "Windows segnala che la protezione antivirus è sospesa." :
                health==1 ? "Windows non monitora lo stato dell’antivirus." :
                "Lo stato della protezione antivirus non è verificato.";
            if(bundle==0)lead+=" Per usare ClamAV estrai tutto lo ZIP di KernAid.";
            if(bundle==1)lead+=" ClamAV è disponibile per una scansione separata.";
            return new NextAction(lead,bundle==1?ScanPrompt:"");
        }

        static NextAction Service(CaseFile c,ServiceTarget target,bool repair)
        {
            if(target.State(c)!=0 || Number(c,"services",target.Key+"_running")!=0)return None;
            int failed=Number(c,"services",target.Key+"_failed");
            int clean=Number(c,"services",target.Key+"_clean");
            bool stopped=failed==0 && clean==1;
            if(!stopped && !(failed==1 && (clean==0 || target.Key=="stisvc" && clean<0) && target!=ServiceTarget.Print))return None;
            string prompt=target.Key=="wsearch"?"Riattiva Windows Search." :
                target.Key=="audiosrv"?"Riattiva Audio di Windows." :
                target.Key=="stisvc"?"Ripara il servizio StiSvc." :
                target==ServiceTarget.Print?"Riattiva la stampa.":"";
            if(prompt=="")return None;
            return new NextAction("Il servizio "+target.Caption+(stopped ?
                " è fermo senza errori. Riattivalo solo se l’arresto non era voluto." :
                " è fermo dopo un errore di Windows."),repair?prompt:"");
        }

        static NextAction Suggest(CaseFile c,bool online,bool repair)
        {
            if(c.Topic=="drivers")return Drivers(c,online);
            if(c.Topic=="crashes")return Crashes(c);
            if(c.Topic=="protection")return Protection(c);
            var service=ServiceTarget.For(c);
            if(service!=null)return Service(c,service,repair);
            if(c.Topic=="network") {
                if(Number(c,"connectivity","nic_found")==1 && Number(c,"connectivity","nic_disabled")==1 &&
                    c.Find("connectivity").Comparable)
                    return new NextAction("La scheda Ethernet è disabilitata. Verifica che la scelta non sia intenzionale.",
                        repair?"Riattiva la scheda Ethernet.":"");
                var state=Triage.NetworkStatus(c.Find("network"));
                if(state==Triage.NetworkState.Inactive)
                    return new NextAction("Nessuna scheda attiva. Collega il cavo o il Wi-Fi, poi ripeti il controllo.",
                        "Controlla la rete e verifica IP, gateway e DNS.");
            }
            if(c.Topic=="updates" && c.Find("software_query")==null) {
                if(Number(c,"updates","reboot")==1)return None;
                if(Number(c,"connectivity","proxy_stale")==1 && c.Find("connectivity").Comparable)
                    return new NextAction("Il proxy locale di WinHTTP non risponde. Verifica prima se serve a una VPN o a un filtro.");
                if(online && c.Mode==WorkMode.Automatic && Number(c,"updates","history")==1 &&
                    Number(c,"updates","disabled")==0 && Number(c,"updates","reboot")==0)
                    return new NextAction("La cronologia non indica se Windows Update risponde adesso.",UpdatePrompt);
            }
            if(c.Topic=="performance" && !ServiceTarget.Ambiguous(c)) {
                bool fps=PerformanceDiagnosis.FrameRate(c.Question);
                bool sustained=PerformanceDiagnosis.Sustained(c.Find("performance"));
                return new NextAction(fps ? "Le misure di CPU e RAM non rilevano gli FPS del gioco." :
                    sustained ? "Il carico è rimasto alto durante la misura. Confrontalo con il momento del rallentamento." : "",
                    fps ? "Misura CPU e RAM mentre riproduco il calo di FPS." :
                    "Misura CPU e RAM mentre riproduco il rallentamento.");
            }
            return None;
        }

        static bool SameRequest(string previous,string draft)
        {
            return String.Equals((previous??"").Trim().TrimEnd('.','!'),draft.TrimEnd('.','!'),StringComparison.OrdinalIgnoreCase);
        }

        internal static NextAction For(CaseFile c,bool online,bool allowRepair)
        {
            if(c==null || String.IsNullOrWhiteSpace(c.Question) || String.IsNullOrEmpty(c.Topic) ||
                !WorkOrder.Fresh(c,DateTime.UtcNow) || c.Receipt!="" || c.Verified || c.Functional ||
                c.ApplicationExport || c.CopiedFiles!=0 || BenchPolicy.NeedsImage(c.Question) ||
                Agent.Sensitive(c.Question) || (c.Baseline!=null && c.Baseline.Receipt!=""))return None;
            var order=new WorkOrder(c.Question,c.Mode,"",false);
            if(order.Backup || order.Limited)return None;
            bool repair=allowRepair && c.Mode==WorkMode.Automatic && order.Topics.Length==1 && order.Topics[0]==c.Topic &&
                Execution.HealthyMedia(c) && Number(c,"physical","health_warning")==0 &&
                Number(c,"physical","unhealthy")==0 && Number(c,"physical","health_unknown")==0 &&
                Number(c,"physical","disks")>0 && !c.Remeasured;
            var next=Suggest(c,online,repair);
            if(next.Draft=="" || SameRequest(c.Question,next.Draft) || !order.Topics.Contains(c.Topic) ||
                Regex.IsMatch(c.Question,@"(?i)\b(?:sol[oa]|soltanto|senza|offline|evita\w*|annull\w*|lascia\w*|mai|volutamente|apposta|intenzional\w*|"+
                    @"aspett\w*|attend\w*|sospend\w*|rimand\w*|fermati|ferma|stop|basta|rinunc\w*|ignora\w*|esclud\w*|tranne|eccetto|revoc\w*|"+
                    @"più\s+tardi|per\s+ora|al\s+momento|in\s+seguito|prima\s+chiedi\w*|non\s+(?!va\b|funziona\b|riesco\b|si sente\b|risponde\b|trova\b|stampa\b|stampo\b|cerca\b)\w+)\b"))
                return new NextAction(next.Summary);
            return next;
        }
    }
}
