using System;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;

namespace KernAid.Portable
{
    // The local request chooses the scope. The remote service can only rank
    // relevant checks. No path, command, diagnosis or permission comes back.
    internal static class IntegrityConsult
    {
        internal static bool Eligible(WorkOrder order)
        {
            return order!=null && !order.Backup && !order.Limited && order.Proposal==null &&
                order.Topics.Length==1 && order.Topics[0]=="generic" &&
                BenchPolicy.IntegrityView(order).StartsWith("integrity_",StringComparison.Ordinal);
        }

        internal static string Input(WorkOrder order,CaseFile sample)
        {
            if(!Eligible(order) || sample==null || !sample.SystemIntegrity || sample.Question!=order.Question ||
                !WorkOrder.Fresh(sample,DateTime.UtcNow) || sample.MediaWarning || Agent.Sensitive(order.Question) ||
                sample.ExecutionLog!="" || sample.Receipt!="" || sample.Verified)return "";
            string scope=BenchPolicy.IntegrityView(order);
            string disks="physical.checks_clear="+(Execution.HealthyMedia(sample)?"1":"0");
            string request="integrity.scope="+scope;
            var checks=new[] {
                new {id="check_disk",fact=disks,check="Verificare lo stato del disco prima di sollecitarlo."},
                new {id="image",fact=request,check="Verificare copia, chiave di recupero e disponibilità di WinRE."},
                new {id="local_source",fact=request,check="Confrontare edizione, lingua e build della sorgente DISM."},
                new {id="verify",fact=request,check="Confermare il danno con una verifica nativa prima di intervenire."},
                new {id="reboot",fact=request,check="Verificare di nuovo Windows dopo il riavvio."}
            };
            return Wire.Json().Serialize(new {
                topic="generic",question=order.Question,available=new string[0],
                observations=new[]{new {id="physical",facts=new[]{disks}},new {id="integrity",facts=new[]{request}}},
                checks=checks.Where(x=>scope!="integrity_sfc" || x.id!="local_source").ToArray()
            });
        }

        internal static string Interpret(string answer,WorkOrder order)
        {
            if(!Eligible(order) || String.IsNullOrEmpty(answer) || answer.Length>512)return "";
            const string choice=@"(check_disk|image|local_source|verify|reboot)";
            var m=Regex.Match(answer,@"\A\s*\{\s*""checks""\s*:\s*\[\s*"""+choice+@"""(?:\s*,\s*"""+choice+@""")?\s*\]\s*\}\s*\z");
            if(!m.Success || m.Groups[1].Value==m.Groups[2].Value)return "";
            var ids=new[]{m.Groups[1].Value,m.Groups[2].Value};
            if(ids.Contains("local_source") && BenchPolicy.IntegrityView(order)=="integrity_sfc")return "";
            return String.Join(" ",ids.Where(id=>id!="").Select(id=>{
                switch(id){
                    case "check_disk":return "Controlla prima lo stato del disco.";
                    case "image":return "Tieni a portata di mano la chiave BitLocker e verifica che WinRE sia disponibile.";
                    case "local_source":return "Per DISM usa una sorgente della stessa build, edizione e lingua.";
                    case "verify":return "Il piano verifica il danno prima di correggerlo.";
                    default:return "Dopo il riavvio riapri Integrità per verificare il risultato.";
                }
            }));
        }
    }

    // The local policy applies only to the operator's selected action.
    // AI cannot supply a path, select a scan scope or issue a search ticket.
    internal static class BenchPolicy
    {
        internal const string Barrier="Puoi verificare i file protetti con SFC e l’archivio componenti con DISM. Il controllo da solo non modifica i file.";
        internal static string IntegrityBarrier(WorkOrder order)
        {
            if(order.Mode==WorkMode.Diagnosis || !MaintenanceLink.Included)
                return "Analisi locale. Per avviare SFC o DISM invia la richiesta in Assistita o Full Auto con Manutenzione disponibile.";
            string view=IntegrityView(order);
            return (view=="image_backup" ? Barrier : IntegrityCaption(view)+".")+
                " In Manutenzione scegli il disco e verifica il piano. Prima di correggere un danno serve una nuova immagine di sistema. Il ripristino è manuale in WinRE.";
        }
        internal const string IntegrityTitle="Integrità di Windows";
        internal const string IntegrityOutcome="Ho raccolto i dati locali. SFC e DISM non sono ancora stati eseguiti.";
        internal const string IntegrityPlan="Il solo controllo non richiede un disco esterno. Per riparare, collega un disco USB vuoto di tipo fisso, separato da Windows e dalla chiavetta KernAid. Serve un disco GPT con una sola partizione dati NTFS, interamente cifrata con BitLocker, protetta e sbloccata. Conserva la chiave di recupero separatamente.\n\nL’immagine include i volumi critici di Windows. Salva a parte gli altri dischi dati. La rilettura dell’immagine non prova che Windows si riavvierà. Se serve un ripristino, verifica l’immagine originale in Manutenzione prima di usare Ambiente ripristino Windows (WinRE). Il ripristino può sovrascrivere i dati correnti.";
        internal static bool NeedsImage(string text)
        {
            return Regex.IsMatch(text??"",@"(?i)\b(?:sfc|scannow|dism|restorehealth|repair-windowsimage|repair-volume|chkdsk|(?:ripara\w*|ripristina\w*|correggi\w*|sostitui\w*|elimina\w*|cancella\w*) (?:(?:i |un |il )?file (?:protett\w*|di sistema)|(?:l['’])?archivio (?:dei )?componenti))\b");
        }
        // A description of the operator's scope, never an elevation ticket.
        // Match the entire current request. Do not select one action from
        // negations, prior jobs, questions, multiple targets or backup jobs.
        internal enum IntegritySubject { Unspecified, ProtectedFiles, ComponentStore }
        internal static IntegritySubject IntegrityScope(WorkOrder order)
        {
            if(order==null || !order.Automatic || order.Limited || order.Backup || order.Proposal!=null ||
                order.Topics.Length!=1 || order.Topics[0]!="generic" || !NeedsImage(order.Question) ||
                Agent.Sensitive(order.Question))return IntegritySubject.Unspecified;
            string q=Regex.Replace(order.Question.ToLowerInvariant().Replace('’','\'')," +"," ");
            if(IntegrityPhrase(q,@"(?:i )?file (?:protetti|di sistema)(?: di windows)?","sfc"))
                return IntegritySubject.ProtectedFiles;
            if(IntegrityPhrase(q,@"(?:l')?archivio (?:dei )?componenti(?: di windows)?","dism"))
                return IntegritySubject.ComponentStore;
            return IntegritySubject.Unspecified;
        }
        static bool IntegrityPhrase(string text,string subject,string tool)
        {
            const string begin=@"\A(?:per favore,? )?";
            const string end=@"(?:,? (?:per favore|grazie))?[.!]?\z";
            const string imperative=@"(?:(?:controlla|verifica) e )?(?:ripara|ripristina|correggi) ";
            const string infinitive=@"(?:riparare|ripristinare|correggere) ";
            return Regex.IsMatch(text,begin+imperative+subject+@" (?:con|usando|tramite) "+tool+end) ||
                Regex.IsMatch(text,begin+@"(?:usa|utilizza) "+tool+" per "+infinitive+subject+end) ||
                Regex.IsMatch(text,begin+"con "+tool+@",? "+imperative+subject+end);
        }
        // A review can present a combined plan. It never uses the private
        // single-operation controller's authority or the automatic write pipe.
        internal static string IntegrityView(WorkOrder order)
        {
            if(order==null || order.Mode==WorkMode.Diagnosis || !NeedsImage(order.Question))return "";
            if(order.Limited || order.Backup || order.Proposal!=null || order.Topics.Length!=1 ||
                order.Topics[0]!="generic" || Agent.Sensitive(order.Question))return "image_backup";
            return RequestedReview(order.Question);
        }
        // Only a complete, self-contained system repair can refer to its
        // mandatory image. A separate copy clause always keeps precedence.
        internal static string TopicRequest(string question)
        {
            if(!NeedsImage(question) || !Regex.IsMatch(question,ImageSuffix) ||
                RequestedReview(question)=="image_backup")return question;
            return Regex.Replace(question,ImageSuffix,"");
        }
        const string ImageSuffix=@"(?i),? con (?:backup di sistema(?: e rollback)?|backup e rollback)(?=[.!]?\z)";
        static string RequestedReview(string question)
        {
            string q=Regex.Replace(question.ToLowerInvariant().Replace('’','\'')," +"," ");
            q=Regex.Replace(q,ImageSuffix,"");
            const string files=@"(?:i )?file (?:protetti|di sistema)(?: di windows)?";
            const string store=@"(?:l')?archivio (?:dei )?componenti(?: di windows)?";
            const string both=@"(?:sfc e dism|dism (?:e |e poi |poi )sfc)";
            const string start=@"\A(?:per favore,? )?(?:(?:ripara|ripristina|correggi) con |esegui |avvia )";
            const string end=@"(?:,? (?:per favore|grazie))?[.!]?\z";
            if(IntegrityPhrase(q,@"(?:"+files+"|"+store+"|windows)",both) ||
                Regex.IsMatch(q,start+both+end))return "integrity_both";
            if(IntegrityPhrase(q,"(?:"+files+"|windows)","sfc") ||
                Regex.IsMatch(q,start+"sfc(?: /scannow)?"+end) ||
                Regex.IsMatch(q,@"\Asfc(?:\.exe)? /scannow"+end))return "integrity_sfc";
            if(IntegrityPhrase(q,"(?:"+store+"|windows)","dism") ||
                Regex.IsMatch(q,start+"dism(?: /restorehealth)?"+end) ||
                Regex.IsMatch(q,@"\Adism(?:\.exe)? /online /cleanup-image /restorehealth"+end))return "integrity_dism";
            return "image_backup";
        }
        internal static string IntegrityCaption(string view)
        {
            switch(view){
                case "integrity_both":return "Piano combinato · prima DISM, poi SFC";
                case "integrity_dism":return "Piano DISM · archivio componenti";
                case "integrity_sfc":return "Piano SFC · file protetti";
                default:return "Controlli SFC e DISM · immagine di sistema";
            }
        }
        internal static bool MayOpenIntegrity(WorkOrder order,CaseFile sample,DateTime now)
        {
            if(order==null || !order.Automatic || !WorkOrder.Fresh(sample,now) || sample.Mode!=order.Mode ||
                !sample.SystemIntegrity || sample.Question!=order.Question || sample.Receipt!="" || sample.Verified ||
                sample.ExecutionLog!="" || sample.BenchNote!="" || !Execution.HealthyMedia(sample))return false;
            string view=IntegrityView(order);
            return view=="integrity_sfc" || view=="integrity_dism" || view=="integrity_both";
        }
        internal static bool PrintRequested(string text)
        {
            if(String.IsNullOrWhiteSpace(text) || NeedsImage(text) ||
                Regex.IsMatch(text,@"(?i)[?""'“”«»<>]|[\r\n]|\b(?:mai|evita\w*|senza|se|solo|prima|dopo|disabilita\w*|cancell\w*|elimin\w*|svuot\w*|ferma\w*|arresta\w*|non\s+(?!funziona\b|va\b|stampa\b|stampo\b|cerca\b|trova\b|riesco\b)\w+)\b"))return false;
            // A general request may open review for a locally reported print
            // failure. It still cannot approve the action or select a service
            // suggested by the model.
            if(Regex.IsMatch(text,@"(?i)(?:\A|[.!;])\s*(?:la stampante non stampa|non riesco a stampare|la stampa non (?:va|funziona)|non stampo)\s*[.!;]") &&
                Regex.IsMatch(text,@"(?i)(?:\A|[.!;])\s*(?:risolvi|ripara|sistema)(?: (?:tutto|il problema))?[.! ]*\z"))return true;
            // A dedicated command must stand on its own within a multi-issue job.
            return Regex.IsMatch(text,@"(?i)(?:\A|[.!;])\s*(?:per favore\s+)?(?:riattiva|ripristina|avvia|ripara|sistema|risolvi)\s+(?:(?:lo|la|il)\s+)?(?:spooler(?: di stampa)?|servizio di stampa|stampa)(?:\s+per favore)?\s*(?=[.!;]|\z)");
        }
        internal static bool MayProbe(WorkOrder job)
        {
            return job.Automatic && !job.Limited && !job.Backup && !NeedsImage(job.Question) &&
                !Agent.Sensitive(job.Question) && job.Topics.Contains("updates") && !job.Topics.Contains("drivers") &&
                Regex.IsMatch(job.Question,@"(?i)\b(?:windows update|cerca\w* (?:gli )?aggiornamenti)\b") &&
                !Regex.IsMatch(job.Question,@"(?i)\b(?:offline|senza rete|non (?:cercare|usare|contattare|connettere|accedere)|solo diagnosi)\b");
        }
        internal static bool ConnectionIntent(string q,string topic)
        {
            if(String.IsNullOrWhiteSpace(q) || NeedsImage(q) || Agent.Sensitive(q) ||
                Regex.IsMatch(q,@"(?i)[?""“”<>]|\b(?:senza|solo|se|evita\w*|disattiva\w*|disabilita\w*|non\s+(?!va\b|funziona\b|cerca\b|trova\b|riesco\b|si connette\b|risponde\b)\w+)\b"))return false;
            bool network=topic=="network";
            if(!network && topic!="updates")return false;
            string target=network?@"(?:la\s+)?(?:rete|scheda ethernet|ethernet|connessione|internet)":@"(?:windows update|il proxy winhttp)";
            bool mentioned=Regex.IsMatch(q,@"(?i)\b"+target+@"\b");
            return mentioned && Regex.IsMatch(q,@"(?i)(?:\A|[.!;])\s*(?:per favore\s+)?(?:riattiva|ripristina|ripara|sistema|risolvi)\s+(?:tutto|"+target+@")\s*[.!]*\s*\z");
        }
        internal static string ConnectionView(CaseFile c)
        {
            if(!ConnectionIntent(c.Question,c.Topic) || !Execution.HealthyMedia(c))return "";
            var reading=c.Find("connectivity");
            if(reading==null || !reading.Comparable)return "";
            if(c.Topic=="network" && c.Count("connectivity","nic_disabled")==1 && c.Count("connectivity","nic_found")==1)
                return "enable_link";
            if(c.Topic=="updates" && c.Count("connectivity","proxy_stale")==1)return "update_proxy";
            return "";
        }
        internal static bool LostLink(Evidence net)
        {
            var state=Triage.NetworkStatus(net);
            return Harness.SameAdapter(net,net) && state!=Triage.NetworkState.Unknown && state!=Triage.NetworkState.Configured;
        }
        internal static bool CanRetry(Evidence prior,Evidence next,Evidence result)
        {
            return result!=null && result.Id=="wu_probe" && result.Status!="ok" && LostLink(prior) &&
                Harness.SameAdapter(prior,next) && Triage.NetworkStatus(next)==Triage.NetworkState.Configured;
        }
        internal static Evidence SearchResult(Evidence firstNet,Evidence first,Evidence second)
        {
            bool retry=second!=null;
            string summary=(LostLink(firstNet)?"Rete non configurata. ":"")+first.Summary+
                (retry?"\nStessa scheda di nuovo configurata. "+second.Summary:"");
            string facts="first_configured="+(Triage.NetworkStatus(firstNet)==Triage.NetworkState.Configured?"1":LostLink(firstNet)?"0":"nd")+
                " first_success="+(first.Status=="ok"?1:0)+" retried="+(retry?1:0)+" retry_success="+(!retry?"nd":second.Status=="ok"?"1":"0");
            return new Evidence("software_query",(second??first).Status=="ok"?"ok":"warning",summary,
                "Ricerca software tramite Windows Update. Nessun aggiornamento installato da KernAid.",facts);
        }
        internal static bool WithoutReview(WorkMode current,WorkMode requested,bool askChecks)
        {
            return current==WorkMode.Automatic && requested==WorkMode.Automatic && !askChecks;
        }

        internal static bool? ScanUpdate(WorkMode current,WorkMode requested,bool askChecks,bool localOnly,Func<bool?> choose)
        {
            if(localOnly)return false;
            if(WithoutReview(current,requested,askChecks))return true;
            return choose();
        }

        internal static Evidence ScanResult(ClamResult result,string isolation="")
        {
            bool found=result.Status=="detected", clean=result.Status=="clean" && !result.Partial && result.Skipped==0;
            string summary="ClamAV · "+result.Summary;
            return new Evidence("clam_scan",clean?"ok":found?"warning":"unknown",summary+(isolation==""?"":" "+isolation),
                isolation==""?"Perimetro scelto dal tecnico. Nessuna cancellazione o quarantena.":isolation,
                "completed="+((found || clean) && !result.Partial && result.Skipped==0?1:0)+" detected="+(found?"1":clean?"0":"nd")+" signatures_updated="+(result.Updated?1:0));
        }
    }

    internal sealed partial class Desktop
    {
        // Paths remain in the current UI only, outside CaseFile, the provider
        // request, activity log, exported reports and persisted settings.
        readonly ConditionalWeakTable<CaseFile,string> scanFindings=new ConditionalWeakTable<CaseFile,string>();
        // Tie a live sweep to its exact, in-memory evidence. The archived case
        // and any later attempt must not pick up a successful earlier verdict.
        readonly ConditionalWeakTable<Evidence,ClamResult> sweepResults=new ConditionalWeakTable<Evidence,ClamResult>();

        bool StandaloneScan(CaseFile c)
        {
            return c!=null && currentWork.Count==1 && currentWork[0]==c && !c.Archived && !c.Superseded &&
                !interruptedWork && !supportWarning && !backupPending && restoreRequired==null;
        }

        string ScanHeadline()
        {
            if(!StandaloneScan(scanHold))return null;
            var reading=scanHold.Find("clam_scan");
            if(reading==null || reading.Summary!=scanHold.BenchNote || reading.Status!="warning")
                return "Rilevamento precedente da verificare";
            // A receipt describes the end of one sweep. It cannot certify the
            // present quarantine state or close the maintenance hold.
            return reading==isolatedScan ? "Scansione conclusa · verifica la quarantena" : "Rilevamenti da verificare";
        }

        // Keep the focused control and the order of the keyboard shortcuts.
        // RefreshSummary rebuilds the result once the new attempt ends.
        void ShowScanProgress(CaseFile c)
        {
            Text("Phase").Text="SCANSIONE IN CORSO";
            var content=summary==null?null:summary.Child as StackPanel;
            if(content==null)return;
            if(StandaloneScan(c)) {
                var heading=(TextBlock)content.Children[0];
                heading.Text="ClamAV · controllo in corso";
                heading.Foreground=Ink("#086F67");
            }
            foreach(var prior in content.Children.OfType<FrameworkElement>().Where(x=>x.Tag==c)) {
                var sweep=prior as StackPanel;
                var findings=prior as Expander;
                if(sweep!=null) {
                    foreach(UIElement row in sweep.Children) {
                        var details=row as Expander;
                        if(details==null)row.Visibility=Visibility.Collapsed;
                        else {details.IsExpanded=false;details.Header="Scansione precedente · dettagli ed esclusioni";}
                    }
                } else if(findings!=null) {
                    findings.IsExpanded=false;
                    findings.Header="Scansione precedente · file e firme rilevate su questo PC";
                } else prior.Visibility=Visibility.Collapsed;
            }
            ShowReply(summary);
        }

        static StackPanel SweepCard(ClamResult r,string details,string isolation="")
        {
            bool alert=r.Detected>0 || r.Status=="detected";
            bool complete=r.Status=="clean" && !alert && !r.Partial && r.Skipped==0 && r.Scanned>0 && r.Roots>0;
            string title=alert ? "Possibili minacce. Non aprire i file segnalati." :
                r.Status=="cancelled" ? "Scansione interrotta. Il controllo è parziale." :
                r.Scanned==0 ? "Nessun file verificato." :
                complete ? "Nessun rilevamento sui file analizzati." :
                "Copertura parziale. Nessun rilevamento sui file analizzati.";
            var panel=new StackPanel();
            panel.Children.Add(Label(title,15,complete?"#086F67":"#91451A",true));
            var counts=new WrapPanel {Margin=new Thickness(0,5,0,4)};
            Action<string,int,bool> metric=(name,value,warn)=>{
                var cell=new StackPanel {MinWidth=97,Margin=new Thickness(0,0,18,3)};
                var number=Label(value.ToString("N0",System.Globalization.CultureInfo.GetCultureInfo("it-IT")),17,
                    warn?"#91451A":"#173E46",true);
                System.Windows.Automation.AutomationProperties.SetName(number,name+" "+number.Text);
                cell.Children.Add(number);
                cell.Children.Add(Label(name,12,"#506576"));
                counts.Children.Add(cell);
            };
            metric("Percorsi analizzati",r.Scanned,false);
            metric("Rilevamenti",r.Detected,alert);
            metric("Esclusi o incompleti",r.Skipped,r.Skipped>0);
            metric("Vuoti",r.Empty,false);
            panel.Children.Add(counts);
            if(alert && isolation!="")panel.Children.Add(Label(isolation,14,"#91451A",true));
            if(r.HardlinkScanned>0)panel.Children.Add(Label("NTFS · "+r.HardlinkScanned.ToString("N0",System.Globalization.CultureInfo.GetCultureInfo("it-IT"))+
                " letture su "+(r.HardlinkIdentitiesLimited?"almeno ":"")+r.HardlinkIdentities.ToString("N0",System.Globalization.CultureInfo.GetCultureInfo("it-IT"))+
                " file distinti con più nomi.",13,"#264963"));
            string clock=TimeSpan.FromSeconds(r.ElapsedSeconds).ToString(@"hh\:mm\:ss");
            string signatures=r.DailyVersion>0 && r.AgeHours>=0 ?
                "Firme "+r.DailyVersion+" · "+r.AgeHours+" ore" : "Firme da verificare";
            panel.Children.Add(Label("Durata "+clock+"   /   "+signatures+"   /   Nessuna cancellazione",13,"#506576"));
            if(r.UpdateFailed)panel.Children.Add(Label("Aggiornamento non riuscito. Usate le firme locali verificate.",13,"#91451A",true));
            else if(r.AgeHours>=24)panel.Children.Add(Label("Le firme hanno almeno 24 ore. Verifica gli aggiornamenti.",13,"#91451A"));
            var extra=Label(details,13,"#264963");
            extra.Margin=new Thickness(0,5,0,5);
            panel.Children.Add(new Expander{Header="Dettagli della scansione ed esclusioni",Content=extra,
                IsExpanded=r.Scanned==0,Margin=new Thickness(0,5,0,1)});
            return panel;
        }

        bool AppendSweep(StackPanel panel,CaseFile c)
        {
            var reading=c.Find("clam_scan");
            ClamResult result;
            if(c.Topic!="protection" || c.Superseded || c.Archived || reading==null || reading.Summary!=c.BenchNote ||
               !sweepResults.TryGetValue(reading,out result))return false;
            var card=SweepCard(result,reading.Summary,reading.Details);
            card.Tag=c;
            panel.Children.Add(card);
            return true;
        }
        void AppendScanFindings(StackPanel content,CaseFile c)
        {
            string paths;
            if(!scanFindings.TryGetValue(c,out paths))return;
            var details=Viewer(paths);
            details.MaxHeight=185;
            content.Children.Add(new Expander{Tag=c,Header="File e firme rilevate · fino a 20 percorsi, solo su questo PC",
                Content=details,Margin=new Thickness(0,6,0,6)});
        }

#if !KERNAID_DIAGNOSIS_ONLY
        bool FolderIsolation(CaseFile c)
        {
            return !closing && CanMaintain && restoreRequired==null && currentWork.Contains(c) &&
                Mode==WorkMode.Automatic && c.Mode==WorkMode.Automatic && c.Topic=="protection" &&
                !c.Archived && !c.Superseded && !c.MediaWarning;
        }

        static string FolderNotice(bool isolate,bool ask)
        {
            return !isolate ? "Scansione in sola lettura. Nessuna quarantena." :
                "Full Auto · "+(ask?"ti chiederò conferma prima di isolare":"isolerò automaticamente")+
                " i file con rilevamento verificato. Copia cifrata nel profilo e spostamento in un’area privata con esecuzione negata. Ripristino da Strumenti › Quarantena.";
        }

        static bool LocalFolderName(string name)
        {
            // Only literal local names. Never expand shell variables, map
            // a URI or probe a network share during entry or validation.
            if(String.IsNullOrEmpty(name) || name.Length>259 ||
                !Regex.IsMatch(name,@"\A[A-Za-z]:\\[^:/*?""<>|\p{Cc}\p{Cf}]*\z"))return false;
            string tail=name.Substring(3).TrimEnd('\\');
            return tail.Length==0 || tail.Split('\\').All(x=>x.Length!=0 && !x.EndsWith(".") && !x.EndsWith(" "));
        }

        string SelectScanFolder(bool isolate,bool ask)
        {
            DockPanel root;
            var window=Dialog("ClamAV · Scansione cartella",435,out root);
            var buttons=Bottom(root);
            var cancel=ControlButton("Annulla",()=>window.Close());cancel.IsCancel=true;buttons.Children.Add(cancel);
            var form=new StackPanel();
            form.Children.Add(Label(FolderNotice(isolate,ask),15,isolate?"#91451A":"#264963",true));
            if(isolate)form.Children.Add(Label("Solo file idonei in Download, Documenti e Desktop del profilo corrente. Se la scansione è incompleta nessun file viene spostato.",14,"#506576"));
            var caption=Label("Percorso locale della cartella e delle sottocartelle da esaminare",14,"#264963",true);
            caption.Margin=new Thickness(0,16,0,8);form.Children.Add(caption);
            var row=new DockPanel();
            var path=new TextBox {MaxLength=259,Padding=new Thickness(8),IsUndoEnabled=false};
            System.Windows.Automation.AutomationProperties.SetName(path,"Cartella locale");
            var browse=ControlButton("Sfoglia…",()=>{
                var owner=new FolderOwner {Handle=new System.Windows.Interop.WindowInteropHelper(window).Handle};
                using(var pick=new System.Windows.Forms.FolderBrowserDialog{Description="ClamAV · cartella locale",ShowNewFolderButton=false})
                    if(pick.ShowDialog(owner)==System.Windows.Forms.DialogResult.OK)path.Text=pick.SelectedPath;
                path.Focus();
            });
            browse.Margin=new Thickness(8,0,0,0);DockPanel.SetDock(browse,Dock.Right);
            row.Children.Add(browse);row.Children.Add(path);form.Children.Add(row);
            var hint=Label("Inserisci il percorso completo oppure usa Sfoglia.",13,"#506576");
            form.Children.Add(hint);
            var start=ControlButton("Avvia scansione",()=>{if(LocalFolderName(path.Text))window.DialogResult=true;},"Primary");
            start.IsDefault=true;start.IsEnabled=false;start.Margin=new Thickness(10,0,0,0);buttons.Children.Add(start);
            path.TextChanged+=delegate {
                start.IsEnabled=LocalFolderName(path.Text);
                hint.Text=start.IsEnabled ? "I contenuti e i nomi dei file restano sul PC." : "Indica un percorso locale completo senza virgolette.";
            };
            window.ContentRendered+=delegate {path.Focus();};
            root.Children.Add(new ScrollViewer {Content=form,VerticalScrollBarVisibility=ScrollBarVisibility.Auto});
            return window.ShowDialog()==true && LocalFolderName(path.Text)?path.Text:null;
        }

        static bool VerifiedSelection(ClamResult result,string[] names)
        {
            return result.Status=="detected" && !result.Partial && result.Skipped==0 && result.Roots==1 &&
                result.Detected>0 && result.Detected<=20 && result.Scanned>=result.Detected &&
                names.Length==result.Detected && names.All(LocalFolderName) &&
                names.Distinct(StringComparer.OrdinalIgnoreCase).Count()==names.Length;
        }

        bool ReviewIsolation(string[] paths)
        {
            DockPanel root;
            var w=Dialog("Conferma la quarantena",540,out root);
            Top(root,Label("File segnalati da ClamAV · "+paths.Length,15,"#91451A",true));
            Top(root,Label("Creo una copia cifrata nel profilo, poi sposto solo questi file in un’area privata con esecuzione negata. Potrebbero servire ad altri programmi. Puoi riportarli nella posizione originale da Quarantena. Verifica prima eventuali falsi positivi."));
            var buttons=Bottom(root);
            var cancel=ControlButton("Lascia al loro posto",()=>w.Close());cancel.IsCancel=true;buttons.Children.Add(cancel);
            var approve=ControlButton("Isola i file elencati",()=>w.DialogResult=true,"Primary");
            approve.Margin=new Thickness(10,0,0,0);buttons.Children.Add(approve);
            root.Children.Add(Viewer(String.Join(Environment.NewLine,paths)));
            return w.ShowDialog()==true;
        }
#endif

        sealed class IsolationOutcome
        {
            internal int Isolated,Uncertain;
            internal string Reason="";
            internal bool Accept(string state,bool recoverable)
            {
                if(state=="Isolated" && recoverable){Isolated++;return true;}
                if(state!="Blocked" && state!="Cancelled")Uncertain++;
                Reason=state=="Cancelled"?"Operazione interrotta.":"Verifica non riuscita. Controlla Quarantena prima di riprovare.";
                return false;
            }
            internal string Describe(int detections)
            {
                return "Al termine della scansione · Rilevati "+detections+" · Isolati "+Isolated+
                    " · Saltati "+(detections-Isolated-Uncertain)+(Uncertain==0?"":" · Da verificare "+Uncertain)+
                    ". "+(Reason!=""?Reason:"Apri Quarantena per verificare lo stato attuale o ripristinare.");
            }
        }

#if !KERNAID_DIAGNOSIS_ONLY
        async Task<IsolationOutcome> IsolateSelection(CaseFile c,ClamResult result,bool requested,bool ask,CancellationTokenSource cts)
        {
            var report=new IsolationOutcome();
            var tickets=result.QuarantineTickets.ToArray();
            result.QuarantineTickets.Clear();
            if(result.Detected<=0)return null;
            var paths=tickets.Select(t=>t==null?null:t.OriginalPath).ToArray();
            Func<bool> current=()=>requested && active==cts && !cts.IsCancellationRequested && FolderIsolation(c) && AskChecks==ask;
            if(!requested)report.Reason="Scansione in sola lettura.";
            else if(!current())report.Reason="Autorizzazione scaduta o operazione interrotta.";
            else if(!VerifiedSelection(result,paths))report.Reason=result.Partial || result.Skipped!=0 ?
                "Copertura parziale. Nessun file spostato." : "Non tutti i rilevamenti sono idonei all’isolamento.";
            else if(ask && !ReviewIsolation(paths))report.Reason="Quarantena non autorizzata.";
            else if(!current())report.Reason="Operazione interrotta.";
            else {
                Text("State").Text="Verifico KernAid e preparo la quarantena…";
                try {
                    await Task.Run(()=>MaintenanceLink.WithSignedPair(()=>{
                        foreach(var ticket in tickets) {
                            bool approved=false;
                            UI(()=>{approved=current();if(approved)Text("State").Text="Quarantena · file "+(report.Isolated+1)+" di "+tickets.Length;});
                            if(!approved){report.Reason="Operazione interrotta.";break;}
                            try {
                                var receipt=ClamQuarantine.Isolate(ticket,cts.Token);
                                if(!report.Accept(receipt.State,receipt.CanRestore && !String.IsNullOrEmpty(receipt.Id)))break;
                            } catch {report.Accept("Pending",false);break;}
                        }
                        return true;
                    }));
                } catch {report.Reason="Verifica di KernAid non riuscita. Controlla la coppia di eseguibili firmati e lo stato della quarantena.";}
            }
            return report;
        }

        bool AllowRestore()
        {
            // A detection suspends ordinary maintenance. Permit a separate
            // explicit recovery of a verified local receipt in that state.
            return !closing && MaintenanceLink.Included && Mode!=WorkMode.Diagnosis && !supportWarning &&
                !backupPending && !MediaSelected && restoreRequired==null && !cases.Any(c=>c.MediaWarning) &&
                !interruptedWork && (scanHold==null || (currentWork.Contains(scanHold) && scanHold.Topic=="protection" &&
                    !scanHold.Archived && !scanHold.Superseded && !scanHold.MediaWarning));
        }

        static bool RestoreTarget(ClamQuarantine.Receipt receipt)
        {
            return receipt!=null && receipt.CanRestore && (receipt.State=="Isolated" || receipt.State=="Pending") &&
                !String.IsNullOrEmpty(receipt.Id) && LocalFolderName(receipt.OriginalPath);
        }

        ClamQuarantine.Receipt PickReceipt(ClamQuarantine.Receipt[] receipts,string status)
        {
            DockPanel root;
            var window=Dialog("Quarantena · verifica e ripristino",615,out root);
            var buttons=Bottom(root);
            var close=ControlButton("Chiudi",()=>window.Close());close.IsCancel=true;buttons.Children.Add(close);
            Top(root,Label("Profilo Windows corrente · I file e i percorsi restano su questo PC.",14,"#264963"));
            if(status!="")Top(root,Label(status,15,"#173E46",true));
            if(!AllowRestore())Top(root,Label(Mode==WorkMode.Diagnosis?"In Diagnosi puoi solo verificare. Per ripristinare scegli Assistita o Full Auto.":"Ripristino sospeso. Proteggi prima i dati e controlla i blocchi della pratica.",14,"#91451A",true));
            var rows=new StackPanel();
            if(receipts==null)rows.Children.Add(Label("Impossibile verificare il registro. Riapri Quarantena con lo stesso account sul PC di origine.",14,"#91451A",true));
            else if(receipts.Length==0)rows.Children.Add(Label("Nessuna quarantena in sospeso per questo profilo.",15,"#264963",true));
            ClamQuarantine.Receipt selected=null;
            if(receipts!=null)foreach(var receipt in receipts) {
                var row=new StackPanel {Margin=new Thickness(0,0,0,18)};
                row.Children.Add(Label(receipt.Summary,14,"#173E46",true));
                if(LocalFolderName(receipt.OriginalPath))row.Children.Add(Label(receipt.OriginalPath,14,"#264963"));
                if(RestoreTarget(receipt) && AllowRestore()) {
                    var restore=ControlButton("Ripristina…",()=>{
                        if(!AllowRestore() || !RestoreTarget(receipt))return;
                        if(MessageBox.Show(window,"Riporto il file nella posizione originale. Potrebbe contenere una minaccia e tornare eseguibile. Conferma solo dopo aver verificato che si tratti di un falso positivo. Nessun file esistente verrà sovrascritto.\n\n"+receipt.OriginalPath+"\n\nConfermi il ripristino di questo file?",
                            "KernAid · Ripristina dalla quarantena",MessageBoxButton.YesNo,MessageBoxImage.Warning,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
                        selected=receipt;window.DialogResult=true;
                    });
                    restore.Margin=new Thickness(0,6,0,0);restore.HorizontalAlignment=HorizontalAlignment.Left;
                    row.Children.Add(restore);
                }
                rows.Children.Add(row);
            }
            root.Children.Add(new ScrollViewer {Content=rows,VerticalScrollBarVisibility=ScrollBarVisibility.Auto});
            return window.ShowDialog()==true?selected:null;
        }

        async void OpenQuarantine()
        {
            if(active!=null || closing)return;
            var cts=active=new CancellationTokenSource();
            Wait(true);
            string status="";
            try {
                while(!closing && !cts.IsCancellationRequested) {
                    Text("State").Text="Verifico i dati locali della quarantena…";
                    ClamQuarantine.Receipt[] receipts=null;
                    try {receipts=await Task.Run(()=>ClamQuarantine.Pending());}catch {}
                    if(closing || cts.IsCancellationRequested)break;
                    var selected=PickReceipt(receipts,status);
                    if(!RestoreTarget(selected) || !AllowRestore() || cts.IsCancellationRequested)break;
                    Text("State").Text="Verifico e ripristino il file selezionato…";
                    status="Ripristino non confermato. Verifica le firme di KernAid e lo stato del file prima di riprovare.";
                    try {
                        var result=await Task.Run(()=>MaintenanceLink.WithSignedPair(()=>ClamQuarantine.Restore(selected.Id,cts.Token)));
                        if(result!=null && result.Id==selected.Id)status=result.State=="Restored"?
                            "Ripristino verificato. Il file è tornato nella posizione originale.":result.Summary;
                    } catch {}
                    if(!closing && cts.IsCancellationRequested)MessageBox.Show(MainWindow,status,"KernAid · Quarantena");
                }
            } finally {active=null;cts.Dispose();if(!closing){Wait(false);ModeChanged();}}
        }
#endif

        async Task<Evidence> CollectSoftware(CancellationToken token)
        {
            Text("State").Text="Controllo la raggiungibilità di Windows Update…";
            return await Task.Run(()=>Workers.Run("wu_probe",true,token),token);
        }

        void RecordScan(CaseFile c,ClamResult result,int scope,IsolationOutcome report)
        {
            string isolation=report==null?"":report.Describe(result.Detected);
            var reading=BenchPolicy.ScanResult(result,isolation);
            reading.Summary=(scope==2?"Unità fisse · ":scope==1?"Cartella · ":"File · ")+reading.Summary;
            c.Activity.Add(reading.Summary);
            c.Items.RemoveAll(e=>e.Id=="clam_scan");
            c.Items.Add(reading);
            c.BenchNote=reading.Summary;
            if(scope!=0 && result.Status!="unavailable")sweepResults.Add(reading,result);
            c.Functional=false;
            scanFindings.Remove(c);
            if(result.Status=="detected") {
                scanHold=c;
                bool allIsolated=scope==1 && result.Detected>0 && !result.Partial && result.Skipped==0 &&
                    result.Roots==1 && result.Scanned>=result.Detected && report!=null &&
                    report.Isolated==result.Detected && report.Uncertain==0 && report.Reason=="";
                isolatedScan=allIsolated?reading:null;
                scanNotice=allIsolated?
                    "Al termine della scansione tutti i file segnalati erano in quarantena. Verifica lo stato attuale in Strumenti › Quarantena.":
                    "ClamAV ha segnalato possibili minacce. Non aprire i file. Verifica i rilevamenti e l’esito prima di proseguire.";
                if(!String.IsNullOrEmpty(result.LocalFindings))scanFindings.Add(c,result.LocalFindings);
            } else if(scanHold==c) {
                isolatedScan=null;
                scanNotice="Manutenzione sospesa per un rilevamento precedente. La nuova scansione riguarda solo i file esaminati."+
                    (MaintenanceLink.Included?" Controlla lo stato dei file in Strumenti › Quarantena.":"");
            }
        }

        async void ScanSelected(CaseFile c,int scope=0)
        {
            if(active!=null || closing || !currentWork.Contains(c) || c.Topic!="protection" || c.Archived || c.Superseded || supportWarning)return;
            if(!ClamScanner.Available) {
                c.BenchNote="ClamAV non disponibile. Estrai tutto lo ZIP in una nuova cartella e avvia KernAid.exe.";
                RefreshSummary();
                return;
            }
            string path=null;
            string handling="Nessuna modifica o quarantena.";
#if !KERNAID_DIAGNOSIS_ONLY
            bool isolate=scope==1 && FolderIsolation(c),ask=AskChecks;
#endif
            if(scope==0) {
                var pick=new Microsoft.Win32.OpenFileDialog {Title="ClamAV · un file locale fino a 64 MiB",CheckFileExists=true,
                    Multiselect=false,DereferenceLinks=false,RestoreDirectory=true};
                if(pick.ShowDialog(MainWindow)!=true)return;
                path=pick.FileName;
            } else if(scope==1) {
#if KERNAID_DIAGNOSIS_ONLY
                return;
#else
                handling=FolderNotice(isolate,ask);
                path=SelectScanFolder(isolate,ask);
                if(String.IsNullOrEmpty(path))return;
#endif
            } else if(scope!=2)return;
            string coverage=scope==0?"File selezionato.":(scope==1?"Cartella e sottocartelle.":"Tutte le unità fisse locali. La scansione può durare ore.")+
                " Solo file accessibili fino a 64 MiB. Le esclusioni saranno conteggiate.";
            var decision=BenchPolicy.ScanUpdate(Mode,c.Mode,AskChecks,LocalOnly,()=>{
                var response=MessageBox.Show(MainWindow,coverage+" I contenuti restano sul PC. "+handling+"\n\nSì · aggiorna automaticamente le definizioni se necessario. FreshClam contatterà ClamAV.\nNo · usa solo le firme presenti.\nAnnulla · torna al lavoro senza scansione.\n\nCon firme più vecchie di sette giorni la scansione è sospesa.",
                    "ClamAV · aggiornare se necessario?",MessageBoxButton.YesNoCancel,MessageBoxImage.Question,MessageBoxResult.No);
                if(response==MessageBoxResult.Cancel || response==MessageBoxResult.None)return null;
                return response==MessageBoxResult.Yes;
            });
            if(!decision.HasValue || closing)return;
            var cts=active=new CancellationTokenSource();
            Text("State").Text="ClamAV · "+(decision.Value?"verifico e aggiorno le firme se necessario. ":"uso le firme locali. ")+coverage;
            Wait(true);
            try {
                ShowScanProgress(c);
                bool allow=decision.Value;
                Action<string> progress=s=>UI(()=>{if(!closing && active==cts)Text("State").Text=s;});
                var result=await Task.Run(()=>scope==2?ClamScanner.ScanAll(allow,cts.Token,progress):
                    scope==1?ClamScanner.ScanFolder(path,allow,cts.Token,progress):ClamScanner.Scan(path,allow,cts.Token),cts.Token);
                if(closing)return;
                IsolationOutcome report=null;
#if !KERNAID_DIAGNOSIS_ONLY
                if(scope==1)report=await IsolateSelection(c,result,isolate,ask,cts);
                if(closing)return;
#endif
                RecordScan(c,result,scope,report);
            } catch(OperationCanceledException) {c.BenchNote="Scansione annullata. Nessun nuovo verdetto.";}
              catch {c.BenchNote="Scansione interrotta. Nessun nuovo verdetto.";}
            finally {
                active=null;cts.Dispose();
                if(!closing){Wait(false);ModeChanged();if(summary!=null)ShowReply(summary);}
            }
        }
    }
}
