using System;
using System.Collections.Generic;
using System.Linq;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;

namespace KernAid.Portable
{
    internal sealed partial class Desktop
    {
        // Only the local report templates define headings. Paragraph text
        // is never parsed as XAML, HTML, hyperlinks or executable markup.
        static readonly HashSet<string> Headings=new HashSet<string>(StringComparer.Ordinal) {
            "Riscontro locale","Evidenze del controllo","Ipotesi da verificare","Prossimo passo",
            "Come verificarlo","Controlli da approfondire","Verifica finale","Controlli disponibili sul PC",
            "Controlli in ordine di priorità suggerito dall’AI","Stato di rete rilevato sul PC"
        };

        internal static RichTextBox ReplyBody(string text)
        {
            var doc=new FlowDocument {PagePadding=new Thickness(0),FontFamily=new FontFamily("Segoe UI"),
                FontSize=14.5,Foreground=Ink("#203C51"),TextAlignment=TextAlignment.Left};
            bool gap=false;
            foreach(string raw in text.Replace("\r\n","\n").Replace('\r','\n').Split('\n')) {
                if(String.IsNullOrWhiteSpace(raw)){gap=true;continue;}
                bool heading=Headings.Contains(raw) && (gap || doc.Blocks.Count==0);
                var p=new Paragraph(new Run(raw)) {Margin=new Thickness(0,doc.Blocks.Count==0?0:heading?13:gap?9:0,0,heading?4:1),
                    LineHeight=heading?23:21};
                if(heading) {
                    p.FontWeight=FontWeights.SemiBold;
                    p.FontSize=16;
                    p.Foreground=Ink("#145B65");
                }
                doc.Blocks.Add(p);
                gap=false;
            }
            var body=new RichTextBox(doc) {IsReadOnly=true,IsUndoEnabled=false,IsDocumentEnabled=false,
                AllowDrop=false,IsTabStop=false,BorderThickness=new Thickness(0),Padding=new Thickness(0),
                Background=Brushes.Transparent,VerticalScrollBarVisibility=ScrollBarVisibility.Disabled,
                HorizontalScrollBarVisibility=ScrollBarVisibility.Disabled,Margin=new Thickness(0,6,0,2)};
            AutomationProperties.SetName(body,"Dettagli della risposta");
            // Let the outer transcript handle the mouse wheel even over selectable text.
            body.PreviewMouseWheel+=(s,e)=>{
                if(e.Handled || Keyboard.Modifiers!=ModifierKeys.None)return;
                var parent=VisualTreeHelper.GetParent(body) as UIElement;
                if(parent==null)return;
                e.Handled=true;
                parent.RaiseEvent(new MouseWheelEventArgs(e.MouseDevice,e.Timestamp,e.Delta) {
                    RoutedEvent=UIElement.MouseWheelEvent,Source=parent});
            };
            return body;
        }

        // A suggestion is an ephemeral preview, separate from Prompt.Text,
        // reports, the model and the operation broker. Tab only copies text.
        CaseFile suggestionSource, dismissedSource, acceptedSource;
        string acceptedText;
        Sharing acceptedPrivacy;
        bool acceptedConfirm;
        DispatcherTimer suggestionExpiry;
        bool SuggestionVisible {get{return Find<DockPanel>("Suggestion").Visibility==Visibility.Visible;}}

        string CurrentDraft(out CaseFile source)
        {
            source=null;
            if(active!=null || closing || Last==null || !currentWork.Contains(Last) || Mode!=Last.Mode ||
                incomplete || backupPending || supportWarning || restoreRequired!=null || MediaSelected ||
                currentWork.Any(c=>c.Mode!=Mode || c.CaseId!=Last.CaseId || c.CopiedFiles!=0 || c.Functional ||
                    c.Verified || c.Receipt!="" || WorkReceipt(c)!="" || !WorkOrder.Fresh(c,DateTime.UtcNow) ||
                    String.IsNullOrWhiteSpace(c.Question) || Agent.Sensitive(c.Question) || BenchPolicy.NeedsImage(c.Question)))return "";
            // A model may expand diagnostics, but cannot nominate a new action.
            var requested=new WorkOrder(Last.Question,Mode,"",false);
            if(requested.Limited || requested.Backup)return "";
            if(CanMaintain && ServicePair.Offer(currentWork,Last,DateTime.UtcNow)) {
                if(dismissedSource==Last)return "";
                source=Last;
                return ServicePair.Draft;
            }
            foreach(string topic in requested.Topics) {
                var item=currentWork.FirstOrDefault(c=>c.Topic==topic && c.Question==Last.Question);
                if(item==null || item==dismissedSource || item.ExecutionLog!="")continue;
                var next=NextAction.For(item,!LocalOnly,Mode==WorkMode.Automatic && CanMaintain && currentWork.Count==1);
                if(String.IsNullOrWhiteSpace(next.Draft))continue;
                if(next.Draft==NextAction.ScanPrompt && (item.Topic!="protection" || !ClamScanner.Available))continue;
                if(next.Draft==NextAction.DriverPrompt && (item.Topic!="drivers" || LocalOnly || Mode==WorkMode.Diagnosis))continue;
                source=item;
                return next.Draft;
            }
            return "";
        }

        void ResetSuggestion()
        {
            dismissedSource=null;
            if(acceptedSource!=null) {
                acceptedSource=null;
                if(Prompt.Text==acceptedText)Prompt.Clear();
            }
            ShowSuggestion(null,"");
        }

        void ShowSuggestion(CaseFile item,string draft)
        {
            suggestionSource=item;
            var panel=Find<DockPanel>("Suggestion");
            Text("SuggestText").Text=draft;
            panel.Visibility=item==null?Visibility.Collapsed:Visibility.Visible;
            Text("Hint").Visibility=item==null && Prompt.Text.Length==0?Visibility.Visible:Visibility.Collapsed;
            AutomationProperties.SetHelpText(Prompt,item==null?"":"Tab per inserire. Esc per ignorare. "+draft);
            if(item!=null) {
                Text("SuggestLabel").Text="Passo suggerito   ·   "+(draft==ServicePair.Draft?"Stampa e ricerca":TopicTitle(item));
                AutomationProperties.SetName(Btn("InsertSuggestion"),"Inserisci senza inviare. "+draft);
            }
            if(suggestionExpiry!=null)suggestionExpiry.Stop();
            if(currentWork.Count>0 && (item!=null || acceptedSource!=null)) {
                if(suggestionExpiry==null) {
                    suggestionExpiry=new DispatcherTimer(DispatcherPriority.Background,MainWindow.Dispatcher);
                    suggestionExpiry.Tick+=delegate { UpdateSuggestion(); };
                    MainWindow.Closed+=delegate { suggestionExpiry.Stop(); };
                }
                double ms=(currentWork.Min(c=>c.ObservedUtc).AddMinutes(15)-DateTime.UtcNow).TotalMilliseconds;
                suggestionExpiry.Interval=TimeSpan.FromMilliseconds(Math.Max(100,Math.Min(900000,ms+50)));
                suggestionExpiry.Start();
            }
            PreviewScope();
        }

        void DraftChanged()
        {
            if(acceptedSource!=null && Prompt.Text!=acceptedText)acceptedSource=null;
            if(Prompt.Text.Length>0)ShowSuggestion(null,"");
            else UpdateSuggestion();
        }

        bool SameSuggestion(CaseFile item,string draft)
        {
            return item!=null && item==acceptedSource && draft==acceptedText && Prompt.Text==acceptedText &&
                acceptedPrivacy==sharing && acceptedConfirm==askChecks;
        }

        void UpdateSuggestion()
        {
            if(Prompt.Text.Length>0 && acceptedSource==null){ShowSuggestion(null,"");return;}
            CaseFile item;
            string draft=CurrentDraft(out item);
            if(acceptedSource!=null && !SameSuggestion(item,draft)) {
                acceptedSource=null;
                if(Prompt.Text==acceptedText){Prompt.Clear();return;}
            }
            if(Prompt.Text.Length==0)ShowSuggestion(item,draft);
            else ShowSuggestion(null,"");
        }

        bool SuggestionKey(Key key)
        {
            if(!SuggestionVisible || Prompt.Text.Length!=0)return false;
            if(key==Key.Tab){AcceptSuggestion();return true;}
            if(key!=Key.Escape)return false;
            dismissedSource=suggestionSource;
            ShowSuggestion(null,"");
            return true;
        }

        void AcceptSuggestion()
        {
            if(!SuggestionVisible || Prompt.Text.Length!=0)return;
            CaseFile item;
            string draft=CurrentDraft(out item);
            if(item==null || item!=suggestionSource || draft!=Text("SuggestText").Text){UpdateSuggestion();return;}
            acceptedSource=item;acceptedText=draft;acceptedPrivacy=sharing;acceptedConfirm=askChecks;
            Prompt.Text=draft;
            Prompt.CaretIndex=draft.Length;
            Prompt.Focus();
        }

        // An edited suggestion is just regular input. Special actions inherit
        // the existing scan/driver paths only for an exact, current draft.
        bool SubmitSuggestion()
        {
            if(acceptedSource==null)return false;
            CaseFile item;
            string draft=CurrentDraft(out item);
            if(!SameSuggestion(item,draft)){UpdateSuggestion();return true;}
            acceptedSource=null;
            if(draft==NextAction.DriverPrompt) {
                Begin(draft,true,false,item);
                return true;
            }
            if(draft==NextAction.ScanPrompt) {
                Prompt.Clear();
                ScanSelected(item,2);
                return true;
            }
            return false;
        }
    }
}
