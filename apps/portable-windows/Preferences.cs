using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Media;

namespace KernAid.Portable
{
    internal sealed partial class Desktop
    {
        // Only global, non-secret switches follow the USB. A job, a selection
        // for data copying and the session credential never follow it.
        Appearance appearance=Appearance.System;
        Sharing sharing=Sharing.Automatic;
        bool askChecks,changingAccess,wantAI=true,wantWeb=true;
        PreferenceFile preferences;
        bool preferenceError,saved;
        internal bool LocalOnly {get{return sharing==Sharing.Local;}}
        internal Sharing SharingMode {get{return sharing;}}
        internal bool AskChecks {get{return askChecks;}}

        string PreferenceStatus
        {
            get {
                if(preferenceError)return "Preferenze USB non disponibili. Solo questa sessione. Alla riapertura verifica Privacy.";
                if(preferences==null)return "Avvia da USB per conservare le preferenze.";
                return saved?"Preferenze sulla chiavetta. La chiave inserita resta in memoria.":
                    "Applica per salvare le preferenze sulla chiavetta.";
            }
        }

        internal void RestorePreferences(Func<PreferenceFile> source)
        {
            if(MainWindow.IsVisible || active!=null || closing)throw new InvalidOperationException();
            PreferenceValues values;
            try {
                preferences=source();
                if(preferences==null)return;
                values=preferences.Load();
                if(values==null)return;
                saved=true;
            } catch(Exception) {
                // Unreadable does not mean first run. Keep both networking
                // and maintenance off. Never overwrite an unknown file.
                preferences=null;preferenceError=true;
                values=new PreferenceValues {Privacy=Sharing.Local,Mode=WorkMode.Diagnosis,Confirm=true};
            }
            appearance=values.Style;Theme.Apply(appearance);
            sharing=values.Privacy;wantAI=values.Provider;wantWeb=values.Web;askChecks=values.Confirm;
            Find<CheckBox>("Plan").IsChecked=values.Deep;
            WorkMode mode=MaintenanceLink.Included?values.Mode:WorkMode.Diagnosis;
            Find<RadioButton>(mode==WorkMode.Automatic?"Auto":mode==WorkMode.Assisted?"Assist":"Diagnose").IsChecked=true;
            RefreshAccess();
        }

        void SavePreferences()
        {
            if(preferences==null || changingAccess || active!=null || closing)return;
            try {
                preferences.Save(new PreferenceValues {Style=appearance,Privacy=sharing,Mode=Mode,
                    Confirm=askChecks,Provider=wantAI,Web=wantWeb,Deep=Find<CheckBox>("Plan").IsChecked==true});
                saved=true;preferenceError=false;
            } catch(Exception) {
                // A stale document, read-only media or a removed USB must
                // not fall back to writing AppData or the working directory.
                preferenceError=true;
            }
            RefreshAccess();
        }

        void ConfigureSharing()
        {
#if !KERNAID_CHAT_TRIAL
            RestorePreferences(PreferenceFile.Application);
            foreach(var name in new[]{"Diagnose","Assist","Auto"})
                Find<RadioButton>(name).Click+=delegate{SavePreferences();};
            Find<CheckBox>("Plan").Click+=delegate{SavePreferences();};
#endif
            var ai=Find<CheckBox>("AI");
            var web=Find<CheckBox>("Web");
            ai.Click+=delegate{
                if(changingAccess || active!=null || LocalOnly)return;
                if(ai.IsChecked==true && !Ready)Preferences(3);
                else {wantAI=ai.IsChecked==true;SavePreferences();}
                RefreshAccess();
            };
            web.Click+=delegate{
                if(changingAccess || active!=null || LocalOnly)return;
                wantWeb=web.IsChecked==true;
                SavePreferences();
                RefreshAccess();
            };
            RefreshAccess();
        }

        void RefreshAccess()
        {
            changingAccess=true;
            try {
                var ai=Find<CheckBox>("AI");
                var web=Find<CheckBox>("Web");
                bool available=Ready;
                ai.IsEnabled=web.IsEnabled=!LocalOnly && active==null;
                ai.IsChecked=!LocalOnly && wantAI && available;
                web.IsChecked=!LocalOnly && wantWeb;
                string status=LocalOnly?"Solo locale":sharing==Sharing.Review?"Anteprima":"Privacy";
                Btn("Privacy").Content=status;
                Btn("Privacy").ToolTip=LocalOnly?"Nessun invio dai controlli della chat. Modifica privacy.":
                    sharing==Sharing.Review?"Chiedi conferma una volta per richiesta. Modifica privacy.":
                    "Invio automatico a GemRouter se attivo. Modifica privacy.";
                Text("ProfileLabel").Text=LocalOnly?"Solo locale":ai.IsChecked==true?"GemRouter":available?"AI disattivata":"Configura AI";
                Text("ProfileDetail").Text=LocalOnly?"Rete disattivata":ai.IsChecked!=true?
                    (web.IsChecked==true?"Web attivo":"AI e web disattivati"):
                    sharing==Sharing.Review?"Con anteprima":"Invio automatico";
                if(preferenceError)Text("ProfileDetail").Text="USB · Solo sessione";
                else if(saved)Text("ProfileLabel").Text+=" · USB";
                Btn("Profile").ToolTip="Impostazioni · Lavoro, privacy, aspetto e profilo GemRouter\n"+PreferenceStatus;
                Find<System.Windows.Shapes.Ellipse>("Light").Fill=Ink(ai.IsChecked==true?"#61E7CB":"#95ACBD");
                UpdateSuggestion();
            } finally {changingAccess=false;}
        }

        // Settings are frozen during a job, including the network retry path.
        internal void ApplyAccess(Sharing policy,bool model,bool web,bool confirm)
        {
            if(active!=null || !Enum.IsDefined(typeof(Sharing),policy))throw new InvalidOperationException();
            sharing=policy;wantAI=model;wantWeb=web;askChecks=confirm;
            RefreshAccess();
        }

        static Border SettingCard(string title,string description,UIElement choice)
        {
            var panel=new StackPanel();
            panel.Children.Add(Label(title,15,"#19354C",true));
            if(choice!=null) {
                var block=new Border{Child=choice,Margin=new Thickness(0,10,0,0)};
                panel.Children.Add(block);
            }
            if(description.Length>0) {
                var note=Label(description,13,"#506576");
                note.Margin=new Thickness(0,8,0,0);panel.Children.Add(note);
            }
            return new Border{Child=panel,Padding=new Thickness(16,9,16,10),Margin=new Thickness(0,0,0,8),
                Background=Ink("#FFFFFF"),BorderBrush=Ink("#D8E3EB"),BorderThickness=new Thickness(1),CornerRadius=new CornerRadius(12)};
        }

        Border Segments(string id,string[] titles,int value,Action<int> change)
        {
            var panel=new UniformGrid{Columns=titles.Length};
            for(int i=0;i<titles.Length;i++) {
                int index=i;
                var entry=new RadioButton {Name=id+i,GroupName=id,Content=titles[i],
                    Style=(Style)MainWindow.FindResource("Mode"),IsChecked=value==i};
                System.Windows.Automation.AutomationProperties.SetName(entry,titles[i]);
                entry.Checked+=delegate{change(index);};
                panel.Children.Add(entry);
            }
            return new Border{Background=Ink("#E7EFF4"),CornerRadius=new CornerRadius(10),Padding=new Thickness(2),Child=panel};
        }

        static CheckBox Toggle(string name,string title,bool initial)
        {
            return new CheckBox{Name=name,Content=title,IsChecked=initial,Foreground=Ink("#19354C"),Padding=new Thickness(6,0,0,0),
                VerticalContentAlignment=VerticalAlignment.Center,Margin=new Thickness(0,3,0,6)};
        }

        internal Window PreferencesWindow(int start)
        {
            DockPanel root;
            var w=Dialog("Impostazioni",650,out root);
            root.Margin=new Thickness(22,16,22,18);
            w.MinWidth=Math.Min(610,w.Width);
            var view=new ScrollViewer{VerticalScrollBarVisibility=ScrollBarVisibility.Auto,HorizontalScrollBarVisibility=ScrollBarVisibility.Disabled};
            var pages=new[] {new StackPanel(),new StackPanel(),new StackPanel(),new StackPanel()};
            var theme=appearance;
            var privacy=sharing;
            var mode=Mode;
            bool configured=Model.Configured();
            var remote=Toggle("UseProvider","GemRouter",wantAI && Ready);
            bool providerChanged=false;
            remote.Click+=delegate{providerChanged=true;};
            var web=Toggle("UseWeb","Ricerca su Microsoft Learn",wantWeb);
            var plan=Toggle("DeepChecks","Approfondisci la diagnosi",Find<CheckBox>("Plan").IsChecked==true);
            var ask=Toggle("AskChecks","Chiedi conferma",askChecks);
            var secret=new PasswordBox {Name="SessionKey",MaxLength=4096,Padding=new Thickness(9),
                Background=Ink("#F5F8FB"),BorderBrush=Ink("#D8E3EB"),Foreground=Ink("#19354C")};
            System.Windows.Automation.AutomationProperties.SetName(secret,"Chiave GemRouter per questa sessione");
            var forget=Toggle("ForgetKey","Dimentica la chiave inserita in questa sessione",false);
            forget.Visibility=String.IsNullOrEmpty(manual)?Visibility.Collapsed:Visibility.Visible;
            var onlineHint=Label("",13,"#506576");onlineHint.Margin=new Thickness(0,6,0,0);
            Action describe=delegate {
                remote.IsEnabled=web.IsEnabled=privacy!=Sharing.Local;
                onlineHint.Text=privacy==Sharing.Local?"Solo locale sospende AI, ricerca web, ricerche online di Windows Update e aggiornamento delle firme dalla chat.":
                    privacy==Sharing.Review?"Con GemRouter attivo esaminerai la domanda una volta per richiesta, anche con più controlli.":
                    "Con GemRouter attivo la domanda, le misure aggregate e i riferimenti vengono inviati senza anteprima.";
            };
            var navbar=Segments("Page",new[]{"Lavoro","Privacy","Aspetto","GemRouter"},start,i=>{
                view.Content=pages[i];view.ScrollToTop();
            });
            Top(root,navbar);
            var modeSelector=Segments("Work",new[]{"Diagnosi","Assistita","Full Auto"},(int)mode,i=>mode=(WorkMode)i);
            pages[0].Children.Add(SettingCard("Modalità di lavoro",MaintenanceLink.Included?
                "Full Auto esegue le riparazioni supportate quando chiedi di intervenire. In Assistita scegli i passaggi. Diagnosi è in sola lettura.":
                "Questa edizione esegue soltanto controlli diagnostici.",modeSelector));
            pages[0].Children.Add(SettingCard("Ricerche e manutenzione",
                "In Full Auto, esamina i piani prima delle riparazioni, le ricerche di Windows Update e l’aggiornamento delle firme. Le eliminazioni richiedono sempre conferma.",ask));
            pages[0].Children.Add(SettingCard("Analisi", "Esegui fino a quattro gruppi di controlli aggiuntivi per ambito.",plan));

            var disclosure=new StackPanel();
            disclosure.Children.Add(Segments("PrivacyMode",new[]{"Invio automatico","Chiedi conferma","Solo locale"},(int)privacy,i=>{
                privacy=(Sharing)i;describe();
            }));
            disclosure.Children.Add(onlineHint);
            pages[1].Children.Add(SettingCard("Dati e rete","",disclosure));
            var sources=new StackPanel();sources.Children.Add(remote);sources.Children.Add(web);
            pages[1].Children.Add(SettingCard("Servizi della chat",
                "La ricerca web usa argomento ed eventuali codici di errore. I file e le immagini scelti nei pannelli restano sul PC. Evita nomi, credenziali e dati dei clienti nella domanda.",sources));
            pages[1].Children.Add(SettingCard("Sul PC del cliente",
                "Solo locale riguarda i controlli della chat. I programmi e i collegamenti aperti manualmente hanno impostazioni proprie.",null));
            describe();

            pages[2].Children.Add(SettingCard("Tema","Sistema segue la preferenza di Windows. Le modifiche sono visibili in anteprima.",
                Segments("Style",new[]{"Sistema","Chiaro","Scuro"},(int)theme,i=>{theme=(Appearance)i;Theme.Apply(theme);})));
            var example=new StackPanel();
            example.Children.Add(Label("Rete e Wi-Fi",17,"#19354C",true));
            example.Children.Add(Label("Controllo di indirizzo IP, gateway e DNS",14,"#506576"));
            example.Children.Add(new Border{CornerRadius=new CornerRadius(8),HorizontalAlignment=HorizontalAlignment.Left,
                Background=Ink("#DAF4EF"),Padding=new Thickness(10,6,10,6),Margin=new Thickness(0,12,0,0),
                Child=Label("✓   Controllo completato",13,"#086F67",true)});
            pages[2].Children.Add(SettingCard("Anteprima","",example));

            pages[3].Children.Add(SettingCard("Profilo GemRouter",Model.Name+"   ·   gemr.airewardrop.xyz",
                Label(!String.IsNullOrEmpty(manual)?"Chiave di sessione attiva":configured?"Profilo privato disponibile":"Nessun profilo disponibile",14,"#086F67",true)));
            var keys=new StackPanel();keys.Children.Add(secret);keys.Children.Add(forget);
            pages[3].Children.Add(SettingCard("Chiave per questa sessione",
                "Lascia vuoto per mantenere il profilo attuale. La nuova chiave resta solo in memoria fino alla chiusura dell’app.",keys));
            if(configured)pages[3].Children.Add(SettingCard("Cartella privata",
                "Chi ha accesso alla cartella può riutilizzare il profilo di test. Non distribuirla ai clienti.",null));
            var footer=new DockPanel{Margin=new Thickness(0,10,0,0)};
            DockPanel.SetDock(footer,Dock.Bottom);root.Children.Add(footer);
            var buttons=new StackPanel{Orientation=Orientation.Horizontal};DockPanel.SetDock(buttons,Dock.Right);footer.Children.Add(buttons);
            var hint=Label(PreferenceStatus,12,preferenceError?"#954616":"#506576");
            hint.Margin=new Thickness(0,0,9,0);footer.Children.Add(hint);
            var cancel=ControlButton("Annulla",()=>w.Close());cancel.IsCancel=true;buttons.Children.Add(cancel);
            var apply=ControlButton("Applica",()=>{
                string next=secret.Password.Trim();
                if(next.Length==0 && forget.IsChecked!=true)next=manual;
                if(privacy!=Sharing.Local && remote.IsChecked==true && !configured && String.IsNullOrEmpty(next) && forget.IsChecked!=true) {
                    hint.Text="Inserisci la chiave nella sezione GemRouter.";hint.Foreground=Ink("#954616");return;
                }
                bool use=remote.IsChecked==true || secret.Password.Trim().Length>0;
                // Merely opening Appearance in a copy without a key must not
                // switch off the technician's AI preference in the private copy.
                if(!Ready && !providerChanged && String.IsNullOrEmpty(next))use=wantAI;
                manual=next;secret.Clear();
                appearance=theme;
                ApplyAccess(privacy,use,web.IsChecked==true,ask.IsChecked==true);
                Find<CheckBox>("Plan").IsChecked=plan.IsChecked;
                Find<RadioButton>(mode==WorkMode.Automatic?"Auto":mode==WorkMode.Assisted?"Assist":"Diagnose").IsChecked=true;
                ModeChanged();RefreshReplies();SavePreferences();w.Close();
            },"Primary");
            apply.Name="ApplyPreferences";apply.Margin=new Thickness(10,0,0,0);buttons.Children.Add(apply);
            view.Content=pages[start];root.Children.Add(view);
            w.Closed+=delegate {secret.Clear();Theme.Apply(appearance);};
            return w;
        }
        void Preferences(int page)
        {
            if(active!=null || closing)return;
            PreferencesWindow(page).ShowDialog();
            Prompt.Focus();
        }
    }
}
