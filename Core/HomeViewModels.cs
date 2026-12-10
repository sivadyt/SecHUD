using System;
using System.IO;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Input;

namespace SecHUD
{
    /// <summary>One stop on the "way in" line across the top of Home.</summary>
    public class StationViewModel : Observable
    {
        private string name = "";
        private string state = "";
        private string level = "idle";

        public string Name { get { return name; } set { Set(ref name, value); } }
        public string State { get { return state; } set { Set(ref state, value); } }
        /// <summary>idle, ok, caution or act. Sets the colour of the marker and the text.</summary>
        public string Level { get { return level; } set { if (Set(ref level, value)) Raise("IsFlagged"); } }
        public bool IsFlagged { get { return level == "caution" || level == "act"; } }
    }

    /// <summary>One alert placard on Home.</summary>
    public class CardViewModel
    {
        public CardViewModel(MainViewModel owner, AlertCard card)
        {
            Card = card;
            PrimaryCommand = new RelayCommand(o => owner.RunCard(card, card.Primary));
            SecondaryCommand = new RelayCommand(o => owner.RunCard(card, card.Secondary));
            ThirdCommand = new RelayCommand(o => owner.RunCard(card, card.Third));
            CopyCommand = new RelayCommand(o => owner.CopyCard(card));
            LookupCommand = new RelayCommand(o => owner.LookUpCard(card));
            ShowCommand = new RelayCommand(o => owner.RunCard(card, "show"));
            ExplainCommand = new RelayCommand(o => owner.ExplainCard(card));
            ScanFileCommand = new RelayCommand(o => owner.ScanCardFile(card));
            CheckOnlineCommand = new RelayCommand(o => owner.CheckCardFileOnline(card));
        }

        public AlertCard Card { get; private set; }
        public string Level { get { return Card.Level; } }
        public string Tag { get { return Card.Tag; } }
        public string When { get { return MainViewModel.FriendlyTime(Card.When, DateTime.Now); } }
        public string Title { get { return Card.Title; } }
        public string What { get { return Card.What; } }
        public string Why { get { return Card.Why; } }
        public string Do { get { return Card.Do; } }
        public string PrimaryLabel { get { return Card.PrimaryLabel; } }
        public string SecondaryLabel { get { return Card.SecondaryLabel; } }
        public string ThirdLabel { get { return Card.ThirdLabel; } }
        public bool HasSecondary { get { return Card.Secondary.Length > 0; } }
        public bool HasThird { get { return Card.Third.Length > 0; } }
        public bool HasLookup { get { return Card.LookupQuery.Length > 0; } }
        public bool HasShow { get { return Card.Show.Length > 0 && Card.Primary != "show" && Card.Secondary != "show"; } }
        /// <summary>True when the finding is about one program file, which Defender can scan and VirusTotal can look up.</summary>
        public bool HasFile { get { return Card.FilePath.Length > 0; } }
        /// <summary>True when the placard uses a word from the glossary ("port", "signed", "router"...).</summary>
        public bool HasWords { get { return Guide.WordsIn(Guide.CardText(Card)).Count > 0; } }
        public ICommand ExplainCommand { get; private set; }
        public ICommand ScanFileCommand { get; private set; }
        public ICommand CheckOnlineCommand { get; private set; }
        public ICommand PrimaryCommand { get; private set; }
        public ICommand SecondaryCommand { get; private set; }
        public ICommand ThirdCommand { get; private set; }
        public ICommand CopyCommand { get; private set; }
        public ICommand LookupCommand { get; private set; }
        public ICommand ShowCommand { get; private set; }
    }

    /// <summary>One open door under a device in the device list.</summary>
    public class DoorViewModel
    {
        public DoorViewModel(MainViewModel owner, DoorRow row)
        {
            Row = row;
            HowToCommand = new RelayCommand(o => owner.ShowDoorHelp(row));
        }

        public DoorRow Row { get; private set; }
        public string Name { get { return Row.Name; } }
        public string PortsText { get { return Row.PortsText; } }
        public string What { get { return Row.What; } }
        public string Reach { get { return Row.Reach; } }
        public bool Internet { get { return Row.Internet; } }
        public string Verdict { get { return Row.Verdict; } }
        public string VerdictText { get { return Row.VerdictText; } }
        public bool HasHowTo { get { return !string.IsNullOrEmpty(Row.HowTo); } }
        public ICommand HowToCommand { get; private set; }
    }

    /// <summary>One line of "What Recommended turns on" in Settings.</summary>
    public class PresetRowViewModel
    {
        public string Title { get; set; }
        public string Detail { get; set; }
        public bool IsOn { get; set; }
        public string StateText { get; set; }
    }

    /// <summary>One line of "Earlier" on Home.</summary>
    public class RecentViewModel
    {
        public string Time { get; set; }
        public string Text { get; set; }
        public string Tag { get; set; }
        public bool NeedsYou { get; set; }
    }

    /// <summary>The Home screen, the door explanations and the Recommended / Custom choice.</summary>
    public partial class MainViewModel
    {
        private const int RecentShown = 6;

        private bool homeStale;
        private string homeSignature = "";
        private string homeTitle = "Running the first scan.";
        private string homeSub = "This takes a minute or two. Whatever it finds first becomes your normal.";
        private string lastFullText = "";
        private bool hasCards;
        private bool isRecommended = true;
        private string modeNote = "";

        public ObservableCollection<CardViewModel> Cards { get; private set; }
        public ObservableCollection<StationViewModel> Stations { get; private set; }
        public ObservableCollection<RecentViewModel> Recent { get; private set; }
        public ObservableCollection<PresetRowViewModel> PresetRows { get; private set; }

        public ICommand UseRecommendedCommand { get; private set; }
        public ICommand UseCustomCommand { get; private set; }
        public ICommand SavePhoneCommand { get; private set; }
        public ICommand ToggleAdminCommand { get; private set; }

        /// <summary>
        /// Set by the window: starts SecHUD again with Windows' permission prompt and closes this copy.
        /// Returns "" when the new copy is starting, Elevation.Declined when the user said no, or what went wrong.
        /// </summary>
        public Func<string> RestartAsAdmin { get; set; }

        private bool adminMode;
        private string adminStatus = "";
        /// <summary>True when the administrator mode switch is on.</summary>
        public bool AdminMode { get { return adminMode; } private set { if (Set(ref adminMode, value)) Raise("AdminButton"); } }
        public string AdminStatus { get { return adminStatus; } private set { Set(ref adminStatus, value); } }
        public string AdminButton { get { return adminMode ? "Turn off" : "Turn on"; } }
        public ICommand GoCommand { get; private set; }
        public ICommand ApproveEverythingCommand { get; private set; }

        /// <summary>Set by the window: switches to another part of the app ("devices", "router", "settings" and so on).</summary>
        public Action<string> Navigate { get; set; }
        /// <summary>Set by the window: puts text on the clipboard.</summary>
        public Action<string> CopyToClipboard { get; set; }

        public string HomeTitle { get { return homeTitle; } private set { Set(ref homeTitle, value); } }
        public string HomeSub { get { return homeSub; } private set { Set(ref homeSub, value); } }
        public bool HasCards { get { return hasCards; } private set { if (Set(ref hasCards, value)) Raise("NoCards"); } }
        public bool NoCards { get { return !hasCards; } }
        public bool HasRecent { get { return Recent.Count > 0; } }

        public bool IsRecommended { get { return isRecommended; } private set { if (Set(ref isRecommended, value)) { Raise("IsCustom"); Raise("CustomNote"); } } }
        public bool IsCustom { get { return !isRecommended; } }
        /// <summary>The small line on the Recommended plate: "This is what you have now" or how to switch.</summary>
        public string ModeNote { get { return modeNote; } private set { Set(ref modeNote, value); } }
        public bool PhoneAlertsOn { get { return config.DiscordWebhookProtected.Length > 0; } }
        /// <summary>The small line on the Custom plate.</summary>
        public string CustomNote { get { return isRecommended ? "Switch to Custom" : "This is what you have now"; } }

        /// <summary>The live watch state for the top bar, as a short sentence.</summary>
        public string LiveShort
        {
            get
            {
                string status = LiveStatus ?? "";
                // After each live check the status gains a tail ("LIVE WATCH ON | CHECKED 13:50:12 (PORTS)"), so match the start.
                if (status.StartsWith("LIVE WATCH ON", StringComparison.Ordinal)) return "Live watch on";
                if (status.StartsWith("LIVE WATCH IS OFF", StringComparison.Ordinal)) return "Live watch off";
                if (status.StartsWith("LIVE WATCH COULD NOT", StringComparison.Ordinal)) return "Live watch could not start";
                return "Live watch starts after the first scan";
            }
        }

        public string WatchingText { get { return "Watching " + Environment.MachineName + " and its home network"; } }
        public string BuiltText { get { return "SecHUD " + Updater.CurrentVersion.ToString(3) + ", built by sivadyt"; } }

        private void InitHome()
        {
            Cards = new ObservableCollection<CardViewModel>();
            Recent = new ObservableCollection<RecentViewModel>();
            PresetRows = new ObservableCollection<PresetRowViewModel>();
            Stations = new ObservableCollection<StationViewModel>();
            foreach (StationInfo s in Guide.Stations(null, false, 0, 0, true, false, 0))
                Stations.Add(new StationViewModel { Name = s.Name, State = s.State, Level = s.Level });

            UseRecommendedCommand = new RelayCommand(o => UseRecommended());
            UseCustomCommand = new RelayCommand(o => UseCustom());
            SavePhoneCommand = new RelayCommand(o => { if (SaveSettingsCore(false, true)) RefreshMode(); });
            ToggleAdminCommand = new RelayCommand(o => ToggleAdmin());
            GoCommand = new RelayCommand(o => Go(o as string));
            ApproveEverythingCommand = new RelayCommand(o => RunCard(new AlertCard { Kind = "check" }, "approve-all"));
            InitCare();
            InitPcCare();
            InitDrivers();
            RefreshAdmin();
        }

        private void Go(string where)
        {
            if (string.IsNullOrEmpty(where)) return;
            Action<string> handler = Navigate;
            if (handler != null) handler(where);
        }

        /// <summary>An approval was clicked: the row totals from the last scan are out of date until the next one lands.</summary>
        private void MarkHomeStale()
        {
            homeStale = true;
            RebuildHome();
        }

        /// <summary>The facts behind Home, read from what the lists show right now.</summary>
        internal CardFacts CollectFacts()
        {
            var facts = new CardFacts { Maker = Vendors.Lookup };
            if (lastResult == null) return facts;

            facts.Elevated = lastResult.Elevated && !homeStale;
            facts.UnknownDevices = Devices.Where(d => d.IsUnknown && !d.Guest)
                .Select(d => new DeviceRecord { Mac = d.Mac, Ip = d.Ip, Name = d.Name }).ToList();

            var newPorts = new HashSet<int>(Ports.Where(p => p.IsNew).Select(p => p.Port));
            facts.NewPorts = (lastResult.Ports ?? new List<PortInfo>()).Where(p => newPorts.Contains(p.Port)).ToList();

            var newAutoruns = new HashSet<string>(Autoruns.Where(a => a.IsNew).Select(a => a.Key));
            facts.NewAutoruns = (lastResult.Autoruns ?? new List<AutorunItem>()).Where(a => newAutoruns.Contains(a.Key)).ToList();

            facts.NewForwards = Forwards.Where(f => f.IsNew && f.Info != null).Select(f => f.Info).ToList();
            facts.OpenDetections = allEvents.Where(e => e.IsOpen)
                .Select(e => new EventEntry { Ts = e.Ts, Msg = e.RawMessage, Technique = e.Technique, Severity = e.IsHigh ? "high" : "medium" })
                .Reverse().ToList();
            facts.PcRows = lastResult.PcRows ?? new List<CheckRow>();
            facts.NetRows = lastResult.NetRows ?? new List<CheckRow>();
            return facts;
        }

        /// <summary>Redraws Home from the lists. Cheap, so it runs after every scan and every click that changes a flag.</summary>
        private void RebuildHome()
        {
            if (Cards == null) return; // still constructing
            bool scanned = lastResult != null;
            List<AlertCard> cards = Guide.BuildCards(CollectFacts());

            if (scanned && !lastResult.IsQuick) lastFullText = lastResult.Time.ToString("h:mm tt", CultureInfo.InvariantCulture);
            HomeTitle = Guide.Headline(cards.Count, scanned);
            HomeSub = Guide.Subline(cards, scanned, lastFullText);

            RouterSnapshot router = scanned ? lastResult.Router : null;
            List<StationInfo> stations = Guide.Stations(cards, scanned,
                Devices.Count(d => !d.Guest), Devices.Count(d => d.Guest),
                config.WatchRouter, router != null && router.Found, router == null ? 0 : router.Forwards.Count);
            for (int i = 0; i < stations.Count && i < Stations.Count; i++)
            {
                Stations[i].Name = stations[i].Name;
                Stations[i].State = stations[i].State;
                Stations[i].Level = stations[i].Level;
            }

            // The placards are only rebuilt when they changed, so a button being pressed is never pulled away.
            string signature = string.Join("\n", cards.Select(c => c.Kind + "|" + c.Level + "|" + c.Title + "|" + c.What + "|" + string.Join(",", c.Keys)));
            if (signature != homeSignature)
            {
                homeSignature = signature;
                Cards.Clear();
                foreach (AlertCard card in cards) Cards.Add(new CardViewModel(this, card));
            }
            HasCards = Cards.Count > 0;
            DetectionLimited = scanned && IsDetectionLimited(lastResult.PcRows);
        }

        private void RebuildRecent()
        {
            if (Recent == null) return;
            DateTime now = DateTime.Now;
            Recent.Clear();
            foreach (EventViewModel e in allEvents.Take(RecentShown))
            {
                Recent.Add(new RecentViewModel
                {
                    Time = FriendlyTime(e.Ts, now),
                    Text = Guide.Sentence(e.RawMessage),
                    NeedsYou = e.IsOpen,
                    Tag = e.IsOpen ? "Needs you" : (e.IsHigh ? "Alert" : "")
                });
            }
            Raise("HasRecent");
        }

        /// <summary>"3:34 PM" for today, "Yesterday" for yesterday, "Dec 8" before that. Empty when there is no time.</summary>
        public static string FriendlyTime(string iso, DateTime now)
        {
            DateTime when;
            if (string.IsNullOrEmpty(iso) || !DateTime.TryParse(iso, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out when)) return "";
            if (when.Date == now.Date) return when.ToString("h:mm tt", CultureInfo.InvariantCulture);
            if (when.Date == now.Date.AddDays(-1)) return "Yesterday";
            return when.ToString("MMM d", CultureInfo.InvariantCulture);
        }

        // ---- what the buttons on a placard do ----

        internal void RunCard(AlertCard card, string action)
        {
            if (card == null || string.IsNullOrEmpty(action)) return;
            switch (action)
            {
                case "approve":
                    ApproveCard(card);
                    break;
                case "remove":
                    DenyAutorun(Autoruns.FirstOrDefault(a => a.IsNew && card.Keys.Contains(a.Key)));
                    break;
                case "close":
                    DenyForwards(Forwards.Where(f => card.Keys.Contains(f.Key)).ToList());
                    break;
                case "ignore":
                    if (card.Kind == "port") TrustProgram(Ports.FirstOrDefault(p => p.CanTrust && card.Keys.Contains(p.Port.ToString(CultureInfo.InvariantCulture))));
                    else if (card.Kind == "forward") IgnoreForward(Forwards.FirstOrDefault(f => f.CanIgnore && card.Keys.Contains(f.Key)));
                    break;
                case "dismiss":
                    DismissDetection(allEvents.FirstOrDefault(e => e.IsOpen && card.Keys.Contains(e.Ts + "|" + e.RawMessage)));
                    break;
                case "show":
                    Go(card.Show);
                    break;
                case "security":
                    OpenPage("windowsdefender:");
                    break;
                case "approve-all":
                    string question = "Approve everything that is flagged right now?\n\n"
                        + "This accepts every flagged item as normal, not only this one. Use it after you changed your router, DNS or Wi-Fi yourself.";
                    if (Ask != null && Ask(question)) { var ignored = ScanAsync(true); }
                    break;
            }
        }

        private void ApproveCard(AlertCard card)
        {
            if (card.Kind == "device")
            {
                foreach (DeviceViewModel d in Devices.Where(d => d.IsUnknown && card.Keys.Contains(d.Mac)).ToList()) ApproveDevice(d);
            }
            else if (card.Kind == "port")
            {
                foreach (PortViewModel p in Ports.Where(p => p.IsNew && card.Keys.Contains(p.Port.ToString(CultureInfo.InvariantCulture))).ToList()) ApprovePort(p);
            }
            else if (card.Kind == "autorun")
            {
                foreach (AutorunViewModel a in Autoruns.Where(a => a.IsNew && card.Keys.Contains(a.Key)).ToList()) ApproveAutorun(a);
            }
            else if (card.Kind == "forward")
            {
                foreach (ForwardViewModel f in Forwards.Where(f => f.IsNew && card.Keys.Contains(f.Key)).ToList()) ApproveForward(f);
            }
        }

        /// <summary>Close several router forwards with one question. Used by "Close all" on a grouped placard.</summary>
        public async void DenyForwards(List<ForwardViewModel> forwards)
        {
            forwards = (forwards ?? new List<ForwardViewModel>()).Where(f => f != null && f.Info != null).ToList();
            if (forwards.Count == 0) return;
            if (forwards.Count == 1) { DenyForward(forwards[0]); return; }

            string name = forwards[0].Info.Description ?? "";
            string list = string.Join(", ", forwards.Select(f => f.Info.Protocol + " " + f.Info.ExternalPort));
            string question = "Close these " + forwards.Count + " ports on the router?\n\n" + list + (name.Length > 0 ? "\n(" + name + ")" : "") + "\n\n"
                + "They stop being reachable from the internet. If the program that asked for them is still running it may ask again. "
                + "To stop that for good, switch the feature off in the program itself (in Plex that is Settings, Remote Access).";
            if (Confirm == null || !Confirm(question)) return;

            try
            {
                var closed = new List<ForwardViewModel>();
                var failed = new List<string>();
                foreach (ForwardViewModel forward in forwards)
                {
                    ForwardInfo info = forward.Info;
                    string error = await Task.Run(() => Upnp.Deleter(info.Protocol, info.ExternalPort)) ?? "";
                    if (error.Length > 0) { failed.Add(info.Protocol + " " + info.ExternalPort + ": " + error); continue; }
                    await Task.Run(() => scanner.ForgetForward(info.Key));
                    if (lastResult != null && lastResult.Router != null) lastResult.Router.Forwards.Remove(info);
                    closed.Add(forward);
                }

                foreach (ForwardViewModel forward in closed) Forwards.Remove(forward);
                if (closed.Count > 0)
                {
                    AddEvents(new List<EventEntry>
                    {
                        new EventEntry { Ts = DateTime.Now.ToString("s"), Type = "deny", Severity = "info",
                            Msg = "denied " + closed.Count + " router forwards" + (name.Length > 0 ? " (" + name + ")" : "") + ": closed on the router" }
                    });
                }
                FooterNote = "Closed " + closed.Count + " of " + forwards.Count + " ports on the router.";
                MarkHomeStale();
                if (failed.Count > 0 && ShowMessage != null)
                    ShowMessage("Could not close " + failed.Count + " of them.\n\n" + string.Join("\n", failed));
                RequestScan();
            }
            catch (Exception ex)
            {
                Store.LogError("deny forwards", ex);
                if (ShowMessage != null) ShowMessage("Could not close the ports.\n\n" + ex.Message);
            }
        }

        // ---- copy and look up ----

        internal void CopyCard(AlertCard card)
        {
            string text = Guide.CopyText(card, Environment.UserName, Environment.MachineName);
            if (text.Length == 0) return;
            try
            {
                Action<string> handler = CopyToClipboard;
                if (handler != null) handler(text);
                FooterNote = "Copied, with your name, addresses and device IDs left out. Paste it into a search or a message.";
            }
            catch (Exception ex)
            {
                Store.LogError("copy", ex);
                FooterNote = "Could not copy: " + ex.Message;
            }
        }

        /// <summary>Opens a web search for the program or feature name only. Nothing about you or your network goes into it.</summary>
        internal void LookUpCard(AlertCard card)
        {
            string url = Guide.LookupUrl(card == null ? "" : card.LookupQuery);
            if (url.Length > 0) OpenPage(url);
        }

        private void OpenPage(string address)
        {
            if (PageOpener != null) PageOpener(address);
            else Launch(address, "");
        }

        internal void ShowDoorHelp(DoorRow row)
        {
            if (row == null || string.IsNullOrEmpty(row.HowTo) || ShowMessage == null) return;
            ShowMessage(row.Name + " (" + row.PortsText + ")\n\n" + row.HowTo
                + "\n\nSecHUD can only show the steps here. It cannot change another device for you.");
        }

        // ---- Recommended and Custom ----

        /// <summary>Reads the mode off the saved settings and redraws "What Recommended turns on".</summary>
        private void RefreshMode()
        {
            if (PresetRows == null) return;
            IsRecommended = config.Mode == AppConfig.ModeRecommended;
            ModeNote = IsRecommended ? "This is what you have now" : "Switch to Recommended";

            bool startup;
            try { startup = StartupEntry.IsEnabled(); } catch { startup = false; }
            bool phone = config.DiscordWebhookProtected.Length > 0;

            PresetRows.Clear();
            AddPresetRow("Watch this PC all the time", "You hear about a change within seconds, not at the next scan.", config.LiveWatch);
            AddPresetRow("Check the home network every " + EveryText(config.ScanSeconds), "Finds new devices as they join.", config.ScanLan);
            AddPresetRow("Tell me when something new shows up", "A Windows notification for new devices, programs and open doors.", config.Notify);
            AddPresetRow("Watch what starts with Windows", "New startup programs, services and scheduled tasks are flagged, with who made them.", config.WatchAutoruns);
            AddPresetRow("Watch Windows for signs of a break-in", "Password guessing, new accounts, cleared logs and protection being switched off.", config.WatchEvents);
            AddPresetRow("Ask the router which doors it has open", "Shows ports that programs opened from the internet into your home.", config.WatchRouter);
            AddPresetRow("Warn about copycat Wi-Fi", "Flags a new access point that uses your Wi-Fi name.", config.WatchWifi);
            AddPresetRow("Stay quiet overnight", "Phone alerts for small things wait until morning. Anything serious still comes through.", config.QuietHours);
            AddPresetRow("Send a summary once a week", "One short note to your phone, so you know it is still working.", config.WeeklySummary);
            AddPresetRow("Keep SecHUD up to date", "Checks for a new version once a day and installs it when you say yes.", config.CheckUpdates);
            AddPresetRow("Start with Windows", "SecHUD keeps watching after a restart, hidden next to the clock.", startup);
            PresetRows.Add(new PresetRowViewModel
            {
                Title = "Send alerts to my phone",
                Detail = "Uses a Discord channel you pick. Paste its webhook address below. It takes about two minutes.",
                IsOn = phone, StateText = phone ? "On" : "Not set up yet"
            });
            Raise("PhoneAlertsOn");
        }

        private void AddPresetRow(string title, string detail, bool on)
        {
            PresetRows.Add(new PresetRowViewModel { Title = title, Detail = detail, IsOn = on, StateText = on ? "On" : "Off" });
        }

        private static string EveryText(int seconds)
        {
            if (seconds % 60 == 0) return seconds == 60 ? "minute" : (seconds / 60) + " minutes";
            return seconds + " seconds";
        }

        /// <summary>Recommended: asks first and says exactly what will change. Nothing the user typed is thrown away.</summary>
        private void UseRecommended()
        {
            try
            {
                AppConfig updated = Store.LoadConfig();
                bool startup;
                try { startup = StartupEntry.IsEnabled(); } catch { startup = true; }
                List<string> changes = updated.RecommendedChanges();
                if (!startup) changes.Add("Start SecHUD with Windows");

                if (updated.Mode == AppConfig.ModeRecommended && changes.Count == 0) return;
                if (changes.Count > 0)
                {
                    string question = "Switch to Recommended?\n\nThis will:\n- " + string.Join("\n- ", changes)
                        + "\n\nYour phone alerts, Wi-Fi name, ignored programs and approved devices stay as they are.";
                    if (Ask == null || !Ask(question)) return;
                }

                updated.ApplyRecommended();
                updated.Mode = AppConfig.ModeRecommended;
                updated.Welcomed = true;
                updated.Normalize();
                Store.Save(Store.ConfigPath, updated);
                config = updated;

                if (!startup && !demoMode)
                {
                    try { StartupEntry.Set(true); TrustOwnStartupEntry(); }
                    catch (Exception ex) { Store.LogError("startup entry", ex); }
                }

                LoadSettingsForm();
                ApplyTabs();
                SettingsStatus = "Recommended settings are on.";
                live.Stop();
                if (loopsStarted && lastResult != null) ApplyLiveSetting();
                RequestScan();
            }
            catch (Exception ex)
            {
                Store.LogError("recommended", ex);
                SettingsStatus = "Not changed: " + ex.Message;
            }
        }

        // ---- demo: made-up findings, for screenshots and for checking that every screen opens ----

        private const string DemoNote = "Demo: these findings are made up. Nothing here comes from your PC or your network.";
        private bool demoMode;

        public bool IsDemo { get { return demoMode; } }

        private static List<PortHit> DemoHits()
        {
            return new[] { 135, 139, 445, 3389, 5357, 32400 }.Select(port => new PortHit { Port = port, Service = PortScanner.CommonPorts[port] }).ToList();
        }

        /// <summary>
        /// Fills every list with made-up findings and never scans. Used by "SecHUD.exe --demo", so a
        /// screenshot shows no real names or addresses, and by the build's check that every screen opens.
        /// Call it in place of Start(), with storage already pointed at a scratch folder.
        /// </summary>
        public void LoadDemo()
        {
            if (started) return;
            started = true;
            demoMode = true;
            uiContext = System.Threading.SynchronizationContext.Current;
            Upnp.Deleter = (protocol, port) => ""; // "Close all" must never reach a real router from the demo

            config = AppConfig.CreateNew();
            config.Welcomed = true;
            config.Reviewed = true; // the review is opened on request in the demo, not on top of Home
            Store.Save(Store.ConfigPath, config);
            LoadSettingsForm();
            ApplyTabs();

            DateTime now = DateTime.Now;
            var result = new ScanResult { Time = now, Config = config, Level = "ELEVATED", Elevated = true, Ticker = now.ToString("HH:mm") + " new autorun (run): Updater" };
            result.PcRows.Add(new CheckRow("ANTIVIRUS", "Defender | sigs 3h", false, true));
            result.PcRows.Add(new CheckRow("FIREWALL", "3/3 profiles", false, true));
            result.PcRows.Add(new CheckRow("FAILED LOGINS 24H", "0", false, true));
            result.PcRows.Add(new CheckRow("LISTENING PORTS", "5 | 0 new", false, true));
            result.PcRows.Add(new CheckRow("AUTORUNS", "5 | 1 new", true, false));
            result.PcRows.Add(new CheckRow("LOCAL ACCOUNTS", "2 users | 1 admins", false, true));
            result.PcRows.Add(new CheckRow("DETECTIONS", "0 open", false, true));
            result.NetRows.Add(new CheckRow("LAN DEVICES", "7 | 0 unknown | 1 guest", false, true));
            result.NetRows.Add(new CheckRow("GATEWAY", "mac ok", false, true));
            result.NetRows.Add(new CheckRow("DNS SERVERS", "192.168.1.1", false, true));
            result.NetRows.Add(new CheckRow("WI-FI TWIN CHECK", "1 known | 0 new", false, true));
            result.NetRows.Add(new CheckRow("ROUTER FORWARDS", "9 | 7 new", true, false));

            string seen = now.AddMinutes(-2).ToString("s");
            string[][] devices =
            {
                new[] { "00-1A-2B-00-00-01", "192.168.1.1", "Router" },
                new[] { "00-1A-2B-00-00-02", "192.168.1.20", "Living room TV" },
                new[] { "00-1A-2B-00-00-03", "192.168.1.21", "Front door camera" },
                new[] { "00-1A-2B-00-00-04", "192.168.1.30", "Office PC" },
                new[] { "00-1A-2B-00-00-05", "192.168.1.31", "Printer" },
                new[] { "00-1A-2B-00-00-06", "192.168.1.40", "Game console" }
            };
            foreach (string[] d in devices)
                result.Devices.Add(new DeviceRecord { Mac = d[0], Ip = d[1], Name = d[2], Approved = true, Online = true, LastSeen = seen, Watched = d[2] == "Front door camera" });
            result.Devices.Add(new DeviceRecord { Mac = "DA-1A-2B-00-00-07", Ip = "192.168.1.52", Name = "", Approved = false, Guest = true, Online = true, LastSeen = seen });

            string plex = @"C:\Program Files\Plex\Plex Media Server\Plex Media Server.exe";
            result.Ports.Add(new PortInfo { Port = 135, Process = "svchost", Path = @"C:\Windows\System32\svchost.exe" });
            result.Ports.Add(new PortInfo { Port = 445, Process = "System", Path = "" });
            result.Ports.Add(new PortInfo { Port = 3389, Process = "svchost", Path = @"C:\Windows\System32\svchost.exe" });
            result.Ports.Add(new PortInfo { Port = 5357, Process = "System", Path = "" });
            result.Ports.Add(new PortInfo { Port = 32400, Process = "Plex Media Server", Path = plex });

            string temp = @"C:\Users\you\AppData\Local\Temp\updater.exe";
            result.Autoruns.Add(new AutorunItem { Kind = "run", Name = @"HKCU\Run\Updater", Command = temp, Technique = "T1547.001", IsNew = true,
                Note = new TrustNote { Level = TrustNote.Warn, Text = "It is not signed, and it runs from a temp folder. Programs you installed on purpose rarely look like this.", Short = "not signed, temp folder", Path = temp } });
            result.Autoruns.Add(new AutorunItem { Kind = "run", Name = @"HKCU\Run\OneDrive", Command = "OneDrive.exe /background", Technique = "T1547.001" });
            result.Autoruns.Add(new AutorunItem { Kind = "service", Name = "Spooler", Command = "spoolsv.exe", Technique = "T1543.003" });
            result.Autoruns.Add(new AutorunItem { Kind = "service", Name = "PlexUpdateService", Command = "Plex Update Service.exe", Technique = "T1543.003" });
            result.Autoruns.Add(new AutorunItem { Kind = "task", Name = @"\Microsoft\Office\Office Automatic Updates", Command = "", Technique = "T1053.005" });

            result.Router = new RouterSnapshot { Found = true, ExternalIp = "203.0.113.7" };
            result.Router.Forwards.Add(new ForwardInfo { ExternalPort = 3074, InternalPort = 3074, Protocol = "UDP", InternalClient = "192.168.1.40", Description = "Game console" });
            result.Router.Forwards.Add(new ForwardInfo { ExternalPort = 51413, InternalPort = 51413, Protocol = "TCP", InternalClient = "192.168.1.30", Description = "File sync" });
            for (int port = 17759; port <= 17765; port++)
                result.Router.Forwards.Add(new ForwardInfo { ExternalPort = port, InternalPort = 32400, Protocol = "TCP", InternalClient = "192.168.1.30", Description = "Plex Media Server", IsNew = true });

            result.NewEvents.Add(new EventEntry { Ts = now.AddDays(-1).ToString("s"), Type = "summary", Severity = "info", Msg = "weekly summary sent: a quiet week" });
            result.NewEvents.Add(new EventEntry { Ts = now.AddHours(-6).ToString("s"), Type = "update", Severity = "info", Msg = "SecHUD updated itself to version " + Updater.CurrentVersion.ToString(3) });
            result.NewEvents.Add(new EventEntry { Ts = now.AddHours(-4).ToString("s"), Type = "approve", Severity = "info", Msg = "you approved a new device: Game console" });
            result.NewEvents.Add(new EventEntry { Ts = now.AddHours(-1).ToString("s"), Type = "device", Severity = "info", Msg = "the front door camera came back online" });
            result.NewEvents.Add(new EventEntry { Ts = now.AddMinutes(-20).ToString("s"), Type = "forward", Severity = "high", Msg = "Plex Media Server opened port 17765 on the router" });
            result.NewEvents.Add(new EventEntry { Ts = now.AddMinutes(-3).ToString("s"), Type = "autorun", Severity = "high", Msg = "a new program starts with Windows: Updater", Technique = "T1547.001" });

            bool notify = config.Notify;
            config.Notify = false; // the demo raises no Windows notifications
            Apply(result);
            config.Notify = notify;
            LiveStatus = "LIVE WATCH ON";
            FooterNote = DemoNote;
        }

        /// <summary>Demo only: runs the door check on the made-up office PC, so its rows are on screen.</summary>
        public void DemoShowDoors()
        {
            if (!demoMode) return;
            DeviceViewModel device = Devices.FirstOrDefault(d => d.Name == "Office PC");
            if (device != null) ScanDevicePorts(device);
        }

        /// <summary>Custom: nothing changes except that every switch becomes yours to set.</summary>
        private void UseCustom()
        {
            try
            {
                AppConfig updated = Store.LoadConfig();
                if (updated.Mode == AppConfig.ModeCustom) return;
                updated.Mode = AppConfig.ModeCustom;
                Store.Save(Store.ConfigPath, updated);
                config = updated;
                LoadSettingsForm();
                SettingsStatus = "Custom: nothing was changed. Set what you like below, then press Save.";
            }
            catch (Exception ex)
            {
                Store.LogError("custom", ex);
                SettingsStatus = "Not changed: " + ex.Message;
            }
        }

        // ---- administrator mode ----

        private void RefreshAdmin()
        {
            bool on = config != null && config.RunAsAdmin;
            string state = Elevation.State();
            AdminMode = on;
            AdminStatus = !on
                ? (state == Elevation.Elevated ? "Off. This copy has administrator rights until you close it." : "Off. SecHUD runs like any other program.")
                : (state == Elevation.Elevated
                    ? (AdminStart.IsProtectedCopy ? "On. SecHUD has administrator rights, and Windows does not ask at each start." : "On. SecHUD has administrator rights now.")
                    : state == Elevation.Able ? "On, but Windows was not given permission this time. It asks again the next time SecHUD starts."
                    : "On, but this Windows account is not an administrator, so it has no effect here.");
        }

        private void SaveAdminMode(bool on)
        {
            AppConfig updated = Store.LoadConfig();
            updated.RunAsAdmin = on;
            Store.Save(Store.ConfigPath, updated);
            config = updated;
            AddEvents(new List<EventEntry> { new EventEntry { Ts = DateTime.Now.ToString("s"), Type = "settings", Severity = "info", Msg = "administrator mode turned " + (on ? "on" : "off") } });
            RefreshAdmin();
        }

        private void ToggleAdmin()
        {
            if (demoMode) { FooterNote = DemoNote; return; }
            try
            {
                string state = Elevation.State();
                if (AdminMode) TurnAdminOff(state);
                else TurnAdminOn(state);
            }
            catch (Exception ex)
            {
                Store.LogError("administrator mode", ex);
                SettingsStatus = "Not changed: " + ex.Message;
            }
        }

        private void TurnAdminOn(string state)
        {
            if (state == Elevation.Unable)
            {
                if (ShowMessage != null) ShowMessage("This Windows account is not an administrator, so administrator mode cannot be used with it.\n\n"
                    + "Windows would ask for another person's password, and SecHUD would then watch that person's account instead of yours. SecHUD keeps working as it does now.");
                return;
            }

            bool inPlace = state == Elevation.Elevated && AdminStart.IsProtectedCopy;
            string question = "Turn on administrator mode?\n\n"
                + "Windows asks for permission once, now. After that SecHUD starts with administrator rights without asking, including at sign-in. "
                + "Virus scans and sign-in records then work without extra prompts.\n\n"
                + "To start that way safely, SecHUD keeps a protected copy of itself in Program Files and adds two tasks to Windows' Task Scheduler. Turning the mode off removes them.\n\n"
                + "With administrator rights a mistake in SecHUD could change more of this PC, so leave it off unless you want that trade."
                + (inPlace ? "" : "\n\nSecHUD restarts now.");
            if (Confirm == null || !Confirm(question)) return;

            SaveAdminMode(true);
            SettingsStatus = "Administrator mode is on.";
            if (inPlace)
            {
                // Already the protected copy (the mode was switched off and on again without closing): only the tasks are missing.
                bool atSignIn;
                try { atSignIn = StartupEntry.HasRunValue(); } catch { atSignIn = false; }
                string problem = AdminStart.Setup(Updater.AppDir, Elevation.CurrentUserSid(), atSignIn);
                if (problem.Length == 0) { try { StartupEntry.SetRunValue(false, null); } catch { } }
                else if (ShowMessage != null) ShowMessage("Administrator mode is on, but its start without a prompt could not be set up.\n\n" + problem);
                return;
            }

            // The copy that starts with the rights sets everything up, then hands over to the protected copy.
            string outcome = RestartAsAdmin == null ? "SecHUD could not restart itself. Close it and open it again." : (RestartAsAdmin() ?? "");
            if (outcome.Length == 0) return; // the new copy is starting and this one is closing
            RefreshAdmin();
            if (outcome == Elevation.Declined) SettingsStatus = "Administrator mode is on. Windows was not given permission just now, so it asks again at the next start.";
            else if (ShowMessage != null) ShowMessage("Administrator mode is on, but SecHUD could not restart itself.\n\n" + outcome + "\n\nClose SecHUD and open it again.");
        }

        private void TurnAdminOff(string state)
        {
            bool atSignIn = AdminStart.Exists(AdminStart.SignInTask);
            bool setUp = atSignIn || AdminStart.Exists(AdminStart.OpenTask) || File.Exists(AdminStart.ProtectedExe);
            string launcher = config == null ? "" : (config.AdminLauncher ?? "");

            if (setUp && state == Elevation.Elevated)
            {
                AdminStart.RemoveTasks();
                // The protected copy cannot delete itself while it runs: that happens after it closes. Any other copy can do it now.
                if (!AdminStart.IsProtectedCopy) AdminStart.RemoveCopy();
            }
            else if (setUp)
            {
                // Without the rights, the tasks and the protected copy can only be removed through Windows' prompt.
                if (Confirm == null || !Confirm("Turn off administrator mode?\n\nSecHUD's protected copy and its two tasks are removed. Windows asks for permission once to do that.")) return;
                string outcome = Elevation.Starter("cmd.exe", AdminStart.CleanupCommand(false)) ?? "";
                if (outcome.Length > 0)
                {
                    SettingsStatus = outcome == Elevation.Declined
                        ? "Not changed: Windows was not given permission, so administrator mode is still on."
                        : "Not changed: " + outcome;
                    return;
                }
            }

            // "Start with Windows" goes back to the ordinary entry, pointing at the ordinary copy.
            if (atSignIn && launcher.Length > 0 && File.Exists(launcher))
            {
                try { StartupEntry.SetRunValue(true, StartupEntry.CommandFor(launcher)); } catch (Exception ex) { Store.LogError("startup entry", ex); }
            }
            SaveAdminMode(false);
            SettingsStatus = state == Elevation.Elevated
                ? "Administrator mode is off. This copy keeps its rights until you close SecHUD. The next time you open it, it runs the normal way."
                : "Administrator mode is off.";
            if (atSignIn && (launcher.Length == 0 || !File.Exists(launcher)))
                SettingsStatus += " Start with Windows is off too: switch it on again after reopening SecHUD.";
        }
    }
}
