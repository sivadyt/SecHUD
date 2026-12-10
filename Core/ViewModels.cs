using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Runtime.CompilerServices;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Input;

namespace SecHUD
{
    public abstract class Observable : INotifyPropertyChanged
    {
        public event PropertyChangedEventHandler PropertyChanged;

        protected void Raise([CallerMemberName] string name = null)
        {
            PropertyChangedEventHandler handler = PropertyChanged;
            if (handler != null) handler(this, new PropertyChangedEventArgs(name));
        }

        protected bool Set<T>(ref T field, T value, [CallerMemberName] string name = null)
        {
            if (EqualityComparer<T>.Default.Equals(field, value)) return false;
            field = value;
            Raise(name);
            return true;
        }
    }

    public class RelayCommand : ICommand
    {
        private readonly Action<object> execute;

        public RelayCommand(Action<object> execute)
        {
            this.execute = execute;
        }

        public event EventHandler CanExecuteChanged { add { } remove { } }
        public bool CanExecute(object parameter) { return true; }
        public void Execute(object parameter) { execute(parameter); }
    }

    /// <summary>One label/value line on the overview.</summary>
    public class RowViewModel : Observable
    {
        private string label;
        private string text;
        private bool isAlert;

        public string Label { get { return label; } set { Set(ref label, value); } }
        public string Value { get { return text; } set { Set(ref text, value); } }
        public bool IsAlert { get { return isAlert; } set { Set(ref isAlert, value); } }
    }

    public class DeviceViewModel : Observable
    {
        private readonly MainViewModel owner;
        private string ip;
        private string name;
        private bool approved;
        private bool online;
        private string lastSeen;
        private string openPorts = "";
        private bool watched;
        private bool down;
        private bool guest;

        public DeviceViewModel(MainViewModel owner, DeviceRecord record)
        {
            this.owner = owner;
            Doors = new ObservableCollection<DoorViewModel>();
            Mac = record.Mac;
            Maker = Vendors.Lookup(record.Mac).ToUpperInvariant();
            name = record.Name ?? "";
            ApproveCommand = new RelayCommand(o => owner.ApproveDevice(this));
            ScanPortsCommand = new RelayCommand(o => owner.ScanDevicePorts(this));
            WatchCommand = new RelayCommand(o => owner.ToggleWatch(this));
            Update(record);
        }

        public string Mac { get; private set; }

        /// <summary>Who made the device, worked out from its MAC address. Empty when the maker is not in the table.</summary>
        public string Maker { get; private set; }
        public ICommand ApproveCommand { get; private set; }
        public ICommand ScanPortsCommand { get; private set; }
        public ICommand WatchCommand { get; private set; }

        /// <summary>A watched device raises an alert when it stops answering.</summary>
        public bool Watched
        {
            get { return watched; }
            set
            {
                if (Set(ref watched, value))
                {
                    Raise("WatchLabel");
                    Raise("Status");
                }
            }
        }

        public bool Down
        {
            get { return down; }
            set { if (Set(ref down, value)) Raise("Status"); }
        }

        public string WatchLabel { get { return watched ? "WATCHING" : "WATCH"; } }

        /// <summary>An unapproved device with a private address, while guests are not flagged.</summary>
        public bool Guest
        {
            get { return guest; }
            set { if (Set(ref guest, value)) Raise("Status"); }
        }

        public string Ip { get { return ip; } private set { Set(ref ip, value); } }
        public string LastSeen { get { return lastSeen; } private set { Set(ref lastSeen, value); } }

        /// <summary>Editable in the device list. The new name is written to devices.json.</summary>
        public string Name
        {
            get { return name; }
            set
            {
                string cleaned = (value ?? "").Trim();
                if (Set(ref name, cleaned)) owner.RenameDevice(Mac, cleaned);
            }
        }

        public bool Approved
        {
            get { return approved; }
            set
            {
                if (Set(ref approved, value))
                {
                    Raise("IsUnknown");
                    Raise("IsApproved");
                    Raise("Status");
                }
            }
        }

        public bool Online
        {
            get { return online; }
            private set
            {
                if (Set(ref online, value)) Raise("Status");
            }
        }

        /// <summary>Result of the last on-demand port scan, shown under the device.</summary>
        public string OpenPorts
        {
            get { return openPorts; }
            set
            {
                if (Set(ref openPorts, value ?? "")) Raise("HasOpenPorts");
            }
        }

        public bool HasOpenPorts { get { return openPorts.Length > 0; } }

        /// <summary>The open doors found by the last check of this device, each with a plain explanation.</summary>
        public ObservableCollection<DoorViewModel> Doors { get; private set; }
        public bool HasDoors { get { return Doors.Count > 0; } }

        public const string OutsideNote = "Checked from the outside, by trying the most common ports. It is not a full list: this device may have others open. Ports that do the same job count as one door.";
        public const string OwnNote = "This is the PC SecHUD runs on, so the list comes straight from Windows and is complete. Ports that do the same job count as one door.";
        private string doorsNote = OutsideNote;
        private bool self;

        /// <summary>The line under the door count: how the list was made, and so how complete it is.</summary>
        public string DoorsNote { get { return doorsNote; } private set { Set(ref doorsNote, value); } }
        /// <summary>True for the row that is the PC SecHUD runs on.</summary>
        public bool IsSelf { get { return self; } }

        public void ShowDoors(IEnumerable<DoorViewModel> rows)
        {
            ShowDoors(rows, OutsideNote);
        }

        public void ShowDoors(IEnumerable<DoorViewModel> rows, string note)
        {
            Doors.Clear();
            foreach (DoorViewModel row in rows) Doors.Add(row);
            DoorsNote = note;
            Raise("HasDoors");
        }

        public bool IsUnknown { get { return !approved; } }
        public bool IsApproved { get { return approved; } }

        public string Status
        {
            get
            {
                if (!approved) return guest ? "GUEST" : "UNKNOWN";
                if (self) return "THIS PC";
                if (online) return "ONLINE";
                return watched && down ? "DOWN" : "OFFLINE";
            }
        }

        /// <summary>Sort key: unknown devices first, then by address.</summary>
        public long SortKey
        {
            get
            {
                long number = 0;
                foreach (string part in (ip ?? "").Split('.'))
                {
                    int octet;
                    number = number * 256 + (int.TryParse(part, out octet) ? octet : 0);
                }
                return (approved ? 1L << 40 : 0) + number;
            }
        }

        public void Update(DeviceRecord record)
        {
            Ip = record.Ip ?? "";
            Approved = record.Approved;
            Online = record.Online;
            Watched = record.Watched;
            Down = record.Down;
            Guest = record.Guest;
            if (self != record.Self)
            {
                self = record.Self;
                Raise("IsSelf");
                Raise("Status");
            }
            LastSeen = MainViewModel.ShortTime(record.LastSeen);
            // The name is left alone once shown, so a scan never overwrites what is being typed.
        }
    }

    /// <summary>Base for list rows that can be flagged NEW and approved one at a time.</summary>
    public abstract class FlaggedViewModel : Observable
    {
        private bool isNew;

        public bool IsNew
        {
            get { return isNew; }
            set { if (Set(ref isNew, value)) Raise(string.Empty); } // everything on the row that depends on it is redrawn
        }

        public string Flag { get { return isNew ? "NEW" : ""; } }
        public ICommand ApproveCommand { get; protected set; }
    }

    public class PortViewModel : FlaggedViewModel
    {
        public PortViewModel(MainViewModel owner)
        {
            ApproveCommand = new RelayCommand(o => owner.ApprovePort(this));
            TrustCommand = new RelayCommand(o => owner.TrustProgram(this));
        }

        /// <summary>Stops flagging any port this program opens.</summary>
        public ICommand TrustCommand { get; private set; }

        public int Port { get; set; }
        public string Process { get; set; }

        /// <summary>The program's full path, when known. Ignoring a program needs it.</summary>
        public string ProgramPath { get; set; }
        /// <summary>True when this program is already on the ignored list.</summary>
        public bool Ignored { get; set; }

        /// <summary>Any program Windows can name, and that is not ignored yet, can be ignored from its row.</summary>
        public bool CanTrust { get { return !Ignored && !string.IsNullOrEmpty(ProgramPath); } }
        /// <summary>The yellow button on a flagged row.</summary>
        public bool CanTrustFlagged { get { return CanTrust && IsNew; } }
        /// <summary>The quiet button on every other row.</summary>
        public bool CanTrustQuiet { get { return CanTrust && !IsNew; } }

        /// <summary>For a new port: what is known about the program behind it.</summary>
        public string Note { get; set; }
        public string NoteLevel { get; set; }
        public string NoteText { get; set; }
        public bool HasNote { get { return IsNew && !string.IsNullOrEmpty(Note); } }

        /// <summary>What this port is for and whether to keep it, when SecHUD knows the port.</summary>
        public string Plain { get; set; }
        public bool HasPlain { get { return !string.IsNullOrEmpty(Plain); } }
    }

    public class AutorunViewModel : FlaggedViewModel
    {
        public AutorunViewModel(MainViewModel owner)
        {
            ApproveCommand = new RelayCommand(o => owner.ApproveAutorun(this));
            DenyCommand = new RelayCommand(o => owner.DenyAutorun(this));
        }

        /// <summary>Removes the item from Windows (after asking).</summary>
        public ICommand DenyCommand { get; private set; }

        /// <summary>The kind exactly as the engine names it (run, startup, service, task).</summary>
        public string RawKind { get; set; }
        public string Key { get; set; }
        public string Kind { get; set; }
        public string Name { get; set; }
        public string Command { get; set; }

        /// <summary>For a new item: what is known about the program behind it, in plain words.</summary>
        public string Note { get; set; }
        /// <summary>ok, caution or warn. Decides the colour of the note.</summary>
        public string NoteLevel { get; set; }
        /// <summary>The note as written, for the Deny question.</summary>
        public string NoteText { get; set; }
        public bool HasNote { get { return IsNew && !string.IsNullOrEmpty(Note); } }
    }

    /// <summary>One line in Settings under Ignored programs: either a program already ignored, or one that could be.</summary>
    public class ProgramViewModel
    {
        /// <summary>A line that is not a program file: a name, a detail, and what its button does.</summary>
        public ProgramViewModel(string name, string detail, Action action)
        {
            Path = "";
            Name = (name ?? "").ToUpperInvariant();
            Detail = detail ?? "";
            ActionCommand = new RelayCommand(o => action());
        }

        public ProgramViewModel(string path, string detail, Action<string> action)
        {
            Path = path ?? "";
            int cut = Math.Max(Path.LastIndexOf('\\'), Path.LastIndexOf('/'));
            Name = (cut < 0 ? Path : Path.Substring(cut + 1)).ToUpperInvariant();
            Detail = detail ?? "";
            ActionCommand = new RelayCommand(o => action(Path));
        }

        public string Name { get; private set; }
        public string Path { get; private set; }
        /// <summary>For a program that could be ignored: the ports it has open right now.</summary>
        public string Detail { get; private set; }
        public ICommand ActionCommand { get; private set; }
    }

    /// <summary>A startup item that was denied and can be put back.</summary>
    public class RemovedViewModel
    {
        public RemovedViewModel(MainViewModel owner, RemovedRecord record)
        {
            Record = record;
            Time = MainViewModel.ShortTime(record.Ts);
            Kind = (record.Kind ?? "").ToUpperInvariant();
            Name = record.Name ?? "";
            Command = record.Command ?? "";
            RestoreCommand = new RelayCommand(o => owner.RestoreAutorun(this));
        }

        public RemovedRecord Record { get; private set; }
        public string Time { get; private set; }
        public string Kind { get; private set; }
        public string Name { get; private set; }
        public string Command { get; private set; }
        public ICommand RestoreCommand { get; private set; }
    }

    public class ForwardViewModel : FlaggedViewModel
    {
        public ForwardViewModel(MainViewModel owner)
        {
            ApproveCommand = new RelayCommand(o => owner.ApproveForward(this));
            DenyCommand = new RelayCommand(o => owner.DenyForward(this));
            IgnoreCommand = new RelayCommand(o => owner.IgnoreForward(this));
        }

        /// <summary>Asks the router to close this forward (after asking you).</summary>
        public ICommand DenyCommand { get; private set; }
        /// <summary>Stops flagging forwards with this name.</summary>
        public ICommand IgnoreCommand { get; private set; }

        public string Key { get; set; }
        public string Port { get; set; }
        public string Target { get; set; }
        public string Description { get; set; }

        /// <summary>The forward exactly as the router reported it.</summary>
        public ForwardInfo Info { get; set; }
        public bool Ignored { get; set; }
        /// <summary>A forward can only be ignored by its name, so one without a name cannot be.</summary>
        public bool CanIgnore { get { return !Ignored && Info != null && !string.IsNullOrWhiteSpace(Info.Description); } }
        public bool CanIgnoreFlagged { get { return CanIgnore && IsNew; } }
        public bool CanIgnoreQuiet { get { return CanIgnore && !IsNew; } }
    }

    public class EventViewModel : Observable
    {
        private bool isOpen;

        public EventViewModel(MainViewModel owner)
        {
            DismissCommand = new RelayCommand(o => owner.DismissDetection(this));
        }

        /// <summary>Timestamp and message exactly as logged, used to match an open detection.</summary>
        public string Ts { get; set; }
        public string RawMessage { get; set; }

        public string Time { get; set; }
        public string Severity { get; set; }
        public string Technique { get; set; }
        public string Message { get; set; }
        public bool IsHigh { get; set; }
        public ICommand DismissCommand { get; private set; }

        /// <summary>True while this detection is still keeping the status elevated.</summary>
        public bool IsOpen { get { return isOpen; } set { Set(ref isOpen, value); } }
    }

    public class GuestViewModel
    {
        public string Id { get; set; }
        public string Kind { get; set; }
        public string Name { get; set; }
        public string Status { get; set; }
        public string Cpu { get; set; }
        public string Memory { get; set; }
        /// <summary>Stopped guests are drawn muted, not as alerts.</summary>
        public bool IsRunning { get; set; }
    }

    public class LogViewModel
    {
        public string Time { get; set; }
        public string Source { get; set; }
        public string Text { get; set; }
        /// <summary>Syslog severity 0-3 (emergency to error).</summary>
        public bool IsHigh { get; set; }
    }

    /// <summary>One bar of a history chart.</summary>
    public class BarViewModel
    {
        public double Height { get; set; }
        public bool IsAlert { get; set; }
        public string Tip { get; set; }
    }

    /// <summary>Everything the window shows. It owns the scan loop and talks to the engine.</summary>
    public partial class MainViewModel : Observable
    {
        private const int MaxShown = 300;
        private const int MaxLogsKept = 2000;
        private const double ChartHeight = 70;

        private readonly Scanner scanner = new Scanner();
        private readonly LiveWatch live = new LiveWatch();
        private readonly List<string> heldAlerts = new List<string>();
        private readonly Queue<DateTime> quickTimes = new Queue<DateTime>();
        private SynchronizationContext uiContext;
        private long lastSequence;
        private bool quickRunning;
        private bool quickAgain;
        private string quickReason = "";
        private DateTime lastQuickStart = DateTime.MinValue;
        private bool loopsStarted;
        private bool showWelcome;
        private string welcomeStatus = "";
        private string liveStatus = "LIVE WATCH STARTS AFTER THE FIRST SCAN";
        private bool showProxmoxTab;
        private bool showRouterTab = true;
        private bool showLogsTab;
        private bool hasRemoved;
        private bool setLiveWatch = true;
        private bool setGuestPrivate;
        private bool setWeeklySummary = true;
        private DateTime lastSummaryCheck = DateTime.MinValue;
        private bool setQuietHours;
        private string setQuietStart = "23:00";
        private string setQuietEnd = "07:00";
        private readonly SyslogServer syslog = new SyslogServer();
        private readonly SyslogAuthRule syslogRule = new SyslogAuthRule();
        private readonly ConcurrentQueue<SyslogMessage> pendingLogs = new ConcurrentQueue<SyslogMessage>();
        private readonly ConcurrentQueue<EventEntry> pendingEvents = new ConcurrentQueue<EventEntry>();
        private readonly Dictionary<string, DeviceViewModel> deviceIndex =
            new Dictionary<string, DeviceViewModel>(StringComparer.OrdinalIgnoreCase);
        private readonly List<EventViewModel> allEvents = new List<EventViewModel>();
        private readonly List<LogViewModel> allLogs = new List<LogViewModel>();

        private AppConfig config = new AppConfig();
        private ScanResult lastResult;
        private string level = "STARTING";
        private bool isElevated;
        private bool isScanning;
        private string ticker = "FIRST SCAN IN PROGRESS";
        private string lastScan = "LAST SCAN --:--:--";
        private string deviceSummary = "DEVICES";
        private string portSummary = "PORTS";
        private string autorunSummary = "AUTORUNS";
        private string eventSummary = "EVENTS";
        private string logSummary = "LOGS";
        private string proxmoxStatus = "NOT SET UP. ADD THE HOST AND AN API TOKEN IN SETTINGS.";
        private string routerStatus = "WAITING FOR THE FIRST SCAN";
        private string rulesInfo = "";
        private bool rescanRequested;
        private bool updateAvailable;
        private string updateLabel = "";
        private string updateNotes = "";
        private string updateUrl = Updater.ReleasesPage;
        private string announcedVersion = "";
        private UpdateInfo pendingUpdate;
        private bool updateBusy;
        private bool setCheckUpdates = true;
        private string syslogStatus = "SYSLOG INTAKE IS OFF. TURN IT ON IN SETTINGS.";
        private string eventFilter = "";
        private string logFilter = "";
        private string footerNote = "";
        private string autorunSignature = "";
        private bool started;

        // settings form
        private string setScanSeconds = "120";
        private string setLoginThreshold = "5";
        private bool setScanLan = true;
        private bool setNotify = true;
        private bool setWatchEvents = true;
        private bool setWatchAutoruns = true;
        private bool setStartWithWindows;
        private bool setSyslogEnabled;
        private string setSyslogPort = "514";
        private string setDiscordWebhook = "";
        private string setProxmoxHost = "";
        private string setProxmoxTokenId = "";
        private string setProxmoxSecret = "";
        private string setWatchedHosts = "";
        private string setHomeWifiName = "";
        private bool setWatchWifi = true;
        private bool setWatchRouter = true;
        private string settingsStatus = "";
        private string discordState = "NOT SET";
        private string proxmoxSecretState = "NOT SET";

        public MainViewModel()
        {
            PcRows = new ObservableCollection<RowViewModel>();
            NetRows = new ObservableCollection<RowViewModel>();
            Devices = new ObservableCollection<DeviceViewModel>();
            Ports = new ObservableCollection<PortViewModel>();
            Autoruns = new ObservableCollection<AutorunViewModel>();
            Guests = new ObservableCollection<GuestViewModel>();
            Forwards = new ObservableCollection<ForwardViewModel>();
            Events = new ObservableCollection<EventViewModel>();
            Logs = new ObservableCollection<LogViewModel>();
            DeviceBars = new ObservableCollection<BarViewModel>();
            AlertBars = new ObservableCollection<BarViewModel>();
            StatusBars = new ObservableCollection<BarViewModel>();
            UptimeRows = new ObservableCollection<RowViewModel>();
            Removed = new ObservableCollection<RemovedViewModel>();
            IgnoredPrograms = new ObservableCollection<ProgramViewModel>();
            IgnoredForwardRules = new ObservableCollection<ProgramViewModel>();
            ListeningPrograms = new ObservableCollection<ProgramViewModel>();

            ScanCommand = new RelayCommand(o => { var ignored = ScanAsync(false); });
            ApproveAllCommand = new RelayCommand(o => { var ignored = ScanAsync(true); });
            OpenConfigCommand = new RelayCommand(o => OpenConfig());
            OpenFolderCommand = new RelayCommand(o => { Store.EnsureDir(); Launch("explorer.exe", "\"" + Store.Dir + "\""); });
            ExportReportCommand = new RelayCommand(o => ExportReport());
            SaveSettingsCommand = new RelayCommand(o => SaveSettings());
            TestDiscordCommand = new RelayCommand(o => TestDiscord());
            OpenRulesCommand = new RelayCommand(o => OpenRules());
            OpenUpdateCommand = new RelayCommand(o => BeginUpdate());
            CheckUpdatesCommand = new RelayCommand(o => { var ignored = CheckForUpdateAsync(true); });
            FinishWelcomeCommand = new RelayCommand(o => FinishWelcome());
            SendSummaryCommand = new RelayCommand(o => SendSummaryNow());
            AddProgramCommand = new RelayCommand(o => AddIgnoredProgram());

            syslog.Received += OnSyslogReceived;
            live.Changed += OnLiveChanged;
            InitHome();
        }

        public ObservableCollection<RowViewModel> PcRows { get; private set; }
        public ObservableCollection<RowViewModel> NetRows { get; private set; }
        public ObservableCollection<DeviceViewModel> Devices { get; private set; }
        public ObservableCollection<PortViewModel> Ports { get; private set; }
        public ObservableCollection<AutorunViewModel> Autoruns { get; private set; }
        public ObservableCollection<GuestViewModel> Guests { get; private set; }
        public ObservableCollection<ForwardViewModel> Forwards { get; private set; }
        public ObservableCollection<EventViewModel> Events { get; private set; }
        public ObservableCollection<LogViewModel> Logs { get; private set; }
        public ObservableCollection<BarViewModel> DeviceBars { get; private set; }
        public ObservableCollection<BarViewModel> AlertBars { get; private set; }
        public ObservableCollection<BarViewModel> StatusBars { get; private set; }
        public ObservableCollection<RowViewModel> UptimeRows { get; private set; }
        public ObservableCollection<RemovedViewModel> Removed { get; private set; }

        /// <summary>Programs whose ports are never flagged. Each has a Remove button in Settings.</summary>
        public ObservableCollection<ProgramViewModel> IgnoredPrograms { get; private set; }
        /// <summary>Programs with a port open right now that are not ignored yet. Each has an Ignore button in Settings.</summary>
        public ObservableCollection<ProgramViewModel> ListeningPrograms { get; private set; }
        /// <summary>Router forwards that are ignored by name. Each has a Stop ignoring button in Settings.</summary>
        public ObservableCollection<ProgramViewModel> IgnoredForwardRules { get; private set; }
        public bool HasIgnoredForwards { get { return IgnoredForwardRules.Count > 0; } }
        public bool NoIgnoredPrograms { get { return IgnoredPrograms.Count == 0; } }
        public bool NoListeningPrograms { get { return ListeningPrograms.Count == 0; } }

        public ICommand FinishWelcomeCommand { get; private set; }
        public ICommand SendSummaryCommand { get; private set; }
        public ICommand AddProgramCommand { get; private set; }
        public ICommand ScanCommand { get; private set; }
        public ICommand ApproveAllCommand { get; private set; }
        public ICommand OpenConfigCommand { get; private set; }
        public ICommand OpenFolderCommand { get; private set; }
        public ICommand ExportReportCommand { get; private set; }
        public ICommand SaveSettingsCommand { get; private set; }
        public ICommand TestDiscordCommand { get; private set; }
        public ICommand OpenRulesCommand { get; private set; }
        public ICommand OpenUpdateCommand { get; private set; }
        public ICommand CheckUpdatesCommand { get; private set; }

        /// <summary>Raised once per new version, with a short message for the tray.</summary>
        public event Action<string> UpdateFound;

        /// <summary>
        /// Raised when a new version has been put in place: the window starts the program at this
        /// path and closes this copy. While nobody listens, the update button opens the download page.
        /// </summary>
        public event Action<string> RestartRequested;

        /// <summary>Set by the window: a friendly yes/no question, with Yes as the default.</summary>
        public Func<string, bool> Ask { get; set; }

        /// <summary>True while an update is being downloaded or installed.</summary>
        public bool UpdateBusy { get { return updateBusy; } private set { Set(ref updateBusy, value); } }

        public bool UpdateAvailable { get { return updateAvailable; } private set { Set(ref updateAvailable, value); } }
        public string UpdateLabel { get { return updateLabel; } private set { Set(ref updateLabel, value); } }
        public string UpdateNotes { get { return updateNotes; } private set { Set(ref updateNotes, value); } }
        public string VersionText { get { return "THIS IS VERSION " + Updater.CurrentVersion.ToString(3); } }
        public bool SetCheckUpdates { get { return setCheckUpdates; } set { Set(ref setCheckUpdates, value); } }

        /// <summary>Raised with a short message when something new needs a look.</summary>
        public event Action<string> AlertRaised;

        /// <summary>Set by the window: asks a yes/no question. Nothing destructive happens without a yes.</summary>
        public Func<string, bool> Confirm { get; set; }

        /// <summary>Set by the window: shows a message that needs to be read.</summary>
        public Action<string> ShowMessage { get; set; }

        public string Level { get { return level; } private set { Set(ref level, value); } }
        public bool IsElevated { get { return isElevated; } private set { Set(ref isElevated, value); } }
        public bool IsScanning { get { return isScanning; } private set { if (Set(ref isScanning, value)) Raise("ScanLabel"); } }
        public string ScanLabel { get { return isScanning ? "SCANNING..." : "SCAN NOW"; } }
        public string Ticker { get { return ticker; } private set { Set(ref ticker, value); } }
        public string LastScan { get { return lastScan; } private set { Set(ref lastScan, value); } }
        public string DeviceSummary { get { return deviceSummary; } private set { Set(ref deviceSummary, value); } }
        public string PortSummary { get { return portSummary; } private set { Set(ref portSummary, value); } }
        public string AutorunSummary { get { return autorunSummary; } private set { Set(ref autorunSummary, value); } }
        public string EventSummary { get { return eventSummary; } private set { Set(ref eventSummary, value); } }
        public string LogSummary { get { return logSummary; } private set { Set(ref logSummary, value); } }
        public string ProxmoxStatus { get { return proxmoxStatus; } private set { Set(ref proxmoxStatus, value); } }
        public string RouterStatus { get { return routerStatus; } private set { Set(ref routerStatus, value); } }
        public string RulesInfo { get { return rulesInfo; } private set { Set(ref rulesInfo, value); } }
        public string SyslogStatus { get { return syslogStatus; } private set { Set(ref syslogStatus, value); } }
        public string FooterNote { get { return footerNote; } private set { Set(ref footerNote, value); } }
        public string DataFolder { get { return Store.Dir.ToUpperInvariant(); } }

        /// <summary>One line under the scan time saying what the live watch last did.</summary>
        public string LiveStatus { get { return liveStatus; } private set { if (Set(ref liveStatus, value)) Raise("LiveShort"); } }

        /// <summary>The first-run welcome is on screen and nothing has been scanned yet.</summary>
        public bool ShowWelcome { get { return showWelcome; } private set { Set(ref showWelcome, value); } }
        public string WelcomeStatus { get { return welcomeStatus; } private set { Set(ref welcomeStatus, value); } }

        // Tabs for features that are not in use stay out of the way.
        public bool ShowProxmoxTab { get { return showProxmoxTab; } private set { Set(ref showProxmoxTab, value); } }
        public bool ShowRouterTab { get { return showRouterTab; } private set { Set(ref showRouterTab, value); } }
        public bool ShowLogsTab { get { return showLogsTab; } private set { Set(ref showLogsTab, value); } }

        /// <summary>True when at least one denied startup item can still be put back.</summary>
        public bool HasRemoved { get { return hasRemoved; } private set { if (Set(ref hasRemoved, value)) Raise("NothingRemoved"); } }

        public string EventFilter
        {
            get { return eventFilter; }
            set { if (Set(ref eventFilter, value ?? "")) RefreshEvents(); }
        }

        public string LogFilter
        {
            get { return logFilter; }
            set { if (Set(ref logFilter, value ?? "")) RefreshLogs(); }
        }

        // ---- settings form ----
        public string SetScanSeconds { get { return setScanSeconds; } set { Set(ref setScanSeconds, value); } }
        public string SetLoginThreshold { get { return setLoginThreshold; } set { Set(ref setLoginThreshold, value); } }
        public bool SetScanLan { get { return setScanLan; } set { Set(ref setScanLan, value); } }
        public bool SetNotify { get { return setNotify; } set { Set(ref setNotify, value); } }
        public bool SetWatchEvents { get { return setWatchEvents; } set { Set(ref setWatchEvents, value); } }
        public bool SetWatchAutoruns { get { return setWatchAutoruns; } set { Set(ref setWatchAutoruns, value); } }
        public bool SetStartWithWindows { get { return setStartWithWindows; } set { Set(ref setStartWithWindows, value); } }
        public bool SetSyslogEnabled { get { return setSyslogEnabled; } set { Set(ref setSyslogEnabled, value); } }
        public string SetSyslogPort { get { return setSyslogPort; } set { Set(ref setSyslogPort, value); } }
        public string SetDiscordWebhook { get { return setDiscordWebhook; } set { Set(ref setDiscordWebhook, value); } }
        public string SetProxmoxHost { get { return setProxmoxHost; } set { Set(ref setProxmoxHost, value); } }
        public string SetProxmoxTokenId { get { return setProxmoxTokenId; } set { Set(ref setProxmoxTokenId, value); } }
        public string SetProxmoxSecret { get { return setProxmoxSecret; } set { Set(ref setProxmoxSecret, value); } }
        public string SetWatchedHosts { get { return setWatchedHosts; } set { Set(ref setWatchedHosts, value); } }
        public string SetHomeWifiName { get { return setHomeWifiName; } set { Set(ref setHomeWifiName, value); } }
        public bool SetWatchWifi { get { return setWatchWifi; } set { Set(ref setWatchWifi, value); } }
        public bool SetWatchRouter { get { return setWatchRouter; } set { Set(ref setWatchRouter, value); } }
        public bool SetLiveWatch { get { return setLiveWatch; } set { Set(ref setLiveWatch, value); } }
        public bool SetGuestPrivate { get { return setGuestPrivate; } set { Set(ref setGuestPrivate, value); } }
        public bool SetWeeklySummary { get { return setWeeklySummary; } set { Set(ref setWeeklySummary, value); } }
        public bool SetQuietHours { get { return setQuietHours; } set { Set(ref setQuietHours, value); } }
        public string SetQuietStart { get { return setQuietStart; } set { Set(ref setQuietStart, value); } }
        public string SetQuietEnd { get { return setQuietEnd; } set { Set(ref setQuietEnd, value); } }
        public string SettingsStatus { get { return settingsStatus; } private set { Set(ref settingsStatus, value); } }
        public string DiscordState { get { return discordState; } private set { Set(ref discordState, value); } }
        public string ProxmoxSecretState { get { return proxmoxSecretState; } private set { Set(ref proxmoxSecretState, value); } }

        /// <summary>Call once, from the UI thread, when the window has been created.</summary>
        public void Start()
        {
            if (started) return;
            started = true;

            uiContext = SynchronizationContext.Current;

            // A brand new install has never been welcomed and has no device list yet. Everyone else skips it.
            config = Store.LoadConfig();
            bool firstRun = NeedsWelcome(config, File.Exists(Store.DevicesPath));
            LoadSettingsForm();
            ApplyTabs();
            RefreshRemoved();

            foreach (EventEntry e in Store.ReadRecentEvents(MaxShown)) allEvents.Add(ToViewModel(e));
            RefreshEvents();
            RefreshHistory(DateTime.Now);

            // "Start with Windows" always points at this copy, wherever it was installed or moved to,
            // so the autorun watch must never flag the program's own entry.
            try { if (AdminStart.IsProtectedCopy || StartupEntry.IsEnabled()) TrustOwnStartupEntry(); } catch { }

            if (firstRun)
            {
                Level = "WELCOME";
                Ticker = "ANSWER THE WELCOME SCREEN TO START";
                ShowWelcome = true;
                return; // nothing is scanned until the welcome is answered
            }
            StartLoops();
        }

        /// <summary>The welcome is for a first run only: never answered before, and no device list yet.</summary>
        public static bool NeedsWelcome(AppConfig config, bool hasDeviceList)
        {
            return config != null && !config.Welcomed && !hasDeviceList;
        }

        private void StartLoops()
        {
            if (loopsStarted) return;
            loopsStarted = true;
            ApplySyslogSetting();
            var scans = RunLoopAsync();
            var pump = PumpLoopAsync();
            var updates = UpdateLoopAsync();
        }

        /// <summary>The Start watching button on the welcome screen: save what was typed, then begin.</summary>
        private void FinishWelcome()
        {
            if (!ShowWelcome) return;
            if (!SaveSettingsCore(true))
            {
                WelcomeStatus = SettingsStatus;
                return;
            }
            WelcomeStatus = "";
            Ticker = "FIRST SCAN IN PROGRESS";
            Level = "STARTING";
            ShowWelcome = false;
            StartLoops();
        }

        private void ApplyTabs()
        {
            ShowProxmoxTab = (config.ProxmoxHost ?? "").Length > 0;
            ShowRouterTab = config.WatchRouter;
            ShowLogsTab = config.SyslogEnabled;
        }

        /// <summary>Looks for a newer release shortly after start, then once a day.</summary>
        private async Task UpdateLoopAsync()
        {
            await Task.Delay(TimeSpan.FromSeconds(Updater.OfferAnyRelease ? 2 : 20));
            while (true)
            {
                if (config.CheckUpdates || Updater.OfferAnyRelease) await CheckForUpdateAsync(false);
                await Task.Delay(TimeSpan.FromHours(24));
            }
        }

        /// <summary>"manual" is the Check now button: it reports the result even when there is nothing new.</summary>
        public async Task CheckForUpdateAsync(bool manual)
        {
            try
            {
                if (manual) SettingsStatus = "CHECKING GITHUB...";
                string error = "";
                Version current = Updater.CurrentVersion;
                UpdateInfo info = await Task.Run(() => Updater.Check(current, out error));
                ApplyUpdate(info);

                if (manual)
                {
                    if (info != null) SettingsStatus = "VERSION " + info.Version + " IS AVAILABLE. USE THE BUTTON AT THE TOP.";
                    else if (error.Length > 0) SettingsStatus = ("UPDATE CHECK FAILED: " + error).ToUpperInvariant();
                    else SettingsStatus = "YOU HAVE THE LATEST VERSION (" + current.ToString(3) + ")";
                }
            }
            catch (Exception ex)
            {
                Store.LogError("update check", ex);
            }
        }

        /// <summary>Shows (or hides) the update button. Announces each new version once.</summary>
        public void ApplyUpdate(UpdateInfo info)
        {
            if (updateBusy) return; // an install is in progress: leave its button alone
            if (info == null)
            {
                pendingUpdate = null;
                UpdateAvailable = false;
                return;
            }
            pendingUpdate = info;
            updateUrl = info.Url;
            UpdateLabel = "UPDATE AVAILABLE: V" + info.Version;
            UpdateNotes = "What is new in " + info.Version + ":\n\n" + info.Notes + "\n\n"
                + (info.CanInstall ? "Click to update. SecHUD closes, updates and opens again by itself." : "Click to open the download page.");
            UpdateAvailable = true;

            if (announcedVersion != info.Version)
            {
                announcedVersion = info.Version;
                Action<string> handler = UpdateFound;
                if (handler != null) handler("SecHUD " + info.Version + " is available. Open SecHUD and click the yellow update button at the top.");
            }
        }

        /// <summary>
        /// The update button. Asks once, then downloads the release, checks it against its
        /// published checksum, swaps the program files and asks the window to restart. If any
        /// step fails nothing is changed, the reason is shown, and the download page opens so
        /// the update can still be done by hand.
        /// </summary>
        public async void BeginUpdate()
        {
            if (updateBusy) return;
            UpdateInfo info = pendingUpdate;
            Action<string> restart = RestartRequested;
            if (info == null || !info.CanInstall || restart == null)
            {
                OpenDownloadPage();
                return;
            }

            string question = "Update SecHUD to version " + info.Version + " now?\n\n"
                + "SecHUD will download it, close, and open again by itself. It takes a few seconds, "
                + "and your settings and device list are kept.";
            Func<string, bool> ask = Ask ?? Confirm;
            if (ask == null || !ask(question)) return;

            UpdateBusy = true;
            string label = UpdateLabel;
            UpdateLabel = "DOWNLOADING UPDATE...";
            try
            {
                string appDir = Updater.AppDir;
                string error = "";
                bool installed = await Task.Run(() =>
                {
                    string staged;
                    if (!Updater.Prepare(info, ShowUpdateProgress, out staged, out error)) return false;
                    ShowUpdateProgress("INSTALLING...");
                    return Updater.Install(staged, appDir, out error);
                });

                if (!installed)
                {
                    Store.LogError("update", new Exception(error));
                    UpdateLabel = label;
                    UpdateBusy = false;
                    if (ShowMessage != null)
                        ShowMessage("SecHUD could not update itself:\n\n" + error + "\n\nNothing was changed. The download page will open so you can get the new version from there.");
                    OpenDownloadPage();
                    return;
                }

                UpdateLabel = "RESTARTING...";
                restart(System.IO.Path.Combine(appDir, Updater.ExeName));
            }
            catch (Exception ex)
            {
                Store.LogError("update", ex);
                UpdateLabel = label;
                UpdateBusy = false;
                if (ShowMessage != null) ShowMessage("SecHUD could not update itself:\n\n" + ex.Message);
            }
        }

        /// <summary>Replaceable so tests can see the page that would open without opening a browser.</summary>
        public Action<string> PageOpener;

        private void OpenDownloadPage()
        {
            if (PageOpener != null) PageOpener(updateUrl);
            else Launch(updateUrl, "");
        }

        /// <summary>Called from the download thread: shows progress on the update button.</summary>
        private void ShowUpdateProgress(string text)
        {
            SynchronizationContext context = uiContext;
            if (context == null) UpdateLabel = text;
            else context.Post(o => UpdateLabel = text, null);
        }

        /// <summary>Shown in the footer right after an update has restarted the program.</summary>
        /// <summary>A line for the footer at start, for something the user should know once.</summary>
        public void Announce(string note)
        {
            if (!string.IsNullOrEmpty(note)) FooterNote = note;
        }

        public void AnnounceUpdated()
        {
            FooterNote = "UPDATED TO VERSION " + Updater.CurrentVersion.ToString(3);
        }

        private async Task RunLoopAsync()
        {
            while (true)
            {
                await ScanAsync(false);
                await Task.Delay(TimeSpan.FromSeconds(config.ScanSeconds));
            }
        }

        /// <summary>Moves syslog lines and their alerts from the listener thread onto the UI, in batches.</summary>
        private async Task PumpLoopAsync()
        {
            while (true)
            {
                await Task.Delay(1500);
                try { DrainPending(); } catch (Exception ex) { Store.LogError("pump", ex); }
                try { FlushHeldAlerts(DateTime.Now); } catch (Exception ex) { Store.LogError("quiet hours", ex); }
                try { MaybeSendWeeklySummary(DateTime.Now); } catch (Exception ex) { Store.LogError("weekly summary", ex); }
            }
        }

        // ---- weekly summary ----

        /// <summary>The summary as it would be sent right now.</summary>
        public string BuildSummary(DateTime now)
        {
            ScanResult latest = lastResult;
            return Summary.Build(Store.ReadRecentEvents(5000),
                latest == null ? new List<DeviceRecord>() : latest.Devices,
                Level, latest == null ? 0 : latest.OpenDetections.Count,
                now, Environment.MachineName, Updater.CurrentVersion.ToString(3));
        }

        /// <summary>
        /// Sends the weekly summary once seven days have passed since the last one. The first
        /// time it only starts the clock, so nobody gets a summary of a week that has not happened.
        /// It waits for quiet hours to end. Looked at every ten minutes, not on every tick.
        /// </summary>
        public void MaybeSendWeeklySummary(DateTime now)
        {
            if ((now - lastSummaryCheck).TotalMinutes < 10) return;
            lastSummaryCheck = now;
            if (lastResult == null || !config.WeeklySummary || Quiet.IsQuiet(config, now)) return;
            string webhook = Secrets.Unprotect(config.DiscordWebhookProtected);
            if (webhook.Length == 0) return;

            SummaryState state = Store.Load<SummaryState>(Store.SummaryPath);
            DateTime nowUtc = now.ToUniversalTime();
            if (state == null || string.IsNullOrEmpty(state.LastSentUtc))
            {
                Store.Save(Store.SummaryPath, new SummaryState { LastSentUtc = nowUtc.ToString("s") + "Z" });
                return;
            }
            if (!Summary.IsDue(state.LastSentUtc, nowUtc)) return;

            Store.Save(Store.SummaryPath, new SummaryState { LastSentUtc = nowUtc.ToString("s") + "Z" });
            PostToDiscord(webhook, BuildSummary(now));
        }

        /// <summary>The Send summary now button: the same message, straight away, without moving the weekly clock.</summary>
        private void SendSummaryNow()
        {
            string webhook = Secrets.Unprotect(config.DiscordWebhookProtected);
            if (webhook.Length == 0)
            {
                SettingsStatus = "SAVE A DISCORD WEBHOOK FIRST";
                return;
            }
            if (lastResult == null)
            {
                SettingsStatus = "WAIT FOR THE FIRST SCAN TO FINISH";
                return;
            }
            PostToDiscord(webhook, BuildSummary(DateTime.Now));
            SettingsStatus = "SUMMARY SENT. CHECK YOUR DISCORD CHANNEL.";
        }

        // ---- live watch ----

        /// <summary>Starts or stops the watchers to match the settings. Called once the first scan is in.</summary>
        private void ApplyLiveSetting()
        {
            try
            {
                if (!config.LiveWatch)
                {
                    live.Stop();
                    LiveStatus = "LIVE WATCH IS OFF. CHANGES ARE FOUND ON THE NEXT SCAN.";
                    return;
                }
                if (live.IsRunning) return;
                live.Start(config);
                LiveStatus = "LIVE WATCH ON";
            }
            catch (Exception ex)
            {
                Store.LogError("live watch", ex);
                LiveStatus = "LIVE WATCH COULD NOT START. CHANGES ARE FOUND ON THE NEXT SCAN.";
            }
        }

        /// <summary>Watcher thread: hand the signal to the UI thread.</summary>
        private void OnLiveChanged(string reason)
        {
            SynchronizationContext context = uiContext;
            if (context == null) { var ignored = QuickScanAsync(reason); }
            else context.Post(o => { var ignored = QuickScanAsync(reason); }, null);
        }

        /// <summary>
        /// Re-checks this PC right now. If a check is already running, one more follows it, so
        /// a change that lands in the middle is never missed.
        /// </summary>
        public async Task QuickScanAsync(string reason)
        {
            if (demoMode) return; // the demo shows made-up findings and never looks at this PC
            quickReason = reason ?? "";
            if (quickRunning)
            {
                quickAgain = true;
                return;
            }
            quickRunning = true;
            try
            {
                do
                {
                    quickAgain = false;

                    // A setting that never stops changing must not turn into a scan every second.
                    DateTime now = DateTime.Now;
                    while (quickTimes.Count > 0 && (now - quickTimes.Peek()).TotalSeconds > 60) quickTimes.Dequeue();
                    double gap = quickTimes.Count > 10 ? 15 : 1.5;
                    double wait = gap - (now - lastQuickStart).TotalSeconds;
                    if (wait > 0) await Task.Delay(TimeSpan.FromSeconds(wait));

                    lastQuickStart = DateTime.Now;
                    quickTimes.Enqueue(lastQuickStart);
                    string why = quickReason;
                    ScanResult result = await Task.Run(() => scanner.RunQuick());
                    if (result == null) continue;
                    Apply(result);
                    if (live.IsRunning)
                        LiveStatus = ("LIVE WATCH ON | CHECKED " + result.Time.ToString("HH:mm:ss") + " (" + why + ")").ToUpperInvariant();
                }
                while (quickAgain);
            }
            catch (Exception ex)
            {
                Store.LogError("live scan", ex);
            }
            finally
            {
                quickRunning = false;
            }
        }

        public async Task ScanAsync(bool approve)
        {
            if (demoMode) { FooterNote = DemoNote; return; }
            if (IsScanning) return;
            IsScanning = true;
            try
            {
                ScanResult result = await Task.Run(() => scanner.Run(approve));
                Apply(result);
            }
            catch (Exception ex)
            {
                Store.LogError("scan", ex);
                Level = "ERROR";
                IsElevated = true;
                Ticker = ("SCAN FAILED: " + ex.Message).ToUpperInvariant();
            }
            finally
            {
                IsScanning = false;
            }

            if (rescanRequested)
            {
                rescanRequested = false;
                await ScanAsync(false);
            }
        }

        /// <summary>Scans now, or right after the scan that is already running.</summary>
        private void RequestScan()
        {
            if (!loopsStarted) return; // nothing scans until the app has been started (and never inside the tests)
            if (IsScanning) rescanRequested = true;
            else { var ignored = ScanAsync(false); }
        }

        /// <summary>
        /// Refreshes the status after a change that only concerns this PC (a port, an autorun, a
        /// detection). That takes about a second, where a full scan would sweep the whole network first.
        /// </summary>
        private void RequestPcRefresh(string why)
        {
            if (lastResult == null) RequestScan();
            else { var ignored = QuickScanAsync(why); }
        }

        private void Apply(ScanResult result)
        {
            // A full scan and a live check can finish close together. The newer one always wins.
            if (result.Sequence != 0 && result.Sequence < lastSequence) return;
            lastSequence = result.Sequence;

            lastResult = result;
            config = result.Config;
            Level = result.Level;
            IsElevated = result.Elevated;
            Ticker = (result.Ticker ?? "").ToUpperInvariant();
            if (!result.IsQuick) LastScan = "LAST SCAN " + result.Time.ToString("HH:mm:ss");

            SyncRows(PcRows, result.PcRows);
            SyncRows(NetRows, result.NetRows);

            // Devices: update in place so a name being edited keeps its focus. A live check
            // carries the device list over from the last full scan, so there is nothing new in it.
            foreach (DeviceRecord record in result.IsQuick ? new List<DeviceRecord>() : result.Devices)
            {
                DeviceViewModel existing;
                if (deviceIndex.TryGetValue(record.Mac, out existing))
                {
                    existing.Update(record);
                }
                else
                {
                    var created = new DeviceViewModel(this, record);
                    deviceIndex[record.Mac] = created;
                    Devices.Add(created);
                }
            }
            List<DeviceViewModel> ordered = Devices.OrderBy(d => d.SortKey).ToList();
            for (int i = 0; i < ordered.Count; i++)
            {
                int current = Devices.IndexOf(ordered[i]);
                if (current != i) Devices.Move(current, i);
            }
            // A device that was dropped from the list (a guest that never came back) leaves the screen too.
            var stillListed = new HashSet<string>(result.IsQuick ? deviceIndex.Keys : result.Devices.Select(d => d.Mac), StringComparer.OrdinalIgnoreCase);
            foreach (DeviceViewModel gone in Devices.Where(d => !stillListed.Contains(d.Mac)).ToList())
            {
                Devices.Remove(gone);
                deviceIndex.Remove(gone.Mac);
            }
            int unknown = Devices.Count(d => d.IsUnknown && !d.Guest);
            DeviceSummary = "DEVICES (" + Devices.Count + ")" + (unknown > 0 ? " " + unknown + " UNKNOWN" : "");

            RebuildPorts(result.Ports);

            // The autorun list can hold hundreds of rows, so it is only rebuilt when something in it changed.
            int freshAutoruns = result.Autoruns.Count(a => a.IsNew);
            string signature = result.Autoruns.Count + "/" + freshAutoruns + "/"
                + result.Autoruns.Aggregate(17, (hash, a) => unchecked(hash * 31 + (a.Key ?? "").GetHashCode() + (a.IsNew ? 1 : 0) + (a.Note == null ? 0 : 2)));
            if (signature != autorunSignature)
            {
                autorunSignature = signature;
                Autoruns.Clear();
                foreach (AutorunItem a in result.Autoruns.OrderByDescending(x => x.IsNew).ThenBy(x => x.Kind).ThenBy(x => x.Name, StringComparer.OrdinalIgnoreCase))
                {
                    Autoruns.Add(new AutorunViewModel(this)
                    {
                        Key = a.Key, RawKind = a.Kind ?? "", Kind = (a.Kind ?? "").ToUpperInvariant(), Name = a.Name ?? "", Command = a.Command ?? "", IsNew = a.IsNew,
                        Note = a.Note == null ? "" : (a.Note.Text ?? "").ToUpperInvariant(),
                        NoteText = a.Note == null ? "" : (a.Note.Text ?? ""),
                        NoteLevel = a.Note == null ? "" : (a.Note.Level ?? "")
                    });
                }
            }
            AutorunSummary = "AUTORUNS (" + Autoruns.Count + ")" + (freshAutoruns > 0 ? " " + freshAutoruns + " NEW" : "");

            if (!result.IsQuick)
            {
                ApplyProxmox(result.Proxmox);
                ApplyRouter(result.Router);
                ApplyTabs();
                if (loopsStarted) ApplyLiveSetting();
            }
            RulesInfo = Detector.Rules.Length + " BUILT-IN RULES + " + result.CustomRuleCount + " OF YOUR OWN";

            var alerts = new List<EventEntry>();
            foreach (EventEntry e in result.NewEvents)
            {
                allEvents.Insert(0, ToViewModel(e));
                if (e.Severity == "high") alerts.Add(e);
            }
            TrimEvents();

            var open = new HashSet<string>(result.OpenDetections.Select(e => e.Ts + "|" + e.Msg));
            foreach (EventViewModel e in allEvents) e.IsOpen = open.Contains(e.Ts + "|" + e.RawMessage);
            RefreshEvents();
            if (!result.IsQuick || alerts.Count > 0) RefreshHistory(result.Time);

            homeStale = false;
            RebuildHome();
            MaybeStartReview(result);
            if (!result.IsQuick && !caughtLoaded) RefreshCaught();
            SendAlerts(alerts);
        }

        private void ApplyProxmox(ProxmoxSnapshot snapshot)
        {
            Guests.Clear();
            if (snapshot == null || !snapshot.Configured)
            {
                ProxmoxStatus = "NOT SET UP. ADD THE HOST AND AN API TOKEN IN SETTINGS.";
                return;
            }
            if (!snapshot.Ok)
            {
                ProxmoxStatus = ("PROXMOX API: " + (snapshot.CertChanged
                    ? "the certificate changed, so the connection was refused. Approve all if you replaced it yourself."
                    : snapshot.Error)).ToUpperInvariant();
                return;
            }
            ProxmoxStatus = snapshot.Summary.ToUpperInvariant();
            foreach (ProxmoxGuest g in snapshot.Guests)
            {
                Guests.Add(new GuestViewModel
                {
                    Id = g.Id,
                    Kind = g.Kind,
                    Name = g.Name,
                    Status = (g.Status ?? "").ToUpperInvariant(),
                    Cpu = g.Cpu,
                    Memory = g.Memory,
                    IsRunning = g.Running
                });
            }
        }

        private void ApplyRouter(RouterSnapshot router)
        {
            Forwards.Clear();
            if (router == null || !router.Found)
            {
                RouterStatus = ("ROUTER: " + (router == null || router.Note.Length == 0 ? "no answer" : router.Note)).ToUpperInvariant();
                return;
            }
            RouterStatus = ("EXTERNAL ADDRESS " + (router.ExternalIp.Length > 0 ? router.ExternalIp : "UNKNOWN")
                + "  |  " + router.Forwards.Count + " PORT FORWARD(S)").ToUpperInvariant();
            Func<ForwardInfo, bool> ignored = f => Scanner.MatchesForwardRule(config, f);
            Func<ForwardInfo, bool> flagged = f => f.IsNew && !ignored(f);
            foreach (ForwardInfo f in router.Forwards.OrderByDescending(flagged).ThenBy(x => x.ExternalPort))
            {
                bool isIgnored = ignored(f);
                Forwards.Add(new ForwardViewModel(this)
                {
                    Key = f.Key,
                    Info = f,
                    Port = f.Protocol + " " + f.ExternalPort,
                    Target = f.TargetText.ToUpperInvariant(),
                    Description = (f.Description ?? "") + (isIgnored ? "  (IGNORED)" : ""),
                    Ignored = isIgnored,
                    IsNew = flagged(f)
                });
            }
            RebuildHome();
        }

        // ---- router forwards: deny and ignore ----

        /// <summary>Deny: ask the router to close the forward, so the port is no longer open to the internet.</summary>
        public async void DenyForward(ForwardViewModel forward)
        {
            if (forward == null || forward.Info == null) return;
            ForwardInfo info = forward.Info;
            string label = info.Protocol + " " + info.ExternalPort + (string.IsNullOrWhiteSpace(info.Description) ? "" : " (" + info.Description + ")");
            string question = "Close this port on the router?\n\n" + label + "\n\n"
                + "It stops being reachable from the internet. If the program that asked for it is still running it may ask again. "
                + "To stop that for good, switch the feature off in the program itself (in Plex that is Settings, Remote Access).";
            if (Confirm == null || !Confirm(question)) return;

            try
            {
                string error = await Task.Run(() => Upnp.Deleter(info.Protocol, info.ExternalPort)) ?? "";
                if (error.Length > 0)
                {
                    FooterNote = "NOT CLOSED: " + label.ToUpperInvariant();
                    if (ShowMessage != null) ShowMessage("Could not close " + label + ".\n\n" + char.ToUpperInvariant(error[0]) + error.Substring(1) + ".");
                    return;
                }

                // If it ever comes back it should be flagged again, so it leaves the baseline too.
                await Task.Run(() => scanner.ForgetForward(info.Key));
                if (lastResult != null && lastResult.Router != null) lastResult.Router.Forwards.Remove(info);
                Forwards.Remove(forward);
                MarkHomeStale();
                FooterNote = "CLOSED ON THE ROUTER: " + label.ToUpperInvariant();
                AddEvents(new List<EventEntry>
                {
                    new EventEntry { Ts = DateTime.Now.ToString("s"), Type = "deny", Severity = "info", Msg = "denied router forward " + label + ": closed on the router" }
                });
                RequestScan();
            }
            catch (Exception ex)
            {
                Store.LogError("deny forward", ex);
                if (ShowMessage != null) ShowMessage("Could not close " + label + ".\n\n" + ex.Message);
            }
        }

        /// <summary>Ignore: forwards with this name are expected from now on.</summary>
        public async void IgnoreForward(ForwardViewModel forward)
        {
            if (forward == null || !forward.CanIgnore) return;
            ForwardRule rule = Scanner.RuleFor(forward.Info);
            if (rule == null) return;
            string question = "Ignore port forwards named \"" + rule.Description + "\"?\n\n"
                + "A program names the forwards it asks the router for. From now on a new forward with this name"
                + (rule.Client.Length > 0 ? ", going to " + rule.Client + "," : "") + " is accepted without an alert.\n\n"
                + (rule.Client.Length > 0
                    ? "A forward with another name, or one going to another device, is still flagged."
                    : "Know the limit: the router takes the program's word for the name, and your router does not say which device asked. "
                      + "So anything on your network that names its forward the same way is ignored too. A forward with any other name is still flagged.")
                + "\n\nYou can undo this in Settings under Ignored programs.";
            if (Confirm == null || !Confirm(question)) return;
            await ChangeForwardRule(rule, true);
        }

        private async Task ChangeForwardRule(ForwardRule rule, bool ignore)
        {
            try
            {
                await Task.Run(() =>
                {
                    AppConfig updated = Store.LoadConfig();
                    updated.IgnoredForwards.RemoveAll(r => string.Equals(r.Description, rule.Description, StringComparison.OrdinalIgnoreCase) && (r.Client ?? "") == (rule.Client ?? ""));
                    if (ignore) updated.IgnoredForwards.Add(rule);
                    updated.Normalize();
                    Store.Save(Store.ConfigPath, updated);
                });
                config = Store.LoadConfig();
                if (lastResult != null) ApplyRouter(lastResult.Router);
                RefreshPrograms(lastResult == null ? new List<PortInfo>() : lastResult.Ports);
                FooterNote = ((ignore ? "IGNORING FORWARDS NAMED: " : "NO LONGER IGNORING FORWARDS NAMED: ") + rule.Description).ToUpperInvariant();
                AddEvents(new List<EventEntry>
                {
                    new EventEntry { Ts = DateTime.Now.ToString("s"), Type = "approve", Severity = "info",
                        Msg = (ignore ? "now ignoring router forwards named " : "stopped ignoring router forwards named ") + rule.Description }
                });
                RequestScan(); // the router row and the overall status come from a full scan
            }
            catch (Exception ex)
            {
                Store.LogError("ignore forward", ex);
                if (ShowMessage != null) ShowMessage("Could not save that.\n\n" + ex.Message);
            }
        }

        private static void SyncRows(ObservableCollection<RowViewModel> target, List<CheckRow> source)
        {
            while (target.Count > source.Count) target.RemoveAt(target.Count - 1);
            for (int i = 0; i < source.Count; i++)
            {
                if (i >= target.Count) target.Add(new RowViewModel());
                target[i].Label = (source[i].Label ?? "").ToUpperInvariant();
                target[i].Value = (source[i].Value ?? "").ToUpperInvariant();
                target[i].IsAlert = source[i].IsAlert;
            }
        }

        // ---- events ----

        private EventViewModel ToViewModel(EventEntry e)
        {
            return new EventViewModel(this)
            {
                Ts = e.Ts ?? "",
                RawMessage = e.Msg ?? "",
                Time = ShortTime(e.Ts),
                Severity = (e.Severity ?? "").ToUpperInvariant(),
                Technique = e.Technique ?? "",
                Message = (e.Msg ?? "").ToUpperInvariant(),
                IsHigh = e.Severity == "high"
            };
        }

        private static string Describe(EventEntry e)
        {
            return string.IsNullOrEmpty(e.Technique) ? e.Msg : e.Msg + " [" + e.Technique + "]";
        }

        private void TrimEvents()
        {
            if (allEvents.Count > MaxShown) allEvents.RemoveRange(MaxShown, allEvents.Count - MaxShown);
        }

        private void RefreshEvents()
        {
            string filter = eventFilter.Trim().ToUpperInvariant();
            Events.Clear();
            foreach (EventViewModel e in allEvents)
            {
                if (filter.Length == 0 || e.Message.Contains(filter) || e.Technique.ToUpperInvariant().Contains(filter) || e.Severity.Contains(filter))
                    Events.Add(e);
            }
            EventSummary = "EVENTS (" + allEvents.Count + ")";
            RebuildRecent();
        }

        /// <summary>"2026-11-18T03:41:07" becomes "11-18 03:41".</summary>
        public static string ShortTime(string iso)
        {
            DateTime when;
            if (DateTime.TryParse(iso, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out when))
                return when.ToString("MM-dd HH:mm");
            return iso ?? "";
        }

        /// <summary>
        /// Tells the user about new high events: a Windows notification for the latest one, and
        /// every one of them to Discord. During quiet hours the ordinary ones are held for a summary.
        /// </summary>
        private void SendAlerts(List<EventEntry> alerts)
        {
            if (alerts == null || alerts.Count == 0) return;

            if (config.Notify)
            {
                string shown = Describe(alerts[alerts.Count - 1]);
                if (alerts.Count > 1) shown += " (+" + (alerts.Count - 1) + " more)";
                Action<string> handler = AlertRaised;
                if (handler != null) handler(shown);
            }

            string webhook = Secrets.Unprotect(config.DiscordWebhookProtected);
            if (webhook.Length == 0) return;

            bool quiet = Quiet.IsQuiet(config, DateTime.Now);
            var sendNow = new List<string>();
            foreach (EventEntry e in alerts)
            {
                if (quiet && !Quiet.IsUrgent(e))
                {
                    if (heldAlerts.Count < 200) heldAlerts.Add(ShortTime(e.Ts) + " " + Describe(e));
                }
                else sendNow.Add(Describe(e));
            }
            if (sendNow.Count == 0) return;

            string text = "SecHUD alert on " + Environment.MachineName + ": "
                + (sendNow.Count == 1 ? sendNow[0] : "\n- " + string.Join("\n- ", sendNow));
            PostToDiscord(webhook, text);
        }

        /// <summary>Once quiet hours are over, everything that was held goes out as one message.</summary>
        public void FlushHeldAlerts(DateTime now)
        {
            if (heldAlerts.Count == 0 || Quiet.IsQuiet(config, now)) return;
            string webhook = Secrets.Unprotect(config.DiscordWebhookProtected);
            string text = Quiet.Digest(heldAlerts, Environment.MachineName);
            heldAlerts.Clear();
            if (webhook.Length > 0) PostToDiscord(webhook, text);
        }

        /// <summary>How many alerts are waiting for quiet hours to end.</summary>
        public int HeldAlertCount { get { return heldAlerts.Count; } }

        /// <summary>Replaceable so tests can see what would be posted without sending anything.</summary>
        public Action<string, string> DiscordPoster;

        private void PostToDiscord(string webhook, string text)
        {
            if (DiscordPoster != null)
            {
                DiscordPoster(webhook, text);
                return;
            }
            Task.Run(() =>
            {
                string error;
                if (!Discord.Send(webhook, text, out error)) Store.LogError("discord", new Exception(error));
            });
        }

        // ---- syslog ----

        private void ApplySyslogSetting()
        {
            if (!config.SyslogEnabled)
            {
                syslog.Stop();
                SyslogStatus = "SYSLOG INTAKE IS OFF. TURN IT ON IN SETTINGS.";
                return;
            }
            if (syslog.IsRunning && syslog.Port == config.SyslogPort) return;

            string error;
            if (syslog.Start(config.SyslogPort, out error))
                SyslogStatus = "LISTENING ON UDP " + config.SyslogPort + ". POINT YOUR DEVICES' SYSLOG AT THIS PC.";
            else
                SyslogStatus = ("COULD NOT LISTEN ON UDP " + config.SyslogPort + ": " + error).ToUpperInvariant();
        }

        /// <summary>Listener thread: store the line and check it, but touch nothing on screen.</summary>
        private void OnSyslogReceived(SyslogMessage message)
        {
            Store.AppendLine(Store.SyslogPath,
                message.Time.ToString("s") + "\t" + message.Source + "\t" + message.Severity + "\t" + message.Text,
                10L * 1024 * 1024);
            pendingLogs.Enqueue(message);

            EventEntry alert = syslogRule.Check(message);
            if (alert != null) pendingEvents.Enqueue(alert);
        }

        /// <summary>UI thread: show what the listener has queued up.</summary>
        public void DrainPending()
        {
            bool logsChanged = false;
            SyslogMessage message;
            while (pendingLogs.TryDequeue(out message))
            {
                allLogs.Insert(0, new LogViewModel
                {
                    Time = message.Time.ToString("MM-dd HH:mm:ss"),
                    Source = message.Source,
                    Text = message.Text,
                    IsHigh = message.Severity <= 3
                });
                logsChanged = true;
            }
            if (logsChanged)
            {
                if (allLogs.Count > MaxLogsKept) allLogs.RemoveRange(MaxLogsKept, allLogs.Count - MaxLogsKept);
                RefreshLogs();
            }

            var fresh = new List<EventEntry>();
            EventEntry entry;
            while (pendingEvents.TryDequeue(out entry)) fresh.Add(entry);
            if (fresh.Count > 0) AddEvents(fresh);
        }

        private void AddEvents(List<EventEntry> entries)
        {
            Store.AppendEvents(entries);
            var alerts = new List<EventEntry>();
            foreach (EventEntry e in entries)
            {
                allEvents.Insert(0, ToViewModel(e));
                if (e.Severity == "high") alerts.Add(e);
            }
            TrimEvents();
            RefreshEvents();
            SendAlerts(alerts);
        }

        private void RefreshLogs()
        {
            string filter = logFilter.Trim();
            Logs.Clear();
            foreach (LogViewModel log in allLogs)
            {
                if (filter.Length == 0
                    || log.Text.IndexOf(filter, StringComparison.OrdinalIgnoreCase) >= 0
                    || log.Source.IndexOf(filter, StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    Logs.Add(log);
                    if (Logs.Count >= MaxShown) break;
                }
            }
            LogSummary = "LOGS (" + allLogs.Count + ")";
        }

        // ---- history charts ----

        private void RefreshHistory(DateTime now)
        {
            const int hours = 24;
            List<HistoryPoint> points = History.Load(now, hours);

            double[] online = History.Hourly(points, now, hours, p => p.Online, false);
            double[] alerts = History.Hourly(points, now, hours, p => p.HighEvents, true);
            double[] elevated = History.Hourly(points, now, hours, p => p.Elevated ? 1 : 0, false);

            FillBars(DeviceBars, online, now, v => v + " online", v => false);
            FillBars(AlertBars, alerts, now, v => v + " alert(s)", v => v > 0);
            FillBars(StatusBars, elevated.Select(v => v < 0 ? -1.0 : 1.0).ToArray(), now, v => "", v => false);
            for (int i = 0; i < hours; i++)
            {
                StatusBars[i].Height = elevated[i] < 0 ? 2 : 14;
                StatusBars[i].IsAlert = elevated[i] > 0;
                StatusBars[i].Tip = HourLabel(now, hours, i) + (elevated[i] < 0 ? "  no data" : (elevated[i] > 0 ? "  elevated" : "  nominal"));
            }
            // Bars are replaced, not mutated, so swap the collection contents to refresh the bindings.
            var copy = StatusBars.ToList();
            StatusBars.Clear();
            foreach (BarViewModel bar in copy) StatusBars.Add(bar);

            var uptime = History.Uptime(points).OrderBy(u => u.Key, StringComparer.OrdinalIgnoreCase).ToList();
            while (UptimeRows.Count > uptime.Count) UptimeRows.RemoveAt(UptimeRows.Count - 1);
            for (int i = 0; i < uptime.Count; i++)
            {
                if (i >= UptimeRows.Count) UptimeRows.Add(new RowViewModel());
                UptimeRows[i].Label = uptime[i].Key.ToUpperInvariant();
                UptimeRows[i].Value = uptime[i].Value + "% UP";
                UptimeRows[i].IsAlert = uptime[i].Value < 99;
            }
        }

        private static void FillBars(ObservableCollection<BarViewModel> target, double[] values, DateTime now,
            Func<double, string> describe, Func<double, bool> isAlert)
        {
            double max = Math.Max(1, values.Where(v => v > 0).DefaultIfEmpty(1).Max());
            target.Clear();
            for (int i = 0; i < values.Length; i++)
            {
                double v = values[i];
                target.Add(new BarViewModel
                {
                    Height = v < 0 ? 0 : Math.Max(2, Math.Round(v / max * ChartHeight)),
                    IsAlert = v >= 0 && isAlert(v),
                    Tip = HourLabel(now, values.Length, i) + (v < 0 ? "  no data" : "  " + describe(v))
                });
            }
        }

        private static string HourLabel(DateTime now, int hours, int index)
        {
            return now.AddHours(-(hours - 1 - index)).ToString("HH") + ":00";
        }

        // ---- device actions (file and network work happens off the UI thread) ----

        public void RenameDevice(string mac, string name)
        {
            Task.Run(() =>
            {
                try
                {
                    lock (Store.DevicesLock)
                    {
                        List<DeviceRecord> devices = Store.Load<List<DeviceRecord>>(Store.DevicesPath);
                        if (devices == null) return;
                        DeviceRecord match = devices.FirstOrDefault(d => d != null
                            && string.Equals(Scanner.NormalizeMac(d.Mac), mac, StringComparison.OrdinalIgnoreCase));
                        if (match == null) return;
                        match.Name = name;
                        Store.Save(Store.DevicesPath, devices);
                    }
                }
                catch (Exception ex)
                {
                    Store.LogError("rename", ex);
                }
            });
        }

        public async void ApproveDevice(DeviceViewModel device)
        {
            if (device == null || !device.IsUnknown) return;
            device.Approved = true;
            MarkHomeStale();
            string mac = device.Mac;
            string label = device.Ip + (device.Name.Length > 0 ? " (" + device.Name + ")" : "");
            try
            {
                await Task.Run(() =>
                {
                    lock (Store.DevicesLock)
                    {
                        List<DeviceRecord> devices = Store.Load<List<DeviceRecord>>(Store.DevicesPath);
                        if (devices == null) return;
                        foreach (DeviceRecord d in devices)
                        {
                            if (d != null && string.Equals(Scanner.NormalizeMac(d.Mac), mac, StringComparison.OrdinalIgnoreCase))
                                d.Approved = true;
                        }
                        Store.Save(Store.DevicesPath, devices);
                    }
                });
                AddEvents(new List<EventEntry>
                {
                    new EventEntry { Ts = DateTime.Now.ToString("s"), Type = "approve", Severity = "info", Msg = "approved device " + label + " " + mac }
                });
                RequestScan(); // refresh the overall status
            }
            catch (Exception ex)
            {
                Store.LogError("approve", ex);
            }
        }

        /// <summary>Starts or stops watching one device. A watched device raises an alert when it goes offline.</summary>
        public async void ToggleWatch(DeviceViewModel device)
        {
            if (device == null || device.IsUnknown) return;
            bool watch = !device.Watched;
            device.Watched = watch;
            if (!watch) device.Down = false;
            string mac = device.Mac;
            string label = (device.Name.Length > 0 ? device.Name : device.Ip) + " " + mac;
            try
            {
                await Task.Run(() =>
                {
                    lock (Store.DevicesLock)
                    {
                        List<DeviceRecord> devices = Store.Load<List<DeviceRecord>>(Store.DevicesPath);
                        if (devices == null) return;
                        foreach (DeviceRecord d in devices)
                        {
                            if (d == null || !string.Equals(Scanner.NormalizeMac(d.Mac), mac, StringComparison.OrdinalIgnoreCase)) continue;
                            d.Watched = watch;
                            d.Missed = 0;
                            d.Down = false;
                        }
                        Store.Save(Store.DevicesPath, devices);
                    }
                });
                AddEvents(new List<EventEntry>
                {
                    new EventEntry { Ts = DateTime.Now.ToString("s"), Type = "device-watch", Severity = "info",
                        Msg = (watch ? "now watching device " : "stopped watching device ") + label }
                });
                if (!watch) RequestScan(); // clears a DOWN flag from the status
            }
            catch (Exception ex)
            {
                Store.LogError("watch", ex);
            }
        }

        public void ApprovePort(PortViewModel port)
        {
            if (port == null || !port.IsNew) return;
            port.IsNew = false;
            MarkHomeStale();
            RunApproval(() => scanner.ApprovePort(port.Port), "approved listening port " + port.Port, true);
        }

        /// <summary>
        /// Ignore program (the button on a flagged port): from now on no port this exact program
        /// opens is flagged. For software that opens different ports each time it runs, where
        /// approving ports one by one never ends.
        /// </summary>
        public void TrustProgram(PortViewModel port)
        {
            if (port == null || !port.CanTrust) return;
            IgnoreProgram(port.ProgramPath, port.NoteText);
        }

        /// <summary>Set by the window: lets the user browse to a program file. Returns null when they cancel.</summary>
        public Func<string> PickProgram { get; set; }

        /// <summary>Add a program (Settings): ignore one that is not running right now, by browsing to it.</summary>
        private void AddIgnoredProgram()
        {
            if (PickProgram == null) return;
            string path = PickProgram();
            if (string.IsNullOrWhiteSpace(path)) return;
            if (Scanner.IsTrustedProgram(config, path))
            {
                FooterNote = "ALREADY IGNORED: " + path.ToUpperInvariant();
                return;
            }
            IgnoreProgram(path.Trim(), "");
        }

        /// <summary>Adds a program to the ignored list, after asking.</summary>
        public async void IgnoreProgram(string path, string note)
        {
            if (string.IsNullOrWhiteSpace(path)) return;
            if (string.IsNullOrEmpty(note))
            {
                // Chosen from Settings: say what is known about the program before it is trusted.
                TrustNote known = null;
                try { known = Trust.DescribeCommand("\"" + path + "\""); } catch { }
                note = known == null ? "" : known.Text;
            }
            string question = "Ignore ports opened by this program?\n\n" + path + "\n"
                + (string.IsNullOrEmpty(note) ? "" : "\n" + note + "\n")
                + "\nEvery port it opens from now on is accepted without an alert. Only this exact file is ignored: "
                + "a program with the same name in another folder is still flagged. You can undo this in Settings under Ignored programs.";
            if (Confirm == null || !Confirm(question)) return;
            await ChangeIgnored(path, true);
        }

        /// <summary>Takes a program off the ignored list. Its ports are flagged again like anyone else's.</summary>
        public async void StopIgnoringProgram(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return;
            await ChangeIgnored(path, false);
        }

        private async Task ChangeIgnored(string path, bool ignore)
        {
            try
            {
                await Task.Run(() =>
                {
                    AppConfig updated = Store.LoadConfig();
                    updated.TrustedPrograms.RemoveAll(p => string.Equals((p ?? "").Trim().Trim('"'), path, StringComparison.OrdinalIgnoreCase));
                    if (ignore) updated.TrustedPrograms.Add(path);
                    updated.Normalize();
                    Store.Save(Store.ConfigPath, updated);
                });
                config = Store.LoadConfig();
                RebuildPorts(lastResult == null ? new List<PortInfo>() : lastResult.Ports);
                FooterNote = ((ignore ? "IGNORING: " : "NO LONGER IGNORING: ") + path).ToUpperInvariant();
                AddEvents(new List<EventEntry>
                {
                    new EventEntry { Ts = DateTime.Now.ToString("s"), Type = "approve", Severity = "info",
                        Msg = (ignore ? "now ignoring ports opened by " : "stopped ignoring ports opened by ") + path }
                });
                RequestPcRefresh(ignore ? "ignored program" : "ignore removed");
            }
            catch (Exception ex)
            {
                Store.LogError("ignore program", ex);
                if (ShowMessage != null) ShowMessage("Could not save that.\n\n" + ex.Message);
            }
        }

        /// <summary>
        /// Redraws the Ports tab and the two lists in Settings from a scan's ports and the current
        /// ignored list. Also called right after the ignored list changes, so the buttons follow at once.
        /// </summary>
        private void RebuildPorts(List<PortInfo> ports)
        {
            ports = ports ?? new List<PortInfo>();
            Func<PortInfo, bool> ignored = p => Scanner.IsTrustedProgram(config, p.Path);
            Func<PortInfo, bool> flagged = p => p.IsNew && !ignored(p);

            Ports.Clear();
            foreach (PortInfo p in ports.OrderByDescending(flagged).ThenBy(x => x.Port))
            {
                bool isIgnored = ignored(p);
                Ports.Add(new PortViewModel(this)
                {
                    Port = p.Port, Process = (p.Process ?? "").ToUpperInvariant() + (isIgnored ? "  (IGNORED)" : ""), IsNew = flagged(p),
                    ProgramPath = p.Path ?? "",
                    Plain = Doors.Plain(p.Port),
                    Ignored = isIgnored,
                    Note = p.Note == null ? "" : (p.Note.Text ?? "").ToUpperInvariant(),
                    NoteText = p.Note == null ? "" : (p.Note.Text ?? ""),
                    NoteLevel = p.Note == null ? "" : (p.Note.Level ?? "")
                });
            }
            RefreshPrograms(ports);
            int freshPorts = ports.Count(flagged);
            PortSummary = "PORTS (" + Ports.Count + ")" + (freshPorts > 0 ? " " + freshPorts + " NEW" : "");
            RebuildHome();
        }

        /// <summary>Rebuilds the two lists in Settings: what is ignored, and what could be.</summary>
        private void RefreshPrograms(List<PortInfo> ports)
        {
            IgnoredPrograms.Clear();
            foreach (string path in config.TrustedPrograms.OrderBy(p => p, StringComparer.OrdinalIgnoreCase))
                IgnoredPrograms.Add(new ProgramViewModel(path, "", StopIgnoringProgram));

            ListeningPrograms.Clear();
            var groups = (ports ?? new List<PortInfo>())
                .Where(p => !string.IsNullOrEmpty(p.Path) && !Scanner.IsTrustedProgram(config, p.Path))
                .GroupBy(p => p.Path, StringComparer.OrdinalIgnoreCase)
                .OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase);
            foreach (var group in groups)
            {
                List<int> numbers = group.Select(p => p.Port).OrderBy(n => n).ToList();
                string detail = (numbers.Count == 1 ? "PORT " : "PORTS ") + string.Join(", ", numbers.Take(6)) + (numbers.Count > 6 ? " AND " + (numbers.Count - 6) + " MORE" : "");
                ListeningPrograms.Add(new ProgramViewModel(group.Key, detail, path => IgnoreProgram(path, "")));
            }
            IgnoredForwardRules.Clear();
            foreach (ForwardRule rule in config.IgnoredForwards.OrderBy(r => r.Description, StringComparer.OrdinalIgnoreCase))
            {
                ForwardRule captured = rule;
                IgnoredForwardRules.Add(new ProgramViewModel(rule.Description,
                    string.IsNullOrEmpty(rule.Client) ? "ROUTER FORWARDS WITH THIS NAME, FROM ANY DEVICE" : "ROUTER FORWARDS WITH THIS NAME, GOING TO " + rule.Client,
                    () => { var ignored = ChangeForwardRule(captured, false); }));
            }
            Raise("NoIgnoredPrograms");
            Raise("NoListeningPrograms");
            Raise("HasIgnoredForwards");
        }

        public void ApproveAutorun(AutorunViewModel item)
        {
            if (item == null || !item.IsNew) return;
            item.IsNew = false;
            autorunSignature = ""; // make the next scan redraw the list
            MarkHomeStale();
            RunApproval(() => scanner.ApproveAutorun(item.Key), "approved autorun " + item.Name, true);
        }

        /// <summary>Deny: take the startup item out of Windows. Asks first, and keeps a copy.</summary>
        public async void DenyAutorun(AutorunViewModel item)
        {
            if (item == null || !item.IsNew) return;

            string question = "Remove this startup item from Windows?\n\n"
                + item.Kind + ":  " + item.Name + "\n"
                + (string.IsNullOrEmpty(item.Command) ? "" : item.Command + "\n")
                + (string.IsNullOrEmpty(item.NoteText) ? "" : "\n" + item.NoteText + "\n")
                + "\nA record is kept, and the Restore button under the list puts it back.";
            if (Confirm == null || !Confirm(question)) return;
            if (demoMode)
            {
                // Nothing in the demo is real, so nothing in Windows is touched.
                item.IsNew = false;
                MarkHomeStale();
                return;
            }

            var target = new AutorunItem { Kind = item.RawKind, Name = item.Name, Command = item.Command };
            try
            {
                string message = "";
                bool removed = await Task.Run(() => SecHUD.Autoruns.Remove(target, out message));
                if (!removed)
                {
                    FooterNote = "NOT REMOVED: " + item.Name.ToUpperInvariant();
                    if (ShowMessage != null) ShowMessage("Could not remove " + item.Name + ".\n\n" + message);
                    return;
                }

                item.IsNew = false;
                autorunSignature = ""; // make the next scan redraw the list
                MarkHomeStale();
                RefreshRemoved();
                FooterNote = ("DENIED: " + item.Name + " (" + message + ")").ToUpperInvariant();
                AddEvents(new List<EventEntry>
                {
                    new EventEntry { Ts = DateTime.Now.ToString("s"), Type = "deny", Severity = "info",
                        Msg = "denied " + target.Kind + " autorun " + target.Name + ": " + message
                              + (string.IsNullOrEmpty(target.Command) ? "" : " (was: " + target.Command + ")") }
                });
                RequestPcRefresh("denied");
            }
            catch (Exception ex)
            {
                Store.LogError("deny", ex);
                if (ShowMessage != null) ShowMessage("Could not remove " + item.Name + ".\n\n" + ex.Message);
            }
        }

        /// <summary>Restore: put a denied startup item back, and trust it so it is not flagged again.</summary>
        public async void RestoreAutorun(RemovedViewModel item)
        {
            if (item == null || demoMode) return;
            string question = "Put this startup item back into Windows?\n\n" + item.Kind + ":  " + item.Name + "\n"
                + (string.IsNullOrEmpty(item.Command) ? "" : item.Command + "\n");
            if (Confirm == null || !Confirm(question)) return;

            RemovedRecord record = item.Record;
            try
            {
                string message = "";
                bool restored = await Task.Run(() =>
                {
                    if (!SecHUD.Autoruns.Restore(record, out message)) return false;
                    scanner.ApproveAutorun(SecHUD.Autoruns.KeyAfterRestore(record));
                    return true;
                });
                if (!restored)
                {
                    FooterNote = "NOT RESTORED: " + item.Name.ToUpperInvariant();
                    if (ShowMessage != null) ShowMessage("Could not put " + item.Name + " back.\n\n" + message);
                    return;
                }

                autorunSignature = "";
                RefreshRemoved();
                FooterNote = ("RESTORED: " + item.Name + " (" + message + ")").ToUpperInvariant();
                AddEvents(new List<EventEntry>
                {
                    new EventEntry { Ts = DateTime.Now.ToString("s"), Type = "restore", Severity = "info",
                        Msg = "restored " + record.Kind + " autorun " + record.Name + ": " + message }
                });
                RequestPcRefresh("restored");
            }
            catch (Exception ex)
            {
                Store.LogError("restore", ex);
                if (ShowMessage != null) ShowMessage("Could not put " + item.Name + " back.\n\n" + ex.Message);
            }
        }

        /// <summary>Rebuilds the list of denied items that can still be put back, newest first.</summary>
        public void RefreshRemoved()
        {
            try
            {
                List<RemovedRecord> records = SecHUD.Autoruns.LoadRemoved();
                Removed.Clear();
                foreach (RemovedRecord record in records.Where(r => !r.Restored).Reverse().Take(50))
                    Removed.Add(new RemovedViewModel(this, record));
                HasRemoved = Removed.Count > 0;
            }
            catch (Exception ex)
            {
                Store.LogError("removed list", ex);
            }
        }

        public void ApproveForward(ForwardViewModel forward)
        {
            if (forward == null || !forward.IsNew) return;
            forward.IsNew = false;
            MarkHomeStale();
            RunApproval(() => scanner.ApproveForward(forward.Key), "approved router forward " + forward.Port + " -> " + forward.Target, false);
        }

        public void DismissDetection(EventViewModel item)
        {
            if (item == null || !item.IsOpen) return;
            item.IsOpen = false;
            MarkHomeStale();
            RunApproval(() => scanner.DismissDetection(item.Ts, item.RawMessage), "dismissed detection: " + item.RawMessage, true);
        }

        /// <summary>Writes the change off the UI thread, logs it, then rescans so the status reflects it.</summary>
        private async void RunApproval(Action change, string logMessage, bool pcOnly)
        {
            try
            {
                await Task.Run(change);
                AddEvents(new List<EventEntry>
                {
                    new EventEntry { Ts = DateTime.Now.ToString("s"), Type = "approve", Severity = "info", Msg = logMessage }
                });
                if (pcOnly) RequestPcRefresh("approved"); else RequestScan();
            }
            catch (Exception ex)
            {
                Store.LogError("approve", ex);
            }
        }

        public async void ScanDevicePorts(DeviceViewModel device)
        {
            if (device == null || device.OpenPorts == "SCANNING...") return;
            string ip = device.Ip;
            device.ShowDoors(new List<DoorViewModel>());
            device.OpenPorts = "SCANNING...";
            try
            {
                if (device.IsSelf && !demoMode && lastResult != null)
                {
                    // This PC: Windows already gave the complete list, so nothing is probed.
                    List<DoorRow> own = Doors.DescribeOwn(lastResult.Ports, ip, lastResult.Router);
                    device.ShowDoors(own.Select(d => new DoorViewModel(this, d)), DeviceViewModel.OwnNote);
                    device.OpenPorts = Doors.Summary(own);
                    return;
                }
                List<PortHit> hits = demoMode ? DemoHits() : await PortScanner.ScanAsync(ip, 600);
                string summary = PortScanner.Describe(hits);
                List<DoorRow> doors = Doors.Describe(hits, ip, lastResult == null ? null : lastResult.Router);
                device.ShowDoors(doors.Select(d => new DoorViewModel(this, d)));
                device.OpenPorts = Doors.Summary(doors);
                AddEvents(new List<EventEntry>
                {
                    new EventEntry { Ts = DateTime.Now.ToString("s"), Type = "port-scan", Severity = "info", Msg = "door check of " + ip + ": " + Doors.Summary(doors) + " (" + summary + ")" }
                });
            }
            catch (Exception ex)
            {
                device.ShowDoors(new List<DoorViewModel>());
                device.OpenPorts = "The check failed: " + ex.Message;
            }
        }

        // ---- report ----

        private void ExportReport()
        {
            if (lastResult == null)
            {
                FooterNote = "WAIT FOR THE FIRST SCAN TO FINISH";
                return;
            }
            try
            {
                string path = Report.Save(lastResult, Store.ReadRecentEvents(100));
                FooterNote = "REPORT SAVED: " + path.ToUpperInvariant();
                Launch(path, "");
            }
            catch (Exception ex)
            {
                Store.LogError("report", ex);
                FooterNote = ("REPORT FAILED: " + ex.Message).ToUpperInvariant();
            }
        }

        // ---- settings ----

        private void LoadSettingsForm()
        {
            SetScanSeconds = config.ScanSeconds.ToString();
            SetLoginThreshold = config.FailedLoginThreshold.ToString();
            SetScanLan = config.ScanLan;
            SetNotify = config.Notify;
            SetWatchEvents = config.WatchEvents;
            SetWatchAutoruns = config.WatchAutoruns;
            SetSyslogEnabled = config.SyslogEnabled;
            SetSyslogPort = config.SyslogPort.ToString();
            SetProxmoxHost = config.ProxmoxHost;
            SetProxmoxTokenId = config.ProxmoxTokenId;
            SetDiscordWebhook = "";
            SetProxmoxSecret = "";
            SetWatchedHosts = FormatHosts(config.WatchedHosts);
            SetHomeWifiName = config.HomeWifiName;
            SetWatchWifi = config.WatchWifi;
            SetWatchRouter = config.WatchRouter;
            SetCheckUpdates = config.CheckUpdates;
            SetLiveWatch = config.LiveWatch;
            SetGuestPrivate = config.GuestPrivate;
            SetWeeklySummary = config.WeeklySummary;
            SetQuietHours = config.QuietHours;
            SetQuietStart = config.QuietStart;
            SetQuietEnd = config.QuietEnd;
            DiscordState = config.DiscordWebhookProtected.Length > 0 ? "SAVED" : "NOT SET";
            ProxmoxSecretState = config.ProxmoxSecretProtected.Length > 0 ? "SAVED" : "NOT SET";
            try { SetStartWithWindows = StartupEntry.IsEnabled(); } catch { SetStartWithWindows = false; }
            RefreshAdmin();
            RefreshMode();
        }

        public static string FormatHosts(IEnumerable<WatchedHost> hosts)
        {
            var sb = new StringBuilder();
            foreach (WatchedHost h in hosts)
            {
                if (h == null || string.IsNullOrWhiteSpace(h.Host)) continue;
                sb.Append(h.Name).Append(", ").Append(h.Host).Append(", ").Append(h.Port).Append(", ").Append(h.Tls ? "tls" : "plain").Append(Environment.NewLine);
            }
            return sb.ToString();
        }

        /// <summary>One host per line: name, host, port, tls|plain. Only the host is required.</summary>
        public static List<WatchedHost> ParseHosts(string text)
        {
            var hosts = new List<WatchedHost>();
            foreach (string raw in (text ?? "").Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string[] parts = raw.Split(',').Select(p => p.Trim()).ToArray();
                if (parts.Length == 0 || parts.All(p => p.Length == 0)) continue;

                string name = parts[0];
                string host = parts.Length > 1 && parts[1].Length > 0 ? parts[1] : parts[0];
                int port = 443;
                if (parts.Length > 2) int.TryParse(parts[2], out port);
                if (port < 1 || port > 65535) port = 443;
                bool tls = !(parts.Length > 3 && parts[3].Equals("plain", StringComparison.OrdinalIgnoreCase));
                if (host.Length == 0) continue;
                hosts.Add(new WatchedHost { Name = name.Length > 0 ? name : host, Host = host, Port = port, Tls = tls });
            }
            return hosts;
        }

        private void SaveSettings()
        {
            SaveSettingsCore(false);
        }

        private bool SaveSettingsCore(bool fromWelcome)
        {
            return SaveSettingsCore(fromWelcome, fromWelcome);
        }

        /// <summary>Returns false (with the reason in SettingsStatus) when something typed could not be accepted.</summary>
        private bool SaveSettingsCore(bool fromWelcome, bool keepMode)
        {
            try
            {
                AppConfig updated = Store.LoadConfig();

                int number;
                if (int.TryParse(SetScanSeconds, out number)) updated.ScanSeconds = number;
                if (int.TryParse(SetLoginThreshold, out number)) updated.FailedLoginThreshold = number;
                if (int.TryParse(SetSyslogPort, out number)) updated.SyslogPort = number;
                updated.ScanLan = SetScanLan;
                updated.Notify = SetNotify;
                updated.WatchEvents = SetWatchEvents;
                updated.WatchAutoruns = SetWatchAutoruns;
                updated.SyslogEnabled = SetSyslogEnabled;
                updated.ProxmoxHost = (SetProxmoxHost ?? "").Trim();
                updated.ProxmoxTokenId = (SetProxmoxTokenId ?? "").Trim();
                updated.WatchedHosts = ParseHosts(SetWatchedHosts);
                updated.HomeWifiName = (SetHomeWifiName ?? "").Trim();
                updated.WatchWifi = SetWatchWifi;
                updated.WatchRouter = SetWatchRouter;
                updated.CheckUpdates = SetCheckUpdates;
                updated.LiveWatch = SetLiveWatch;
                updated.GuestPrivate = SetGuestPrivate;
                updated.WeeklySummary = SetWeeklySummary;
                updated.Welcomed = true;
                // Saving the full form means the user chose these values. The welcome and the phone box keep the mode.
                if (!keepMode) updated.Mode = AppConfig.ModeCustom;

                int minutes;
                if (!Quiet.TryParseTime(SetQuietStart, out minutes) || !Quiet.TryParseTime(SetQuietEnd, out minutes))
                {
                    SettingsStatus = "NOT SAVED: QUIET HOURS NEED TIMES LIKE 23:00 AND 07:00";
                    return false;
                }
                updated.QuietHours = SetQuietHours;
                updated.QuietStart = (SetQuietStart ?? "").Trim();
                updated.QuietEnd = (SetQuietEnd ?? "").Trim();

                // Secret boxes: blank keeps what is stored, NONE removes it, anything else replaces it.
                string webhook = (SetDiscordWebhook ?? "").Trim();
                if (webhook.Equals("NONE", StringComparison.OrdinalIgnoreCase)) updated.DiscordWebhookProtected = "";
                else if (webhook.Length > 0)
                {
                    if (!Discord.IsValidWebhook(webhook))
                    {
                        SettingsStatus = "NOT SAVED: THAT IS NOT A DISCORD WEBHOOK ADDRESS";
                        return false;
                    }
                    updated.DiscordWebhookProtected = Secrets.Protect(webhook);
                }

                string secret = (SetProxmoxSecret ?? "").Trim();
                if (secret.Equals("NONE", StringComparison.OrdinalIgnoreCase)) updated.ProxmoxSecretProtected = "";
                else if (secret.Length > 0) updated.ProxmoxSecretProtected = Secrets.Protect(secret);

                updated.Normalize();
                Store.Save(Store.ConfigPath, updated);
                config = updated;

                bool wantStartup = SetStartWithWindows;
                if (!demoMode && wantStartup != StartupEntry.IsEnabled())
                {
                    StartupEntry.Set(wantStartup);
                    if (wantStartup) TrustOwnStartupEntry();
                }

                LoadSettingsForm();
                ApplyTabs();
                SettingsStatus = "SAVED " + DateTime.Now.ToString("HH:mm:ss");
                if (fromWelcome) return true; // the first scan starts right after this

                ApplySyslogSetting();
                // The watchers are rebuilt so a changed setting (which logs, which ports) takes effect.
                live.Stop();
                if (loopsStarted && lastResult != null) ApplyLiveSetting();
                RequestScan();
                return true;
            }
            catch (Exception ex)
            {
                Store.LogError("settings", ex);
                SettingsStatus = ("NOT SAVED: " + ex.Message).ToUpperInvariant();
                return false;
            }
        }

        /// <summary>The app's own startup entry goes straight into the autorun baseline so it never flags itself.</summary>
        private static void TrustOwnStartupEntry()
        {
            try
            {
                List<string> known = Store.Load<List<string>>(Store.AutorunsPath);
                if (known == null) return; // no baseline yet: the first scan will include it
                // The protected copy starts through its own two tasks. Any other copy starts through its Run entry.
                string[] keys = AdminStart.IsProtectedCopy ? AdminStart.AutorunKeys : new[] { StartupEntry.AutorunKey };
                bool added = false;
                foreach (string key in keys)
                {
                    if (known.Contains(key, StringComparer.OrdinalIgnoreCase)) continue;
                    known.Add(key);
                    added = true;
                }
                if (added) Store.Save(Store.AutorunsPath, known);
            }
            catch (Exception ex)
            {
                Store.LogError("startup baseline", ex);
            }
        }

        private async void TestDiscord()
        {
            string typed = (SetDiscordWebhook ?? "").Trim();
            string webhook = typed.Length > 0 && !typed.Equals("NONE", StringComparison.OrdinalIgnoreCase)
                ? typed
                : Secrets.Unprotect(config.DiscordWebhookProtected);
            if (webhook.Length == 0)
            {
                SettingsStatus = "PASTE A DISCORD WEBHOOK ADDRESS FIRST";
                return;
            }

            SettingsStatus = "SENDING TEST...";
            string error = "";
            bool ok = await Task.Run(() => Discord.Send(webhook, "SecHUD test message from " + Environment.MachineName + ". Alerts will arrive here.", out error));
            SettingsStatus = ok ? "TEST SENT. CHECK YOUR DISCORD CHANNEL." : ("TEST FAILED: " + error).ToUpperInvariant();
        }

        private static void OpenRules()
        {
            try { Detector.LoadCustomRules(); } catch { } // writes the example file on first use
            Launch("notepad.exe", "\"" + Store.RulesPath + "\"");
        }

        private static void OpenConfig()
        {
            Store.LoadConfig(); // writes the default file on first use
            Launch("notepad.exe", "\"" + Store.ConfigPath + "\"");
        }

        private static void Launch(string program, string argument)
        {
            try
            {
                // With administrator rights, pages and files are handed to the desktop, so the browser does not inherit them.
                string[] command = Elevation.OpenCommand(program, argument, Elevation.IsElevated);
                if (string.IsNullOrEmpty(command[1])) Process.Start(command[0]);
                else Process.Start(command[0], command[1]);
            }
            catch (Exception ex)
            {
                Store.LogError("launch " + program, ex);
            }
        }

        public void Shutdown()
        {
            live.Stop();
            syslog.Stop();
        }
    }
}
