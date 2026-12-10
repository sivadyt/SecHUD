using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Input;

namespace SecHUD
{
    public class DriverRowViewModel
    {
        public string Device { get; set; }
        public string Detail { get; set; }
        public string Verdict { get; set; }
        public string Level { get; set; }
        public bool HasAdvice { get; set; }
        public ICommand AdviceCommand { get; set; }
    }

    public class DriverUpdateViewModel
    {
        public string Title { get; set; }
        public string Detail { get; set; }
    }

    /// <summary>The Drivers tab of PC care: the list, what Windows Update offers, a report and a backup.</summary>
    public partial class MainViewModel
    {
        private bool driversLoading;
        private bool driversLoaded;
        private bool driverUpdatesBusy;
        private bool driverBackupBusy;
        private string driversTitle = "Looking at your drivers...";
        private string driversSub = "Reading the list from Windows. Nothing is changed.";
        private string driversListNote = "";
        private string driverFilter = "";
        private bool showWindowsDrivers;
        private string driverUpdateStatus = "Not checked yet. Checking asks Windows Update, which can take a minute or two.";
        private string driverBackupStatus = "No backup made yet.";
        private string lastDriverBackup = "";
        private List<DriverInfo> allDrivers = new List<DriverInfo>();
        private List<DeviceProblem> driverProblems = new List<DeviceProblem>();

        public ObservableCollection<DriverRowViewModel> DriverRows { get; private set; }
        public ObservableCollection<DriverUpdateViewModel> DriverUpdates { get; private set; }
        public ICommand RefreshDriversCommand { get; private set; }
        public ICommand CheckDriverUpdatesCommand { get; private set; }
        public ICommand OpenWindowsUpdateCommand { get; private set; }
        public ICommand SaveDriverReportCommand { get; private set; }
        public ICommand BackupDriversCommand { get; private set; }
        public ICommand OpenDriverBackupCommand { get; private set; }
        public ICommand DriverRestoreHelpCommand { get; private set; }

        public string DriversTitle { get { return driversTitle; } private set { Set(ref driversTitle, value); } }
        public string DriversSub { get { return driversSub; } private set { Set(ref driversSub, value); } }
        /// <summary>How many drivers the list is showing, and what is hidden.</summary>
        public string DriversListNote { get { return driversListNote; } private set { Set(ref driversListNote, value); } }
        public string DriverFilter { get { return driverFilter; } set { if (Set(ref driverFilter, value ?? "")) ShowDrivers(); } }
        /// <summary>Off by default: the hundreds of drivers that come with Windows are rarely what anyone is looking for.</summary>
        public bool ShowWindowsDrivers { get { return showWindowsDrivers; } set { if (Set(ref showWindowsDrivers, value)) ShowDrivers(); } }
        public string DriverUpdateStatus { get { return driverUpdateStatus; } private set { Set(ref driverUpdateStatus, value); } }
        public bool CanCheckDriverUpdates { get { return !driverUpdatesBusy; } }
        public string DriverBackupStatus { get { return driverBackupStatus; } private set { Set(ref driverBackupStatus, value); } }
        public bool CanBackupDrivers { get { return !driverBackupBusy; } }
        public bool HasDriverBackup { get { return lastDriverBackup.Length > 0; } }

        private void InitDrivers()
        {
            DriverRows = new ObservableCollection<DriverRowViewModel>();
            DriverUpdates = new ObservableCollection<DriverUpdateViewModel>();
            RefreshDriversCommand = new RelayCommand(o => LoadDrivers(true));
            CheckDriverUpdatesCommand = new RelayCommand(o => CheckDriverUpdates());
            OpenWindowsUpdateCommand = new RelayCommand(o => OpenPage("ms-settings:windowsupdate-optionalupdates"));
            SaveDriverReportCommand = new RelayCommand(o => SaveDriverReport());
            BackupDriversCommand = new RelayCommand(o => BackupDrivers());
            OpenDriverBackupCommand = new RelayCommand(o => { if (!demoMode && lastDriverBackup.Length > 0) Launch(lastDriverBackup, ""); else if (demoMode) FooterNote = DemoNote; });
            DriverRestoreHelpCommand = new RelayCommand(o =>
            {
                if (ShowMessage != null) ShowMessage(Drivers.RestoreSteps(lastDriverBackup.Length > 0 ? lastDriverBackup : Drivers.BackupRoot));
            });
        }

        /// <summary>Called when the Drivers tab is opened. Reads the list once, then only when asked to refresh.</summary>
        public void LoadDrivers()
        {
            LoadDrivers(false);
        }

        public async void LoadDrivers(bool again)
        {
            if (driversLoading || (driversLoaded && !again) || DriverRows == null) return;
            driversLoading = true;
            try
            {
                DateTime now = DateTime.Now;
                List<DriverInfo> drivers;
                List<DeviceProblem> problems;
                if (demoMode)
                {
                    drivers = new List<DriverInfo>
                    {
                        new DriverInfo { Device = "NVIDIA GeForce RTX 4070", Provider = "NVIDIA", Version = "32.0.15.6094", Date = now.AddMonths(-4), Kind = "DISPLAY", Inf = "oem12.inf", Signed = true },
                        new DriverInfo { Device = "Realtek Gaming 2.5GbE Family Controller", Provider = "Realtek", Version = "10.63.1014.2022", Date = now.AddYears(-3), Kind = "NET", Inf = "oem7.inf", Signed = true },
                        new DriverInfo { Device = "USB Game Controller Adapter", Provider = "Example Devices", Version = "1.0.0.4", Date = now.AddYears(-8), Kind = "HIDCLASS", Inf = "oem31.inf", Signed = false },
                        new DriverInfo { Device = "Intel(R) Management Engine Interface", Provider = "Intel", Version = "2040.100.0.1029", Date = now.AddYears(-6), Kind = "SYSTEM", Inf = "oem3.inf", Signed = true },
                        new DriverInfo { Device = "Logitech G502 Mouse", Provider = "Logitech", Version = "1.4.40.0", Date = now.AddYears(-1), Kind = "MOUSE", Inf = "oem18.inf", Signed = true },
                        new DriverInfo { Device = "HID Keyboard Device", Provider = "Microsoft", Version = "10.0.26100.1", Date = new DateTime(2006, 6, 21), Kind = "KEYBOARD", Inf = "keyboard.inf", Signed = true },
                        new DriverInfo { Device = "Standard NVM Express Controller", Provider = "Microsoft", Version = "10.0.26100.1", Date = new DateTime(2006, 6, 21), Kind = "SCSIADAPTER", Inf = "stornvme.inf", Signed = true }
                    };
                    problems = new List<DeviceProblem> { new DeviceProblem { Device = "Bluetooth USB Adapter", Code = 28 } };
                    lastDriverBackup = "";
                }
                else
                {
                    drivers = await Task.Run(() => { try { return Drivers.DriverReader() ?? new List<DriverInfo>(); } catch (Exception ex) { Store.LogError("drivers", ex); return null; } });
                    problems = await Task.Run(() => { try { return Drivers.ProblemReader() ?? new List<DeviceProblem>(); } catch (Exception ex) { Store.LogError("device problems", ex); return new List<DeviceProblem>(); } });
                    FindLastDriverBackup();
                }

                if (drivers == null)
                {
                    allDrivers = new List<DriverInfo>();
                    driverProblems = new List<DeviceProblem>();
                    DriversTitle = "The driver list could not be read.";
                    DriversSub = "Windows would not give SecHUD its list of drivers. Press Refresh to try again.";
                    ShowDrivers();
                    return;
                }
                allDrivers = drivers;
                driverProblems = problems;
                string[] headline = Drivers.Headline(drivers, problems, now);
                DriversTitle = headline[0];
                DriversSub = headline[1];
                ShowDrivers();
                driversLoaded = true;
            }
            catch (Exception ex)
            {
                Store.LogError("drivers", ex);
                DriversTitle = "The driver list could not be read.";
                DriversSub = ex.Message;
            }
            finally
            {
                driversLoading = false;
            }
        }

        private void ShowDrivers()
        {
            if (DriverRows == null) return;
            DriverRows.Clear();
            foreach (DriverRow row in Drivers.Rows(allDrivers, driverProblems, DateTime.Now, showWindowsDrivers, driverFilter))
            {
                DriverRow current = row;
                DriverRows.Add(new DriverRowViewModel
                {
                    Device = current.Device, Detail = current.Detail, Verdict = current.Verdict, Level = current.Level, HasAdvice = current.Advice.Length > 0,
                    AdviceCommand = new RelayCommand(o => { if (ShowMessage != null && current.Advice.Length > 0) ShowMessage(current.Device + "\n\n" + current.Detail + "\n\n" + current.Advice); })
                });
            }
            int hidden = showWindowsDrivers ? 0 : allDrivers.Count(d => Drivers.IsMicrosoft(d) && d.Signed);
            DriversListNote = allDrivers.Count == 0 ? ""
                : "Showing " + DriverRows.Count + "." + (hidden > 0 ? " The " + hidden + " that come with Windows are hidden." : "");
        }

        private async void CheckDriverUpdates()
        {
            if (driverUpdatesBusy) return;
            driverUpdatesBusy = true;
            Raise("CanCheckDriverUpdates");
            DriverUpdates.Clear();
            try
            {
                List<DriverUpdate> updates;
                string problem = "";
                if (demoMode)
                {
                    updates = new List<DriverUpdate>
                    {
                        new DriverUpdate { Title = "Realtek - Net - 10.72.524.2024", Detail = "For Realtek Gaming 2.5GbE Family Controller, by Realtek. Dated May 2026." },
                        new DriverUpdate { Title = "Intel - System - 2406.5.5.0", Detail = "For Intel(R) Management Engine Interface, by Intel. Dated Feb 2026." }
                    };
                }
                else
                {
                    DriverUpdateStatus = "Asking Windows Update. This can take a minute or two...";
                    updates = await Task.Run(() =>
                    {
                        try { return Drivers.UpdateReader() ?? new List<DriverUpdate>(); }
                        catch (Exception ex) { Store.LogError("driver updates", ex); problem = ex.Message; return null; }
                    });
                }

                if (updates == null)
                {
                    DriverUpdateStatus = "Windows Update could not be asked: " + problem + " You can still look yourself with Open Windows Update.";
                    return;
                }
                foreach (DriverUpdate update in updates) DriverUpdates.Add(new DriverUpdateViewModel { Title = update.Title ?? "", Detail = update.Detail ?? "" });
                DriverUpdateStatus = updates.Count == 0
                    ? "Windows Update has no driver updates for this PC. Checked " + DateTime.Now.ToString("h:mm tt") + "."
                    : "Windows Update has " + updates.Count + (updates.Count == 1 ? " driver update" : " driver updates") + " for this PC. Install them in Windows Update, under Optional updates.";
            }
            finally
            {
                driverUpdatesBusy = false;
                Raise("CanCheckDriverUpdates");
            }
        }

        private void SaveDriverReport()
        {
            if (demoMode) { FooterNote = DemoNote; return; }
            if (allDrivers.Count == 0) { FooterNote = "Open the Drivers tab and wait for the list first."; return; }
            try
            {
                DateTime now = DateTime.Now;
                Directory.CreateDirectory(Report.Folder);
                string path = Path.Combine(Report.Folder, "SecHUD drivers " + now.ToString("yyyy-MM-dd HHmm") + ".txt");
                File.WriteAllText(path, Drivers.Report(allDrivers, driverProblems, now));
                FooterNote = "Driver report saved: " + path;
                Launch(path, "");
            }
            catch (Exception ex)
            {
                Store.LogError("driver report", ex);
                if (ShowMessage != null) ShowMessage("The driver report could not be saved.\n\n" + ex.Message);
            }
        }

        private void FindLastDriverBackup()
        {
            try
            {
                string root = Drivers.BackupRoot;
                if (Directory.Exists(root))
                {
                    // Backups are named by date, so the last name is the newest. A folder with nothing in it is not a backup.
                    foreach (string folder in Directory.GetDirectories(root).OrderByDescending(d => d, StringComparer.OrdinalIgnoreCase).Take(20))
                    {
                        long[] size = Drivers.MeasureBackup(folder);
                        if (size[0] == 0) continue;
                        SetLastDriverBackup(folder, "Last backup: " + Path.GetFileName(folder) + ", " + size[0] + " driver packages, " + PcCare.SizeText(size[1]) + ".");
                        return;
                    }
                }
                SetLastDriverBackup("", "No backup made yet.");
            }
            catch { }
        }

        private void SetLastDriverBackup(string folder, string status)
        {
            lastDriverBackup = folder ?? "";
            DriverBackupStatus = status;
            Raise("HasDriverBackup");
        }

        private async void BackupDrivers()
        {
            if (driverBackupBusy) return;
            if (demoMode) { FooterNote = DemoNote; return; }
            bool elevated = Elevation.IsElevated;
            string folder = Drivers.BackupFolder(DateTime.Now);
            string question = "Back up your drivers?\n\n"
                + "Windows copies every driver that did not come with Windows into:\n" + folder + "\n\n"
                + "A backup lets you put a driver back after reinstalling Windows, or when an update breaks a device. It can take a few minutes and a few hundred MB."
                + (elevated ? "" : "\n\nWindows asks for permission, because only an administrator may copy drivers out.");
            if (Confirm == null || !Confirm(question)) return;

            driverBackupBusy = true;
            Raise("CanBackupDrivers");
            string before = driverBackupStatus;
            try
            {
                Directory.CreateDirectory(folder);
                DriverBackupStatus = "Backing up. This can take a few minutes...";
                ToolRun run = await Task.Run(() =>
                {
                    try { return Drivers.Runner(Drivers.PnpUtil, Drivers.BackupArguments(folder), 1800, !elevated); }
                    catch (Exception ex) { return new ToolRun { Started = false, Error = ex.Message }; }
                });
                long[] size = Drivers.MeasureBackup(folder);
                if (size[0] > 0)
                {
                    SetLastDriverBackup(folder, "Backed up " + size[0] + " driver packages, " + PcCare.SizeText(size[1]) + ", to " + folder + ".");
                    AddEvents(new List<EventEntry> { new EventEntry { Ts = DateTime.Now.ToString("s"), Type = "drivers", Severity = "info", Msg = "backed up " + size[0] + " driver packages" } });
                    FooterNote = "Driver backup finished.";
                    return;
                }
                try { if (!Directory.EnumerateFileSystemEntries(folder).Any()) Directory.Delete(folder); } catch { }
                DriverBackupStatus = before;
                string why = run == null || !run.Started ? "Windows was not given permission, so nothing was backed up."
                    : run.TimedOut ? "The backup took too long and was stopped."
                    : "Windows finished without copying any drivers. This PC may have no drivers from other makers." + (string.IsNullOrWhiteSpace(run.Output) ? "" : "\n\n" + run.Output.Trim());
                if (ShowMessage != null) ShowMessage("No backup was made.\n\n" + why);
            }
            catch (Exception ex)
            {
                Store.LogError("driver backup", ex);
                DriverBackupStatus = before;
                if (ShowMessage != null) ShowMessage("No backup was made.\n\n" + ex.Message);
            }
            finally
            {
                driverBackupBusy = false;
                Raise("CanBackupDrivers");
            }
        }
    }
}
