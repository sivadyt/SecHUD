using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;

namespace SecHUD
{
    /// <summary>One driver Windows has installed for a device.</summary>
    public class DriverInfo
    {
        public string Device { get; set; }
        public string Maker { get; set; }
        /// <summary>Who supplied the driver package. "Microsoft" for the ones that come with Windows.</summary>
        public string Provider { get; set; }
        public string Version { get; set; }
        public DateTime? Date { get; set; }
        public string Kind { get; set; }
        public string Inf { get; set; }
        public bool Signed { get; set; }
        /// <summary>The device's hardware IDs, which is how Windows itself matches a driver to a device.</summary>
        public List<string> HardwareIds { get; set; }
    }

    /// <summary>A device Windows says is not working, with Device Manager's problem number.</summary>
    public class DeviceProblem
    {
        public string Device { get; set; }
        public int Code { get; set; }
        public List<string> HardwareIds { get; set; }
    }

    /// <summary>One line of the driver list, in words.</summary>
    public class DriverRow
    {
        public string Device { get; set; }
        public string Detail { get; set; }
        public string Verdict { get; set; }
        /// <summary>"act" for a device that is not working, "caution" for a driver nobody vouches for, "note" for an old one, "ok" otherwise.</summary>
        public string Level { get; set; }
        public string Advice { get; set; }
    }

    /// <summary>A driver update Windows Update is offering.</summary>
    public class DriverUpdate
    {
        /// <summary>Windows Update's own ID for it. This is what "Update drivers now" passes back to Windows.</summary>
        public string Id { get; set; }
        public string Title { get; set; }
        public string Detail { get; set; }
        /// <summary>The device it is for, as Windows Update names it.</summary>
        public string Device { get; set; }
        /// <summary>The hardware ID the driver is for.</summary>
        public string HardwareId { get; set; }
        public DateTime? Date { get; set; }
        /// <summary>True when Windows wants licence terms accepted first. SecHUD never accepts terms for anyone.</summary>
        public bool NeedsLicence { get; set; }
        /// <summary>True when it is newer than the driver that is installed, so "Update drivers now" includes it.</summary>
        public bool Install { get; set; }
        public string Verdict { get; set; }
    }

    /// <summary>What came of "Update drivers now".</summary>
    public class DriverInstallResult
    {
        public DriverInstallResult() { Installed = new List<string>(); Failed = new List<string>(); }
        public List<string> Installed { get; private set; }
        /// <summary>Title and why, for each one that did not go in.</summary>
        public List<string> Failed { get; private set; }
        public bool Restart { get; set; }
        public string Error { get; set; }
    }

    /// <summary>
    /// Drivers: what is installed, which devices have a problem, what Windows Update offers, and a backup.
    /// SecHUD reads all of it from Windows. It never fetches a driver from anywhere itself: "Update drivers
    /// now" asks Windows Update to download and install what Windows Update offers, and a backup is made by
    /// Windows' own pnputil.
    /// </summary>
    public static class Drivers
    {
        /// <summary>A driver from another maker this many years old is marked as old. Old is not the same as broken.</summary>
        public const int OldYears = 5;

        public static Func<List<DriverInfo>> DriverReader = ReadDrivers;
        public static Func<List<DeviceProblem>> ProblemReader = ReadProblems;
        public static Func<List<DriverUpdate>> UpdateReader = ReadUpdates;
        /// <summary>Runs a Windows tool: program, arguments, seconds to wait, and whether to ask Windows for administrator rights.</summary>
        public static Func<string, string, int, bool, ToolRun> Runner = (exe, arguments, seconds, elevated) => Defender.Runner(exe, arguments, seconds, elevated);

        public static bool IsMicrosoft(DriverInfo driver)
        {
            return driver != null && (driver.Provider ?? "").Trim().StartsWith("Microsoft", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>What a Device Manager problem number means, and what to do about it. Never "download a driver tool".</summary>
        public static string[] ProblemText(int code)
        {
            const string update = "Open Windows Update, go to Optional updates and install any driver it offers. If there is none, get the driver from the website of whoever made the PC or the device.";
            switch (code)
            {
                case 1: case 3: case 18: case 24: case 28: case 31: case 37: case 39: case 40: case 41:
                    return new[] { "Windows has no working driver for it.", update };
                case 10: case 43:
                    return new[] { "The device reported a problem and stopped.", "Unplug it and plug it back in, or restart the PC. If it keeps happening, look for a newer driver in Windows Update, Optional updates." };
                case 14: case 38:
                    return new[] { "It needs a restart to finish setting up.", "Restart the PC." };
                case 22: case 29: case 32:
                    return new[] { "It is switched off.", "If you did not switch it off on purpose, turn it on again in Device Manager." };
                case 48:
                    return new[] { "Windows blocked its driver because that driver is known to cause problems.", update };
                case 52:
                    return new[] { "Windows cannot check who made its driver, so it will not load it.", update };
                default:
                    return new[] { "Windows reports problem number " + code + " for it.", "Search the web for \"Device Manager code " + code + "\" for what it means." };
            }
        }

        /// <summary>A device that was switched off or unplugged on purpose is not something to worry anyone with.</summary>
        public static bool IsRealProblem(int code)
        {
            return code != 0 && code != 22 && code != 45 && code != 47;
        }

        public static string DateText(DateTime? date)
        {
            return date.HasValue ? date.Value.ToString("MMM yyyy", CultureInfo.InvariantCulture) : "no date";
        }

        public static bool IsOld(DriverInfo driver, DateTime now)
        {
            return driver != null && !IsMicrosoft(driver) && driver.Date.HasValue && driver.Date.Value < now.AddYears(-OldYears);
        }

        /// <summary>
        /// The list for the window: devices with a problem first, then drivers nobody vouches for, then old
        /// ones, then the rest by name. Windows' own drivers are left out unless asked for.
        /// </summary>
        public static List<DriverRow> Rows(IEnumerable<DriverInfo> drivers, IEnumerable<DeviceProblem> problems, DateTime now, bool includeWindowsOwn, string filter)
        {
            var rows = new List<DriverRow>();
            foreach (DeviceProblem problem in (problems ?? new List<DeviceProblem>()).Where(p => p != null && IsRealProblem(p.Code)))
            {
                string[] text = ProblemText(problem.Code);
                rows.Add(new DriverRow { Device = Name(problem.Device), Detail = text[0], Verdict = "Not working", Level = "act", Advice = text[1] });
            }
            foreach (DriverInfo driver in (drivers ?? new List<DriverInfo>()).Where(d => d != null))
            {
                bool own = IsMicrosoft(driver);
                if (own && !includeWindowsOwn && driver.Signed) continue;
                string detail = (own ? "Comes with Windows" : "By " + Name(string.IsNullOrWhiteSpace(driver.Provider) ? driver.Maker : driver.Provider))
                    + ". Version " + (string.IsNullOrWhiteSpace(driver.Version) ? "not given" : driver.Version.Trim()) + (own ? "" : ", " + DateText(driver.Date)) + ".";
                var row = new DriverRow { Device = Name(driver.Device), Detail = detail, Verdict = "Fine", Level = "ok", Advice = "" };
                if (!driver.Signed)
                {
                    row.Verdict = "Not signed";
                    row.Level = "caution";
                    row.Advice = "Windows cannot vouch for who made this driver, and a driver has full control of the PC. If you installed it yourself for this device, that is the usual reason. If you do not know where it came from, search for the device name and replace the driver with one from Windows Update or the maker's own website.";
                }
                else if (IsOld(driver, now))
                {
                    row.Verdict = "Old";
                    row.Level = "note";
                    row.Advice = "This driver is more than " + OldYears + " years old. Old is not broken: if the device works, leave it alone. If it misbehaves, look for a newer driver in Windows Update, Optional updates.";
                }
                rows.Add(row);
            }

            filter = (filter ?? "").Trim();
            IEnumerable<DriverRow> list = rows;
            if (filter.Length > 0)
                list = list.Where(r => r.Device.IndexOf(filter, StringComparison.OrdinalIgnoreCase) >= 0 || r.Detail.IndexOf(filter, StringComparison.OrdinalIgnoreCase) >= 0);
            Func<DriverRow, int> rank = r => r.Level == "act" ? 0 : (r.Level == "caution" ? 1 : (r.Level == "note" ? 2 : 3));
            return list.OrderBy(rank).ThenBy(r => r.Device, StringComparer.OrdinalIgnoreCase).ToList();
        }

        private static string Name(string text)
        {
            text = (text ?? "").Trim();
            return text.Length == 0 ? "Unnamed device" : text;
        }

        /// <summary>The headline and the line under it.</summary>
        public static string[] Headline(IEnumerable<DriverInfo> drivers, IEnumerable<DeviceProblem> problems, DateTime now)
        {
            List<DriverInfo> all = (drivers ?? new List<DriverInfo>()).Where(d => d != null).ToList();
            int broken = (problems ?? new List<DeviceProblem>()).Count(p => p != null && IsRealProblem(p.Code));
            int unsigned = all.Count(d => !d.Signed);
            int others = all.Count(d => !IsMicrosoft(d));
            string title = broken > 0 ? (broken == 1 ? "One device is not working." : broken + " devices are not working.")
                : unsigned > 0 ? (unsigned == 1 ? "One driver is not signed." : unsigned + " drivers are not signed.")
                : "Your drivers look fine.";
            string sub = all.Count + " drivers are installed. " + (all.Count - others) + " come with Windows and " + others + (others == 1 ? " is" : " are") + " from other makers."
                + (broken == 0 && unsigned == 0 ? " Every device is working and every driver is signed." : "");
            return new[] { title, sub };
        }

        /// <summary>The whole list as text, for saving or sending to whoever helps. No PC name, user name or addresses are in it.</summary>
        public static string Report(IEnumerable<DriverInfo> drivers, IEnumerable<DeviceProblem> problems, DateTime now)
        {
            List<DriverInfo> all = (drivers ?? new List<DriverInfo>()).Where(d => d != null).ToList();
            string[] headline = Headline(all, problems, now);
            var text = new StringBuilder();
            text.AppendLine("SecHUD driver report, " + now.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture));
            text.AppendLine(headline[0] + " " + headline[1]);
            text.AppendLine();
            List<DriverRow> rows = Rows(all, problems, now, true, "");
            List<DriverRow> look = rows.Where(r => r.Level != "ok").ToList();
            text.AppendLine("WORTH A LOOK (" + look.Count + ")");
            if (look.Count == 0) text.AppendLine("  Nothing.");
            foreach (DriverRow row in look)
            {
                text.AppendLine("  " + row.Verdict + ": " + row.Device + ". " + row.Detail);
                text.AppendLine("      " + row.Advice);
            }
            text.AppendLine();
            text.AppendLine("ALL DRIVERS (" + all.Count + ")");
            foreach (DriverInfo driver in all.OrderBy(d => IsMicrosoft(d) ? 1 : 0).ThenBy(d => d.Kind ?? "", StringComparer.OrdinalIgnoreCase).ThenBy(d => d.Device ?? "", StringComparer.OrdinalIgnoreCase))
            {
                text.AppendLine("  " + Name(driver.Device) + " | " + (driver.Kind ?? "") + " | " + (driver.Provider ?? "") + " | " + (driver.Version ?? "") + " | "
                    + (driver.Date.HasValue ? driver.Date.Value.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) : "") + " | " + (driver.Signed ? "signed" : "NOT SIGNED") + " | " + (driver.Inf ?? ""));
            }
            return text.ToString();
        }

        // ---- updates ----

        /// <summary>
        /// Decides whether an offered update is worth installing. Windows Update's optional list often holds
        /// drivers that are OLDER than the one already installed, so "install everything" could take a PC
        /// backwards. Only an update newer than the installed driver for the same device is put in, or one
        /// for a device that is not working.
        /// </summary>
        public static void Judge(DriverUpdate update, IEnumerable<DriverInfo> drivers, IEnumerable<DeviceProblem> problems)
        {
            if (update == null) return;
            update.Install = false;
            const string elsewhere = " You can still install it yourself in Windows Update.";
            if (update.NeedsLicence)
            {
                update.Verdict = "Windows wants licence terms accepted for this one, and SecHUD does not accept terms for you." + elsewhere;
                return;
            }
            string device = (update.Device ?? "").Trim();
            string hardware = (update.HardwareId ?? "").Trim();
            if ((device.Length == 0 && hardware.Length == 0) || !update.Date.HasValue || !IsUpdateId(update.Id))
            {
                update.Verdict = "SecHUD could not tell which device this is for, so it leaves it alone." + elsewhere;
                return;
            }
            // The hardware ID is how Windows matches a driver to a device, so it is tried first. The name is the fallback.
            Func<string, List<string>, bool> same = (name, ids) =>
                (hardware.Length > 0 && ids != null && ids.Any(i => string.Equals((i ?? "").Trim(), hardware, StringComparison.OrdinalIgnoreCase)))
                || (device.Length > 0 && string.Equals((name ?? "").Trim(), device, StringComparison.OrdinalIgnoreCase));
            List<DriverInfo> installed = (drivers ?? new List<DriverInfo>()).Where(d => d != null && same(d.Device, d.HardwareIds)).ToList();
            bool broken = (problems ?? new List<DeviceProblem>()).Any(p => p != null && IsRealProblem(p.Code) && same(p.Device, p.HardwareIds));
            if (broken)
            {
                update.Install = true;
                update.Verdict = "This device is not working, and this driver is for it.";
                return;
            }
            DateTime? newest = installed.Where(d => d.Date.HasValue).Select(d => d.Date).OrderByDescending(d => d).FirstOrDefault();
            if (!newest.HasValue)
            {
                update.Verdict = "SecHUD could not find the driver you have for this device, so it cannot tell if this is newer. It leaves it alone." + elsewhere;
                return;
            }
            if (update.Date.Value.Date > newest.Value.Date)
            {
                update.Install = true;
                update.Verdict = "Newer than the driver you have, which is from " + DateText(newest) + ".";
                return;
            }
            update.Verdict = "Not newer than the driver you have, which is from " + DateText(newest) + ". SecHUD leaves it alone.";
        }

        /// <summary>The argument that makes SecHUD.exe install the named updates and write what happened to a file.</summary>
        public const string InstallFlag = "--install-driver-updates=";

        public static string InstallArguments(string resultFile, IEnumerable<string> ids)
        {
            return InstallFlag + "\"" + resultFile + "\" " + string.Join(" ", (ids ?? new string[0]).Where(IsUpdateId));
        }

        /// <summary>An update is named by the ID Windows Update gave it, and nothing else is passed along.</summary>
        public static bool IsUpdateId(string text)
        {
            Guid id;
            return !string.IsNullOrWhiteSpace(text) && text.Length == 36 && Guid.TryParse(text, out id);
        }

        /// <summary>The result file and the update IDs from a command line, or null when it is not an install request.</summary>
        public static string[] ParseInstallArguments(string[] arguments)
        {
            if (arguments == null || arguments.Length == 0 || arguments[0] == null || !arguments[0].StartsWith(InstallFlag, StringComparison.OrdinalIgnoreCase)) return null;
            string file = arguments[0].Substring(InstallFlag.Length).Trim('"');
            if (file.Length == 0) return null;
            return new[] { file }.Concat(arguments.Skip(1).Where(IsUpdateId)).ToArray();
        }

        public static DriverInstallResult ReadInstallResult(string resultFile)
        {
            var result = new DriverInstallResult();
            string[] lines;
            try { lines = File.Exists(resultFile) ? File.ReadAllLines(resultFile) : new string[0]; }
            catch { lines = new string[0]; }
            foreach (string line in lines)
            {
                string[] parts = line.Split('\t');
                if (parts[0] == "ok" && parts.Length > 1) result.Installed.Add(parts[1]);
                else if (parts[0] == "failed" && parts.Length > 1) result.Failed.Add(parts[1] + (parts.Length > 2 && parts[2].Length > 0 ? " (" + parts[2] + ")" : ""));
                else if (parts[0] == "restart") result.Restart = true;
                else if (parts[0] == "error" && parts.Length > 1) result.Error = parts[1];
            }
            return result;
        }

        public static string Summary(DriverInstallResult result)
        {
            if (result == null) return "Nothing was installed.";
            int done = result.Installed.Count, failed = result.Failed.Count;
            if (done == 0 && failed == 0) return string.IsNullOrEmpty(result.Error) ? "Nothing was installed." : "Nothing was installed. Windows Update said: " + result.Error;
            string text = done == 0 ? "No driver was installed." : "Windows installed " + done + (done == 1 ? " driver." : " drivers.");
            if (failed > 0) text += " " + failed + (failed == 1 ? " did not go in: " : " did not go in: ") + string.Join("; ", result.Failed) + ".";
            if (result.Restart) text += " Restart the PC to finish.";
            return text;
        }

        public static string SelfExe()
        {
            return Path.Combine(Updater.AppDir, Updater.ExeName);
        }

        // ---- backup ----

        /// <summary>Where a backup made now goes: one dated folder per backup, under Documents.</summary>
        public static string BackupFolder(DateTime now)
        {
            return Path.Combine(BackupRoot, now.ToString("yyyy-MM-dd HHmm", CultureInfo.InvariantCulture));
        }

        /// <summary>Tests point this at a scratch folder.</summary>
        public static string BackupRootOverride;

        public static string BackupRoot
        {
            get
            {
                if (!string.IsNullOrEmpty(BackupRootOverride)) return BackupRootOverride;
                return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "SecHUD Driver Backups");
            }
        }

        public static string PnpUtil
        {
            get { return Path.Combine(Environment.SystemDirectory, "pnputil.exe"); }
        }

        /// <summary>Windows' own command for copying every driver package that did not come with Windows into a folder.</summary>
        public static string BackupArguments(string folder)
        {
            return "/export-driver * \"" + (folder ?? "").TrimEnd('\\', '/') + "\"";
        }

        /// <summary>How many driver packages a backup folder holds (one folder each), and how big it is.</summary>
        public static long[] MeasureBackup(string folder)
        {
            try
            {
                if (!Directory.Exists(folder)) return new long[] { 0, 0 };
                long packages = Directory.GetDirectories(folder).LongLength;
                long bytes = Directory.GetFiles(folder, "*", SearchOption.AllDirectories).Sum(file => { try { return new FileInfo(file).Length; } catch { return 0L; } });
                return new[] { packages, bytes };
            }
            catch { return new long[] { 0, 0 }; }
        }

        public static string RestoreSteps(string folder)
        {
            return "To put a driver back from this backup:\n\n"
                + "1. Open Device Manager (right-click the Start button).\n"
                + "2. Right-click the device and choose Update driver.\n"
                + "3. Choose \"Browse my computer for drivers\" and pick this folder:\n   " + folder + "\n"
                + "4. Leave \"Include subfolders\" ticked and press Next.\n\n"
                + "After reinstalling Windows, do the same for each device that has no driver. SecHUD does not install drivers itself.";
        }

        // ---- reading from Windows ----

        private static List<DriverInfo> ReadDrivers()
        {
            var drivers = new List<DriverInfo>();
            var seen = new Dictionary<string, DriverInfo>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, List<string>> hardware = ReadHardwareIds();
            using (var searcher = new System.Management.ManagementObjectSearcher(@"root\cimv2",
                "SELECT DeviceID, DeviceName, Manufacturer, DriverProviderName, DriverVersion, DriverDate, DeviceClass, InfName, IsSigned FROM Win32_PnPSignedDriver"))
            {
                foreach (System.Management.ManagementBaseObject item in searcher.Get())
                {
                    string device = Convert.ToString(item["DeviceName"] ?? "").Trim();
                    string version = Convert.ToString(item["DriverVersion"] ?? "").Trim();
                    // Windows lists bare slots and ports with no driver behind them. They are not drivers.
                    if (device.Length == 0 || version.Length == 0) continue;
                    string inf = Convert.ToString(item["InfName"] ?? "").Trim();
                    List<string> ids;
                    if (!hardware.TryGetValue(Convert.ToString(item["DeviceID"] ?? "").Trim(), out ids)) ids = new List<string>();
                    DriverInfo known;
                    // Two of the same device share one line, and the line keeps the hardware IDs of both.
                    if (seen.TryGetValue(device + "|" + inf + "|" + version, out known))
                    {
                        foreach (string id in ids) if (!known.HardwareIds.Contains(id, StringComparer.OrdinalIgnoreCase)) known.HardwareIds.Add(id);
                        continue;
                    }
                    object signed = item["IsSigned"];
                    var driver = new DriverInfo
                    {
                        Device = device,
                        Maker = Convert.ToString(item["Manufacturer"] ?? "").Trim(),
                        Provider = Convert.ToString(item["DriverProviderName"] ?? "").Trim(),
                        Version = version,
                        Date = Defender.ParseCimTime(Convert.ToString(item["DriverDate"] ?? "")),
                        Kind = Convert.ToString(item["DeviceClass"] ?? "").Trim(),
                        Inf = inf,
                        Signed = signed == null || Convert.ToBoolean(signed),
                        HardwareIds = new List<string>(ids)
                    };
                    seen[device + "|" + inf + "|" + version] = driver;
                    drivers.Add(driver);
                }
            }
            return drivers;
        }

        /// <summary>Every device's hardware IDs, by the device's own ID. Empty if Windows will not say: the names still work.</summary>
        private static Dictionary<string, List<string>> ReadHardwareIds()
        {
            var all = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            try
            {
                using (var searcher = new System.Management.ManagementObjectSearcher(@"root\cimv2", "SELECT DeviceID, HardwareID FROM Win32_PnPEntity"))
                {
                    foreach (System.Management.ManagementBaseObject item in searcher.Get())
                    {
                        string id = Convert.ToString(item["DeviceID"] ?? "").Trim();
                        if (id.Length > 0) all[id] = IdList(item["HardwareID"]);
                    }
                }
            }
            catch (Exception ex) { Store.LogError("hardware ids", ex); }
            return all;
        }

        private static List<string> IdList(object value)
        {
            var ids = value as string[];
            return ids == null ? new List<string>() : ids.Where(i => !string.IsNullOrWhiteSpace(i)).Select(i => i.Trim()).ToList();
        }

        private static List<DeviceProblem> ReadProblems()
        {
            var problems = new List<DeviceProblem>();
            using (var searcher = new System.Management.ManagementObjectSearcher(@"root\cimv2",
                "SELECT Name, HardwareID, ConfigManagerErrorCode FROM Win32_PnPEntity WHERE ConfigManagerErrorCode <> 0"))
            {
                foreach (System.Management.ManagementBaseObject item in searcher.Get())
                {
                    problems.Add(new DeviceProblem { Device = Convert.ToString(item["Name"] ?? "").Trim(), Code = Convert.ToInt32(item["ConfigManagerErrorCode"] ?? 0), HardwareIds = IdList(item["HardwareID"]) });
                }
            }
            return problems;
        }

        private const string UpdateQuery = "IsInstalled=0 and Type='Driver' and IsHidden=0";

        /// <summary>
        /// Asks Windows Update which driver updates it has for this PC. This is the same search Windows does
        /// itself. Nothing is downloaded or installed.
        /// </summary>
        private static List<DriverUpdate> ReadUpdates()
        {
            var updates = new List<DriverUpdate>();
            Type type = Type.GetTypeFromProgID("Microsoft.Update.Session");
            if (type == null) throw new InvalidOperationException("Windows Update is not available on this PC.");
            dynamic session = Activator.CreateInstance(type);
            dynamic searcher = session.CreateUpdateSearcher();
            dynamic result = searcher.Search(UpdateQuery);
            foreach (dynamic update in result.Updates)
            {
                var found = new DriverUpdate { Title = Convert.ToString(update.Title), Detail = "" };
                try { found.Id = Convert.ToString(update.Identity.UpdateID); } catch { }
                try { found.NeedsLicence = !Convert.ToBoolean(update.EulaAccepted); } catch { }
                try
                {
                    try { found.HardwareId = Convert.ToString(update.DriverHardwareID); } catch { }
                    found.Device = Convert.ToString(update.DriverModel);
                    string maker = Convert.ToString(update.DriverManufacturer);
                    found.Date = Convert.ToDateTime(update.DriverVerDate);
                    found.Detail = "For " + found.Device + (string.IsNullOrWhiteSpace(maker) ? "" : ", by " + maker) + ". Dated " + found.Date.Value.ToString("MMM yyyy", CultureInfo.InvariantCulture) + ".";
                }
                catch { }
                updates.Add(found);
            }
            return updates;
        }

        /// <summary>
        /// "Update drivers now", run by a copy of SecHUD that Windows has given administrator rights. It asks
        /// Windows Update to download and install the named updates and writes what happened to the file,
        /// one line each. The drivers come from Windows Update and Windows installs them: SecHUD fetches
        /// nothing itself. Returns 0 when Windows Update could be asked at all.
        /// </summary>
        public static int RunInstall(string resultFile, IEnumerable<string> ids)
        {
            var lines = new List<string>();
            int code = 0;
            try
            {
                var wantedIds = new HashSet<string>((ids ?? new string[0]).Where(IsUpdateId), StringComparer.OrdinalIgnoreCase);
                Type type = Type.GetTypeFromProgID("Microsoft.Update.Session");
                if (type == null) throw new InvalidOperationException("Windows Update is not available on this PC.");
                dynamic session = Activator.CreateInstance(type);
                session.ClientApplicationID = "SecHUD";
                dynamic searcher = session.CreateUpdateSearcher();
                dynamic found = searcher.Search(UpdateQuery);
                dynamic wanted = Activator.CreateInstance(Type.GetTypeFromProgID("Microsoft.Update.UpdateColl"));
                var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (dynamic update in found.Updates)
                {
                    string id = Convert.ToString(update.Identity.UpdateID);
                    if (!wantedIds.Contains(id)) continue;
                    seen.Add(id);
                    string title = Clean(Convert.ToString(update.Title));
                    // Licence terms are for the person to read and accept, in Windows Update. SecHUD never accepts them.
                    if (!Convert.ToBoolean(update.EulaAccepted)) { lines.Add("failed\t" + title + "\tlicence terms have to be accepted in Windows Update"); continue; }
                    wanted.Add(update);
                }
                foreach (string missing in wantedIds.Where(id => !seen.Contains(id))) lines.Add("failed\tAn update Windows Update no longer offers\t" + missing);

                if (Convert.ToInt32(wanted.Count) > 0)
                {
                    dynamic downloader = session.CreateUpdateDownloader();
                    downloader.Updates = wanted;
                    downloader.Download();

                    dynamic ready = Activator.CreateInstance(Type.GetTypeFromProgID("Microsoft.Update.UpdateColl"));
                    foreach (dynamic update in wanted)
                    {
                        if (Convert.ToBoolean(update.IsDownloaded)) ready.Add(update);
                        else lines.Add("failed\t" + Clean(Convert.ToString(update.Title)) + "\tit could not be downloaded");
                    }
                    int count = Convert.ToInt32(ready.Count);
                    if (count > 0)
                    {
                        dynamic installer = session.CreateUpdateInstaller();
                        installer.Updates = ready;
                        dynamic outcome = installer.Install();
                        for (int i = 0; i < count; i++)
                        {
                            string title = Clean(Convert.ToString(ready.Item(i).Title));
                            dynamic one = outcome.GetUpdateResult(i);
                            int result = Convert.ToInt32(one.ResultCode);   // 2 succeeded, 3 succeeded with errors, 4 failed, 5 aborted
                            if (result == 2 || result == 3) lines.Add("ok\t" + title);
                            else lines.Add("failed\t" + title + "\tWindows error 0x" + Convert.ToInt32(one.HResult).ToString("X8"));
                        }
                        if (Convert.ToBoolean(outcome.RebootRequired)) lines.Add("restart");
                    }
                }
            }
            catch (Exception ex)
            {
                lines.Add("error\t" + Clean(ex.Message));
                code = 1;
            }
            try
            {
                // This copy has administrator rights, so it only ever makes a new file. It never writes over one that is there.
                using (var stream = new FileStream(resultFile, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                using (var writer = new StreamWriter(stream))
                    foreach (string line in lines) writer.WriteLine(line);
            }
            catch { code = 2; }
            return code;
        }

        private static string Clean(string text)
        {
            return (text ?? "").Replace('\t', ' ').Replace('\r', ' ').Replace('\n', ' ').Trim();
        }
    }
}
