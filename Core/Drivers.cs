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
    }

    /// <summary>A device Windows says is not working, with Device Manager's problem number.</summary>
    public class DeviceProblem
    {
        public string Device { get; set; }
        public int Code { get; set; }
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
        public string Title { get; set; }
        public string Detail { get; set; }
    }

    /// <summary>
    /// Drivers: what is installed, which devices have a problem, what Windows Update offers, and a backup.
    /// SecHUD reads all of it from Windows. It never downloads or installs a driver itself: updates are
    /// installed by Windows Update, and a backup is made by Windows' own pnputil.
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
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            using (var searcher = new System.Management.ManagementObjectSearcher(@"root\cimv2",
                "SELECT DeviceName, Manufacturer, DriverProviderName, DriverVersion, DriverDate, DeviceClass, InfName, IsSigned FROM Win32_PnPSignedDriver"))
            {
                foreach (System.Management.ManagementBaseObject item in searcher.Get())
                {
                    string device = Convert.ToString(item["DeviceName"] ?? "").Trim();
                    string version = Convert.ToString(item["DriverVersion"] ?? "").Trim();
                    // Windows lists bare slots and ports with no driver behind them. They are not drivers.
                    if (device.Length == 0 || version.Length == 0) continue;
                    string inf = Convert.ToString(item["InfName"] ?? "").Trim();
                    if (!seen.Add(device + "|" + inf + "|" + version)) continue;
                    object signed = item["IsSigned"];
                    drivers.Add(new DriverInfo
                    {
                        Device = device,
                        Maker = Convert.ToString(item["Manufacturer"] ?? "").Trim(),
                        Provider = Convert.ToString(item["DriverProviderName"] ?? "").Trim(),
                        Version = version,
                        Date = Defender.ParseCimTime(Convert.ToString(item["DriverDate"] ?? "")),
                        Kind = Convert.ToString(item["DeviceClass"] ?? "").Trim(),
                        Inf = inf,
                        Signed = signed == null || Convert.ToBoolean(signed)
                    });
                }
            }
            return drivers;
        }

        private static List<DeviceProblem> ReadProblems()
        {
            var problems = new List<DeviceProblem>();
            using (var searcher = new System.Management.ManagementObjectSearcher(@"root\cimv2",
                "SELECT Name, ConfigManagerErrorCode FROM Win32_PnPEntity WHERE ConfigManagerErrorCode <> 0"))
            {
                foreach (System.Management.ManagementBaseObject item in searcher.Get())
                {
                    problems.Add(new DeviceProblem { Device = Convert.ToString(item["Name"] ?? "").Trim(), Code = Convert.ToInt32(item["ConfigManagerErrorCode"] ?? 0) });
                }
            }
            return problems;
        }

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
            dynamic result = searcher.Search("IsInstalled=0 and Type='Driver' and IsHidden=0");
            foreach (dynamic update in result.Updates)
            {
                string title = Convert.ToString(update.Title);
                string detail = "";
                try
                {
                    string model = Convert.ToString(update.DriverModel);
                    string maker = Convert.ToString(update.DriverManufacturer);
                    DateTime date = Convert.ToDateTime(update.DriverVerDate);
                    detail = "For " + model + (string.IsNullOrWhiteSpace(maker) ? "" : ", by " + maker) + ". Dated " + date.ToString("MMM yyyy", CultureInfo.InvariantCulture) + ".";
                }
                catch { }
                updates.Add(new DriverUpdate { Title = title, Detail = detail });
            }
            return updates;
        }
    }
}
