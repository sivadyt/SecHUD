using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace SecHUD
{
    /// <summary>One crash or hang, as Windows recorded it.</summary>
    public class CrashEvent
    {
        public string Program { get; set; }
        public DateTime When { get; set; }
        /// <summary>True when the program stopped responding, false when it crashed outright.</summary>
        public bool Hang { get; set; }
    }

    /// <summary>One program's crashes over the last week, in words.</summary>
    public class CrashRow
    {
        public string Program { get; set; }
        public int Count { get; set; }
        public DateTime Last { get; set; }
        public bool Repeating { get; set; }
        public string Sentence { get; set; }
        public string Verdict { get; set; }
        public string Advice { get; set; }
        /// <summary>True when every record is the program not responding, none of it crashing outright.</summary>
        public bool OnlyHangs { get; set; }
    }

    /// <summary>What can be cleaned up in one place: how many files and how much room.</summary>
    public class JunkInfo
    {
        public JunkInfo() { Files = new List<string>(); }
        public long Bytes { get; set; }
        public int Count { get; set; }
        /// <summary>The files themselves, for the temp folder. Empty for the Recycle Bin, which Windows empties as a whole.</summary>
        public List<string> Files { get; private set; }
    }

    /// <summary>One installed program, from the list Windows keeps for "Apps and features".</summary>
    public class InstalledProgram
    {
        public string Name { get; set; }
        public string Publisher { get; set; }
        public DateTime? Installed { get; set; }
        /// <summary>Size in bytes. 0 when the program did not tell Windows and its folder has not been measured.</summary>
        public long Bytes { get; set; }
        /// <summary>True when the size was measured from the program's folder rather than reported by the program.</summary>
        public bool Measured { get; set; }
        /// <summary>True when measuring ran out of time, so the real size is at least this much.</summary>
        public bool Partial { get; set; }
        public string Folder { get; set; }
        public string UninstallString { get; set; }
    }

    /// <summary>
    /// PC care: crashed programs, junk files and installed programs. Everything is read from Windows
    /// itself. Nothing is removed without the user seeing what and confirming, there is no registry
    /// cleaning, and an uninstall runs the program's own uninstaller.
    /// </summary>
    public static class PcCare
    {
        public const int RepeatAt = 3;

        public static Func<List<CrashEvent>> CrashReader = ReadCrashes;
        public static Func<string> TempFolder = Path.GetTempPath;
        public static Func<JunkInfo> BinReader = ReadBin;
        /// <summary>Empties the Recycle Bin. Returns "" when it worked, otherwise what went wrong.</summary>
        public static Func<string> BinEmptier = EmptyBin;
        public static Func<List<InstalledProgram>> ProgramReader = ReadPrograms;
        /// <summary>Starts a command line. Returns "" when it started.</summary>
        public static Func<string, string> Starter = StartCommand;

        // ---- crashed programs ----

        /// <summary>One row per program, the one that crashes most first.</summary>
        public static List<CrashRow> SummarizeCrashes(IEnumerable<CrashEvent> events, DateTime now)
        {
            return (events ?? new List<CrashEvent>())
                .Where(e => e != null && !string.IsNullOrWhiteSpace(e.Program))
                .GroupBy(e => e.Program.Trim(), StringComparer.OrdinalIgnoreCase)
                .Select(group =>
                {
                    int count = group.Count();
                    int hangs = group.Count(e => e.Hang);
                    DateTime last = group.Max(e => e.When);
                    string what = hangs == count ? "Stopped responding" : (hangs == 0 ? "Crashed" : "Crashed or stopped responding");
                    string times = count == 1 ? "once" : (count == 2 ? "twice" : count + " times");
                    bool repeating = count >= RepeatAt;
                    return new CrashRow
                    {
                        Program = FriendlyProgram(group.Key),
                        Count = count,
                        Last = last,
                        Repeating = repeating,
                        OnlyHangs = hangs == count,
                        Verdict = repeating ? "Keeps crashing" : "One-off",
                        Sentence = what + " " + times + ". Last time " + WhenText(last, now) + ".",
                        Advice = repeating
                            ? "A program that keeps crashing is usually out of date or damaged. Update it first. If that does not help, uninstall it and install it again. If several different programs crash, restart the PC and run Windows Update."
                            : "One crash is normally nothing. If it happens again, update the program."
                    };
                })
                .OrderByDescending(row => row.Count).ThenByDescending(row => row.Last).ToList();
        }

        // ---- look it up ----

        /// <summary>"Windows 11" or "Windows 10", for the search words. Windows 11 starts at build 22000.</summary>
        public static Func<string> WindowsName = () => Environment.OSVersion.Version.Build >= 22000 ? "Windows 11" : "Windows 10";

        /// <summary>
        /// The words to search the web for: the program's name, what it did, and which Windows. The name is
        /// in quotes so the results are about this program and not about its separate words.
        /// </summary>
        public static string LookupQuery(string program, bool onlyHangs, string windows)
        {
            string name = new string((program ?? "").Where(c => !char.IsControl(c) && c != '"').ToArray()).Trim();
            if (name.Length > 80) name = name.Substring(0, 80).Trim();
            if (name.Length == 0) return "";
            return "\"" + name + "\" " + (onlyHangs ? "not responding" : "keeps crashing") + (string.IsNullOrWhiteSpace(windows) ? "" : " " + windows.Trim());
        }

        /// <summary>
        /// The search page for those words. Only the program's name and the words above are in it: nothing
        /// about the PC or the person. It is opened in the browser only when Look it up is pressed.
        /// </summary>
        public static string LookupUrl(string program, bool onlyHangs, string windows)
        {
            string query = LookupQuery(program, onlyHangs, windows);
            return query.Length == 0 ? "" : "https://www.google.com/search?q=" + Uri.EscapeDataString(query);
        }

        /// <summary>"plex media server.exe" reads better as "Plex media server".</summary>
        public static string FriendlyProgram(string exe)
        {
            string name = (exe ?? "").Trim();
            if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) name = name.Substring(0, name.Length - 4);
            if (name.Length == 0) return "";
            return name.Any(char.IsUpper) ? name : char.ToUpperInvariant(name[0]) + name.Substring(1);
        }

        public static string WhenText(DateTime when, DateTime now)
        {
            string clock = when.ToString("h:mm tt", CultureInfo.InvariantCulture);
            if (when.Date == now.Date) return "today at " + clock;
            if (when.Date == now.Date.AddDays(-1)) return "yesterday at " + clock;
            return "on " + when.ToString("MMM d", CultureInfo.InvariantCulture);
        }

        /// <summary>
        /// Windows' own two crash records and nothing else. The number alone is not enough: any program
        /// may write its own notes under number 1000, and those are not crashes.
        /// </summary>
        public const string CrashQuery =
            "*[System[Provider[@Name='Application Error' or @Name='Application Hang'] and (EventID=1000 or EventID=1002) and TimeCreated[timediff(@SystemTime) <= 604800000]]]";

        /// <summary>True for "a program crashed" (Application Error, 1000) and "a program stopped responding" (Application Hang, 1002).</summary>
        public static bool IsCrashRecord(string provider, int id)
        {
            return (id == 1000 && string.Equals(provider, "Application Error", StringComparison.OrdinalIgnoreCase))
                || (id == 1002 && string.Equals(provider, "Application Hang", StringComparison.OrdinalIgnoreCase));
        }

        /// <summary>A crash record names the program file that crashed. Anything that is not a plain file name is not one.</summary>
        public static bool IsProgramName(string name)
        {
            name = (name ?? "").Trim();
            return name.Length > 0 && name.Length <= 80 && name.IndexOfAny(new[] { ':', '\\', '/', '*', '?', '"', '<', '>', '|', '\n', '\r' }) < 0;
        }

        private static List<CrashEvent> ReadCrashes()
        {
            var crashes = new List<CrashEvent>();
            var query = new EventLogQuery("Application", PathType.LogName, CrashQuery);
            using (var reader = new EventLogReader(query))
            {
                EventRecord record;
                while (crashes.Count < 500 && (record = reader.ReadEvent()) != null)
                {
                    using (record)
                    {
                        if (!IsCrashRecord(record.ProviderName, record.Id) || record.Properties.Count == 0) continue;
                        string program = Convert.ToString(record.Properties[0].Value);
                        if (!IsProgramName(program)) continue;
                        crashes.Add(new CrashEvent { Program = program, When = record.TimeCreated ?? DateTime.Now, Hang = record.Id == 1002 });
                    }
                }
            }
            return crashes;
        }

        // ---- junk files ----

        /// <summary>
        /// The files in the temp folder that are safe to remove: older than a day, so nothing a running
        /// program or a half-finished install is still using.
        /// </summary>
        public static JunkInfo MeasureTemp(DateTime now)
        {
            var info = new JunkInfo();
            string root = TempFolder();
            if (string.IsNullOrEmpty(root) || !Directory.Exists(root)) return info;
            DateTime cutoff = now.AddDays(-1);
            var folders = new Stack<string>();
            folders.Push(root);
            while (folders.Count > 0 && info.Count < 200000)
            {
                string folder = folders.Pop();
                try
                {
                    foreach (string file in Directory.GetFiles(folder))
                    {
                        try
                        {
                            var details = new FileInfo(file);
                            if (details.LastWriteTime > cutoff) continue;
                            info.Bytes += details.Length;
                            info.Count++;
                            info.Files.Add(file);
                        }
                        catch { }
                    }
                    foreach (string sub in Directory.GetDirectories(folder))
                    {
                        // A link to somewhere else is never followed: only what is really inside the temp folder counts.
                        try { if ((File.GetAttributes(sub) & FileAttributes.ReparsePoint) == 0) folders.Push(sub); } catch { }
                    }
                }
                catch { }
            }
            return info;
        }

        /// <summary>Deletes the listed temp files. A file in use is skipped. Returns how much room was freed.</summary>
        public static JunkInfo CleanTemp(JunkInfo measured)
        {
            var freed = new JunkInfo();
            if (measured == null) return freed;
            string root = Path.GetFullPath(TempFolder() ?? "").TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
            var folders = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string file in measured.Files)
            {
                try
                {
                    string full = Path.GetFullPath(file);
                    if (!full.StartsWith(root, StringComparison.OrdinalIgnoreCase)) continue; // never outside the temp folder
                    long size = new FileInfo(full).Length;
                    File.SetAttributes(full, FileAttributes.Normal);
                    File.Delete(full);
                    freed.Bytes += size;
                    freed.Count++;
                    folders.Add(Path.GetDirectoryName(full));
                }
                catch { } // in use, or already gone
            }
            // Folders left empty are removed too, deepest first. One that still holds something stays.
            foreach (string folder in folders.OrderByDescending(f => f.Length))
            {
                try
                {
                    string current = folder;
                    while (current != null && (current + Path.DirectorySeparatorChar).Length > root.Length
                        && (current + Path.DirectorySeparatorChar).StartsWith(root, StringComparison.OrdinalIgnoreCase)
                        && !Directory.EnumerateFileSystemEntries(current).Any())
                    {
                        Directory.Delete(current);
                        current = Path.GetDirectoryName(current);
                    }
                }
                catch { }
            }
            return freed;
        }

        public static string SizeText(long bytes)
        {
            if (bytes <= 0) return "0 MB";
            double gb = bytes / 1073741824.0;
            if (gb >= 1) return gb.ToString(gb >= 10 ? "0" : "0.0", CultureInfo.InvariantCulture) + " GB";
            double mb = bytes / 1048576.0;
            return mb >= 1 ? mb.ToString("0", CultureInfo.InvariantCulture) + " MB" : "under 1 MB";
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct BinInfo64 { public int Size; public long Bytes; public long Items; }
        [StructLayout(LayoutKind.Sequential, Pack = 1)]
        private struct BinInfo32 { public int Size; public long Bytes; public long Items; }

        [DllImport("shell32.dll", CharSet = CharSet.Unicode, EntryPoint = "SHQueryRecycleBinW")]
        private static extern int QueryBin64(string root, ref BinInfo64 info);
        [DllImport("shell32.dll", CharSet = CharSet.Unicode, EntryPoint = "SHQueryRecycleBinW")]
        private static extern int QueryBin32(string root, ref BinInfo32 info);
        [DllImport("shell32.dll", CharSet = CharSet.Unicode, EntryPoint = "SHEmptyRecycleBinW")]
        private static extern int EmptyBinNative(IntPtr window, string root, uint flags);

        private static JunkInfo ReadBin()
        {
            var info = new JunkInfo();
            if (IntPtr.Size == 8)
            {
                var raw = new BinInfo64 { Size = Marshal.SizeOf(typeof(BinInfo64)) };
                if (QueryBin64(null, ref raw) == 0) { info.Bytes = raw.Bytes; info.Count = (int)Math.Min(int.MaxValue, raw.Items); }
            }
            else
            {
                var raw = new BinInfo32 { Size = Marshal.SizeOf(typeof(BinInfo32)) };
                if (QueryBin32(null, ref raw) == 0) { info.Bytes = raw.Bytes; info.Count = (int)Math.Min(int.MaxValue, raw.Items); }
            }
            return info;
        }

        private static string EmptyBin()
        {
            // 1 no confirmation box (SecHUD already asked), 2 no progress window, 4 no sound.
            int result = EmptyBinNative(IntPtr.Zero, null, 1 | 2 | 4);
            return result == 0 ? "" : "Windows reported error 0x" + result.ToString("X8") + ".";
        }

        // ---- installed programs ----

        private const string UninstallKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

        private static List<InstalledProgram> ReadPrograms()
        {
            var programs = new List<InstalledProgram>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var places = new[]
            {
                new { Hive = RegistryHive.LocalMachine, View = RegistryView.Registry64 },
                new { Hive = RegistryHive.LocalMachine, View = RegistryView.Registry32 },
                new { Hive = RegistryHive.CurrentUser, View = RegistryView.Default }
            };
            foreach (var place in places)
            {
                try
                {
                    using (RegistryKey root = RegistryKey.OpenBaseKey(place.Hive, place.View))
                    using (RegistryKey list = root.OpenSubKey(UninstallKey))
                    {
                        if (list == null) continue;
                        foreach (string id in list.GetSubKeyNames())
                        {
                            try
                            {
                                using (RegistryKey key = list.OpenSubKey(id))
                                {
                                    InstalledProgram program = FromValues(id, name => key == null ? null : key.GetValue(name));
                                    if (program != null && seen.Add(program.Name + "|" + program.Publisher)) programs.Add(program);
                                }
                            }
                            catch { }
                        }
                    }
                }
                catch { }
            }
            return programs;
        }

        /// <summary>
        /// One entry of Windows' list as a program, or null for the entries "Apps and features" hides
        /// too: parts of Windows, patches of another program, and entries with no name or no way to
        /// uninstall.
        /// </summary>
        public static InstalledProgram FromValues(string id, Func<string, object> value)
        {
            string name = Convert.ToString(value("DisplayName") ?? "").Trim();
            string uninstall = Convert.ToString(value("UninstallString") ?? "").Trim();
            if (name.Length == 0 || uninstall.Length == 0) return null;
            if (Convert.ToString(value("SystemComponent") ?? "") == "1") return null;
            if (Convert.ToString(value("ParentKeyName") ?? "").Length > 0) return null;

            long kilobytes;
            long.TryParse(Convert.ToString(value("EstimatedSize") ?? ""), out kilobytes);
            DateTime installed;
            bool dated = DateTime.TryParseExact(Convert.ToString(value("InstallDate") ?? "").Trim(), "yyyyMMdd",
                CultureInfo.InvariantCulture, DateTimeStyles.None, out installed);
            bool msi = Convert.ToString(value("WindowsInstaller") ?? "") == "1" && (id ?? "").StartsWith("{", StringComparison.Ordinal);

            return new InstalledProgram
            {
                Name = name,
                Publisher = Convert.ToString(value("Publisher") ?? "").Trim(),
                Installed = dated ? installed : (DateTime?)null,
                Bytes = Math.Max(0, kilobytes) * 1024,
                Folder = Convert.ToString(value("InstallLocation") ?? "").Trim().Trim('"'),
                // A Windows Installer entry is removed by its ID, whatever its own command says (it is often "change", not "remove").
                UninstallString = msi ? "MsiExec.exe /X" + id : uninstall
            };
        }

        /// <summary>"biggest" puts the most room first, anything else the newest. Programs with no size or date go last.</summary>
        public static List<InstalledProgram> Sort(IEnumerable<InstalledProgram> programs, string order, string filter)
        {
            filter = (filter ?? "").Trim();
            IEnumerable<InstalledProgram> list = (programs ?? new List<InstalledProgram>()).Where(p => p != null);
            if (filter.Length > 0)
                list = list.Where(p => (p.Name ?? "").IndexOf(filter, StringComparison.OrdinalIgnoreCase) >= 0 || (p.Publisher ?? "").IndexOf(filter, StringComparison.OrdinalIgnoreCase) >= 0);
            return order == "biggest"
                ? list.OrderByDescending(p => p.Bytes).ThenBy(p => p.Name, StringComparer.OrdinalIgnoreCase).ToList()
                : list.OrderByDescending(p => p.Installed ?? DateTime.MinValue).ThenBy(p => p.Name, StringComparer.OrdinalIgnoreCase).ToList();
        }

        public static string ProgramDetail(InstalledProgram program, DateTime now)
        {
            string when = "";
            if (program.Installed.HasValue)
            {
                int days = (int)(now.Date - program.Installed.Value.Date).TotalDays;
                when = days <= 0 ? "Installed today." : (days == 1 ? "Installed yesterday." : (days < 31 ? "Installed " + days + " days ago."
                    : "Installed in " + program.Installed.Value.ToString(program.Installed.Value.Year == now.Year ? "MMMM" : "MMMM yyyy", CultureInfo.InvariantCulture) + "."));
            }
            string size = program.Bytes > 0
                ? (program.Partial ? "At least " + SizeText(program.Bytes) + " on disk." : SizeText(program.Bytes) + (program.Measured ? " on disk." : "."))
                : "Size not known.";
            return (when.Length > 0 ? when + " " : "") + size;
        }

        /// <summary>The size of everything in a folder. Stops counting after the time limit, so one huge folder cannot hold everything up.</summary>
        public static long FolderBytes(string folder, int milliseconds)
        {
            bool complete;
            return FolderBytes(folder, milliseconds, out complete);
        }

        /// <summary>As above, and says whether everything was counted or the time ran out first.</summary>
        public static long FolderBytes(string folder, int milliseconds, out bool complete)
        {
            long total = 0;
            complete = true;
            if (string.IsNullOrEmpty(folder) || !Directory.Exists(folder)) return 0;
            Stopwatch clock = Stopwatch.StartNew();
            var folders = new Stack<string>();
            folders.Push(folder);
            while (folders.Count > 0 && clock.ElapsedMilliseconds < milliseconds)
            {
                string current = folders.Pop();
                try
                {
                    foreach (string file in Directory.GetFiles(current)) { try { total += new FileInfo(file).Length; } catch { } }
                    foreach (string sub in Directory.GetDirectories(current))
                    {
                        try { if ((File.GetAttributes(sub) & FileAttributes.ReparsePoint) == 0) folders.Push(sub); } catch { }
                    }
                }
                catch { }
            }
            complete = folders.Count == 0;
            return total;
        }

        /// <summary>True for a folder that is safe to measure as "this program": a real folder that is not a drive root or a shared system folder.</summary>
        public static bool IsOwnFolder(string folder)
        {
            folder = (folder ?? "").Trim().TrimEnd('\\', '/');
            if (folder.Length < 4 || folder.IndexOfAny(new[] { '\\', '/' }) < 0) return false;
            string name = folder.Substring(folder.LastIndexOfAny(new[] { '\\', '/' }) + 1);
            string[] shared = { "Windows", "System32", "SysWOW64", "Program Files", "Program Files (x86)", "ProgramData", "Common Files", "Users", "AppData", "Local", "Roaming" };
            return !shared.Contains(name, StringComparer.OrdinalIgnoreCase);
        }

        private static string StartCommand(string commandLine)
        {
            try
            {
                // cmd runs the line exactly as the program registered it, quotes and switches included.
                var start = new ProcessStartInfo("cmd.exe", "/c \"" + commandLine + "\"") { UseShellExecute = false, CreateNoWindow = true };
                using (Process process = Process.Start(start)) { return process == null ? "Windows did not start it." : ""; }
            }
            catch (Exception ex)
            {
                return ex.Message;
            }
        }
    }
}
