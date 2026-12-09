using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace SecHUD
{
    /// <summary>What came back from one run of Defender's command-line scanner.</summary>
    public class ToolRun
    {
        public bool Started { get; set; }
        public bool TimedOut { get; set; }
        public int ExitCode { get; set; }
        public string Output { get; set; }
        public string Error { get; set; }
    }

    /// <summary>The result of a virus scan, in words for the screen.</summary>
    public class VirusScanResult
    {
        public VirusScanResult()
        {
            Threats = new List<string>();
            Kind = Target = Outcome = Summary = Advice = "";
        }

        /// <summary>quick, full or file.</summary>
        public string Kind { get; set; }
        public string Target { get; set; }
        /// <summary>
        /// clean (nothing left to deal with), found (a threat was reported), skipped (Defender is set
        /// to leave this file alone and did not check it), unsure (Defender says something needs
        /// attention but not what), permission (Windows wants the user's OK first), unavailable
        /// (Defender is not the scanner on this PC) or failed.
        /// </summary>
        public string Outcome { get; set; }
        public List<string> Threats { get; set; }
        /// <summary>True when the scanner itself said "no threats" or named one, not just an exit code.</summary>
        public bool Verified { get; set; }
        public string Summary { get; set; }
        public string Advice { get; set; }
    }

    /// <summary>One thing Defender has caught on this PC, from its own records.</summary>
    public class CaughtItem
    {
        public string Threat { get; set; }
        public string File { get; set; }
        public DateTime? When { get; set; }
        public int StatusId { get; set; }
        /// <summary>What Defender did with it, in a word or two: "Quarantined", "Removed", "Allowed"...</summary>
        public string Status { get; set; }
        /// <summary>True when it is still there to deal with: detected but not cleaned, or the clean-up failed.</summary>
        public bool NeedsAction { get; set; }
    }

    /// <summary>
    /// Virus scanning with Microsoft Defender, the antivirus that is part of Windows. SecHUD has no
    /// detection engine of its own: it starts Defender's own command-line scanner (MpCmdRun.exe)
    /// and puts the answer into plain words.
    ///
    /// The scanner's exit code only says 0 (nothing found, or found and dealt with) or 2 (found and
    /// not dealt with, or the scan failed), so the wording here never claims more than that.
    /// </summary>
    public static class Defender
    {
        public const string Clean = "clean";
        public const string Found = "found";
        public const string Unsure = "unsure";
        public const string Skipped = "skipped";
        public const string Permission = "permission";
        public const string Unavailable = "unavailable";
        public const string Failed = "failed";

        private const string ExclusionsWhere = "Windows Security, Virus and threat protection settings, Exclusions";
        private const string HistoryAdvice = "Open Windows Security, then Protection history, to see what it found and what was done about it.";

        /// <summary>Replaceable so tests never start a real scan.</summary>
        public static Func<string> ToolFinder = FindTool;
        /// <summary>Runs the scanner: (exe, arguments, timeout in seconds, elevated) gives the run.</summary>
        public static Func<string, string, int, bool, ToolRun> Runner = RunTool;
        public static Func<List<AvProduct>> Products = Antivirus.Query;
        /// <summary>Reads Defender's list of detections. Replaceable so tests do not need Windows.</summary>
        public static Func<List<CaughtItem>> HistoryReader = ReadHistory;

        /// <summary>
        /// What Defender did with a detection, from its status number. The numbers are Defender's own
        /// (ThreatStatusID). One that is not in this list is shown as its number, never guessed.
        /// </summary>
        public static string StatusText(int id)
        {
            switch (id)
            {
                case 1: return "Detected";
                case 2: return "Cleaned";
                case 3: return "Quarantined";
                case 4: return "Removed";
                case 5: return "Allowed";
                case 6: return "Blocked";
                case 102: return "Quarantine failed";
                case 103: return "Removal failed";
                case 104: return "Allow failed";
                case 105: return "Abandoned";
                case 107: return "Blocking failed";
                default: return "Status " + id;
            }
        }

        public static bool StatusNeedsAction(int id)
        {
            return id == 1 || id == 102 || id == 103 || id == 107;
        }

        /// <summary>"20261209201522.000000+000" (how Windows management writes a time, offset in minutes) as local time.</summary>
        public static DateTime? ParseCimTime(string text)
        {
            text = (text ?? "").Trim();
            DateTime stamp;
            if (text.Length < 14 || !DateTime.TryParseExact(text.Substring(0, 14), "yyyyMMddHHmmss",
                System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out stamp)) return null;
            int offset = 0;
            if (text.Length >= 25) int.TryParse(text.Substring(21, 4), out offset);
            return DateTime.SpecifyKind(stamp.AddMinutes(-offset), DateTimeKind.Utc).ToLocalTime();
        }

        /// <summary>"file:_C:\\Users\\x\\bad.exe" and "file:C:\\x" become the plain path. Other kinds of resource are left as they are.</summary>
        public static string ResourcePath(string resource)
        {
            resource = (resource ?? "").Trim();
            int cut = resource.IndexOf(':');
            if (cut <= 1 || cut == resource.Length - 1) return resource; // "C:\\x" or nothing to strip
            string kind = resource.Substring(0, cut);
            string rest = resource.Substring(cut + 1).TrimStart('_');
            return kind.All(char.IsLetter) && kind.Length > 1 ? rest : resource;
        }

        /// <summary>Newest first. Empty when Defender has caught nothing, or its records cannot be read.</summary>
        public static List<CaughtItem> History()
        {
            try
            {
                return (HistoryReader() ?? new List<CaughtItem>()).Where(i => i != null)
                    .OrderByDescending(i => i.When ?? DateTime.MinValue).ToList();
            }
            catch
            {
                return new List<CaughtItem>();
            }
        }

        private const string DefenderScope = @"root\Microsoft\Windows\Defender";

        private static List<CaughtItem> ReadHistory()
        {
            var names = new Dictionary<string, string>();
            using (var threats = new System.Management.ManagementObjectSearcher(DefenderScope, "SELECT ThreatID, ThreatName FROM MSFT_MpThreat"))
            {
                foreach (System.Management.ManagementBaseObject threat in threats.Get())
                    names[Convert.ToString(threat["ThreatID"])] = Convert.ToString(threat["ThreatName"]);
            }

            var items = new List<CaughtItem>();
            using (var detections = new System.Management.ManagementObjectSearcher(DefenderScope,
                "SELECT ThreatID, ThreatStatusID, InitialDetectionTime, Resources FROM MSFT_MpThreatDetection"))
            {
                foreach (System.Management.ManagementBaseObject detection in detections.Get())
                {
                    string id = Convert.ToString(detection["ThreatID"]);
                    string name;
                    int status;
                    int.TryParse(Convert.ToString(detection["ThreatStatusID"]), out status);
                    var resources = detection["Resources"] as string[];
                    items.Add(new CaughtItem
                    {
                        Threat = names.TryGetValue(id, out name) && !string.IsNullOrEmpty(name) ? name : "Threat " + id,
                        File = resources != null && resources.Length > 0 ? ResourcePath(resources[0]) : "",
                        When = ParseCimTime(Convert.ToString(detection["InitialDetectionTime"])),
                        StatusId = status,
                        Status = StatusText(status),
                        NeedsAction = StatusNeedsAction(status)
                    });
                }
            }
            return items;
        }

        /// <summary>
        /// The newest copy of the scanner. Defender updates itself into a versioned Platform folder,
        /// and the copy under Program Files is the one that shipped with Windows.
        /// </summary>
        public static string FindTool()
        {
            try
            {
                string platform = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Microsoft", "Windows Defender", "Platform");
                if (Directory.Exists(platform))
                {
                    string newest = Directory.GetDirectories(platform)
                        .Select(folder => Path.Combine(folder, "MpCmdRun.exe"))
                        .Where(File.Exists)
                        .OrderByDescending(file => VersionOf(Path.GetFileName(Path.GetDirectoryName(file))))
                        .FirstOrDefault();
                    if (newest != null) return newest;
                }
            }
            catch { }

            string shipped = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Windows Defender", "MpCmdRun.exe");
            return File.Exists(shipped) ? shipped : "";
        }

        /// <summary>"4.18.24090.11-0" sorts as the version 4.18.24090.11.</summary>
        public static Version VersionOf(string folderName)
        {
            string digits = (folderName ?? "").Split('-')[0];
            Version version;
            return Version.TryParse(digits, out version) ? version : new Version(0, 0);
        }

        /// <summary>Why Defender cannot scan on this PC, in a sentence. Empty when it can.</summary>
        public static string WhyNot()
        {
            try
            {
                List<AvProduct> active = (Products() ?? new List<AvProduct>()).Where(p => p != null && p.Enabled).ToList();
                AvProduct other = active.FirstOrDefault(p => (p.Name ?? "").IndexOf("Defender", StringComparison.OrdinalIgnoreCase) < 0);
                if (other != null)
                    return other.Name + " is the antivirus protecting this PC, so Windows has switched Defender's scanner off. Start the scan from " + other.Name + " instead.";
            }
            catch { } // Security Center not answering is no reason to refuse: try the scanner itself

            return string.IsNullOrEmpty(ToolFinder()) ? "Microsoft Defender's scanner was not found on this PC." : "";
        }

        public static string Arguments(string kind, string path)
        {
            if (kind == "cancel") return "-Scan -Cancel";
            if (kind == "file") return "-Scan -ScanType 3 -File \"" + (path ?? "").Trim().Trim('"') + "\"";
            return kind == "full" ? "-Scan -ScanType 2" : "-Scan -ScanType 1";
        }

        /// <summary>Seconds SecHUD waits for the scanner before it stops waiting (the scan itself carries on in Windows).</summary>
        public static int TimeoutFor(string kind)
        {
            if (kind == "file") return 10 * 60;
            return kind == "full" ? 12 * 60 * 60 : 2 * 60 * 60;
        }

        /// <summary>Runs a scan and reads the answer. "elevated" asks Windows for permission first (a UAC prompt).</summary>
        public static VirusScanResult Scan(string kind, string path, bool elevated)
        {
            string blocked = WhyNot();
            if (blocked.Length > 0) return new VirusScanResult { Kind = kind, Target = path ?? "", Outcome = Unavailable, Summary = blocked };
            string tool = ToolFinder();
            VirusScanResult result = Read(kind, path, Runner(tool, Arguments(kind, path), TimeoutFor(kind), elevated));
            if (kind != "file" || result.Outcome != Skipped) return result;

            // Defender is set to leave this file alone (an exclusion). An exclusion is also where malware
            // hides, so have it checked anyway. In this mode Defender looks but does not remove.
            VirusScanResult forced = Read(kind, path, Runner(tool, Arguments(kind, path) + " -DisableRemediation", TimeoutFor(kind), elevated));
            if (forced.Outcome == Clean && forced.Verified)
            {
                forced.Summary = "Defender is set to skip \"" + Guide.FileName(path) + "\", so SecHUD had it checked anyway: no threats found.";
                forced.Advice = "Something put this file or its folder on Defender's exclusion list. If that was not you, take it off the list: " + ExclusionsWhere + ".";
                return forced;
            }
            if (forced.Outcome == Found)
            {
                forced.Summary = "Defender is set to skip \"" + Guide.FileName(path) + "\". Checked anyway, it "
                    + (forced.Threats.Count > 0 ? "matches " + Guide.JoinWords(forced.Threats) + "." : "is reported as a threat.");
                forced.Advice = "Because of the exclusion, Defender has not removed it. Take the file or its folder off the exclusion list (" + ExclusionsWhere + "), then run a quick scan.";
                return forced;
            }
            return result;
        }

        /// <summary>Asks Defender to stop a quick or full scan that is running.</summary>
        public static bool Cancel(bool elevated)
        {
            string tool = ToolFinder();
            if (string.IsNullOrEmpty(tool)) return false;
            ToolRun run = Runner(tool, Arguments("cancel", null), 60, elevated);
            return run != null && run.Started && run.ExitCode == 0;
        }

        private static readonly Regex FoundCount = new Regex(@"found\s+(\d+)\s+threats?", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex ThreatLine = new Regex(@"^\s*Threat\s*:\s*(.+?)\s*$", RegexOptions.IgnoreCase | RegexOptions.Multiline | RegexOptions.Compiled);
        private static readonly Regex ErrorCode = new Regex(@"hr\s*=\s*(?:0x)?([0-9A-Fa-f]{8})", RegexOptions.Compiled);

        /// <summary>Turns the scanner's output and exit code into a result. No guessing: see the class note.</summary>
        public static VirusScanResult Read(string kind, string path, ToolRun run)
        {
            var result = new VirusScanResult { Kind = kind ?? "quick", Target = path ?? "" };
            string what = kind == "file" ? "\"" + Guide.FileName(path) + "\"" : (kind == "full" ? "The full scan" : "The quick scan");

            if (run == null || !run.Started)
            {
                bool declined = run != null && (run.Error ?? "").IndexOf("canceled by the user", StringComparison.OrdinalIgnoreCase) >= 0;
                result.Outcome = Failed;
                result.Summary = declined
                    ? "The scan was not started, because Windows was not given permission."
                    : "Defender's scanner could not be started" + (run == null || string.IsNullOrEmpty(run.Error) ? "." : ": " + run.Error);
                result.Advice = "You can start the same scan from Windows Security, under Virus and threat protection.";
                return result;
            }
            if (run.TimedOut)
            {
                result.Outcome = Unsure;
                result.Summary = "The scan is taking longer than SecHUD waits for. It carries on in Windows.";
                result.Advice = HistoryAdvice;
                return result;
            }

            string output = run.Output ?? "";
            Match error = ErrorCode.Match(output);
            Match found = FoundCount.Match(output);
            int count = found.Success ? int.Parse(found.Groups[1].Value) : 0;

            if (count > 0)
            {
                result.Outcome = Found;
                result.Verified = true;
                result.Threats = ThreatLine.Matches(output).Cast<Match>().Select(m => m.Groups[1].Value.Trim()).Where(t => t.Length > 0).Distinct().ToList();
                result.Summary = "Defender found " + (count == 1 ? "a threat" : count + " threats") + (kind == "file" ? " in " + what : "")
                    + (result.Threats.Count > 0 ? ": " + Guide.JoinWords(result.Threats) + "." : ".");
                result.Advice = "Defender normally removes or quarantines what it finds. " + HistoryAdvice + " It should say Quarantined or Removed. If it says action needed, choose Remove.";
            }
            else if (output.IndexOf("found no threats", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                result.Outcome = Clean;
                result.Verified = true;
                result.Summary = "Defender scanned " + what + " and found no threats.";
                result.Advice = "A clean scan means it matches nothing Defender knows about. It is not proof that a brand new program is safe.";
            }
            else if (output.IndexOf("was skipped", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                // Seen on a real PC: exit code 0 and "Scanning <file> was skipped." Nothing was checked, so it is not clean.
                result.Outcome = Skipped;
                result.Summary = "Defender skipped " + what + " and did not check it.";
                result.Advice = "That usually means the file or its folder is on Defender's exclusion list. Look at " + ExclusionsWhere + ". A program that adds itself to that list is a warning sign.";
            }
            else if (error.Success && error.Groups[1].Value.Equals("80070005", StringComparison.OrdinalIgnoreCase))
            {
                result.Outcome = Permission;
                result.Summary = "Windows wants your permission before this scan can start.";
            }
            else if (error.Success && error.Groups[1].Value.Equals("800106BA", StringComparison.OrdinalIgnoreCase))
            {
                result.Outcome = Unavailable;
                result.Summary = "Defender's antivirus service is switched off on this PC, so it cannot scan.";
                result.Advice = "If another antivirus is installed, start the scan from that program. If not, open Windows Security and turn virus protection back on.";
            }
            else if (error.Success)
            {
                result.Outcome = Failed;
                result.Summary = "Defender could not finish the scan (error " + error.Groups[1].Value.ToUpperInvariant() + ").";
                result.Advice = "You can start the same scan from Windows Security, under Virus and threat protection.";
            }
            else if (run.ExitCode == 0)
            {
                result.Outcome = Clean;
                result.Summary = what + " finished. Defender reports nothing that still needs dealing with.";
                result.Advice = "If it removed anything along the way, that is listed in Windows Security under Protection history, and SecHUD shows it on Home.";
            }
            else if (run.ExitCode == 2)
            {
                result.Outcome = Unsure;
                result.Summary = what + " ended, and Defender says something needs attention: either it found a threat it could not remove, or the scan could not finish.";
                result.Advice = HistoryAdvice;
            }
            else
            {
                result.Outcome = Failed;
                result.Summary = "Defender's scanner stopped with an unexpected code (" + run.ExitCode + ").";
                result.Advice = "You can start the same scan from Windows Security, under Virus and threat protection.";
            }
            return result;
        }

        /// <summary>
        /// Starts the scanner and waits for it. Without elevation the output is captured, so a
        /// file scan can name what it found. With elevation Windows shows its permission prompt and
        /// only the exit code comes back.
        /// </summary>
        public static ToolRun RunTool(string exe, string arguments, int timeoutSeconds, bool elevated)
        {
            var run = new ToolRun { Output = "", Error = "" };
            try
            {
                var start = new ProcessStartInfo(exe, arguments) { WorkingDirectory = Path.GetDirectoryName(exe) ?? "" };
                if (elevated)
                {
                    start.UseShellExecute = true;
                    start.Verb = "runas";
                    start.WindowStyle = ProcessWindowStyle.Hidden;
                }
                else
                {
                    start.UseShellExecute = false;
                    start.CreateNoWindow = true;
                    start.RedirectStandardOutput = true;
                    start.RedirectStandardError = true;
                }

                using (Process process = Process.Start(start))
                {
                    if (process == null) { run.Error = "Windows did not start it."; return run; }
                    run.Started = true;
                    var text = new StringBuilder();
                    if (!elevated)
                    {
                        process.OutputDataReceived += (s, e) => { if (e.Data != null) lock (text) text.AppendLine(e.Data); };
                        process.ErrorDataReceived += (s, e) => { if (e.Data != null) lock (text) text.AppendLine(e.Data); };
                        process.BeginOutputReadLine();
                        process.BeginErrorReadLine();
                    }

                    if (!process.WaitForExit(timeoutSeconds * 1000))
                    {
                        run.TimedOut = true; // the scan belongs to the Defender service and keeps going
                        return run;
                    }
                    if (!elevated) process.WaitForExit(); // let the last output lines arrive
                    run.ExitCode = process.ExitCode;
                    lock (text) run.Output = text.ToString();
                }
            }
            catch (Win32Exception ex)
            {
                run.Started = false;
                run.Error = ex.NativeErrorCode == 1223 ? "The operation was canceled by the user." : ex.Message;
            }
            catch (Exception ex)
            {
                run.Started = false;
                run.Error = ex.Message;
            }
            return run;
        }
    }
}
