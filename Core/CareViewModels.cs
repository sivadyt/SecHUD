using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Runtime.Serialization;
using System.Threading.Tasks;
using System.Windows.Input;

namespace SecHUD
{
    /// <summary>The last virus scan, kept so the Home screen can still say what it found after a restart.</summary>
    [DataContract]
    public class VirusState
    {
        [DataMember(Name = "when")] public string When { get; set; }
        [DataMember(Name = "kind")] public string Kind { get; set; }
        [DataMember(Name = "outcome")] public string Outcome { get; set; }
        [DataMember(Name = "summary")] public string Summary { get; set; }
    }

    /// <summary>One "worth a look" line in the first-run review.</summary>
    public class ReviewItemViewModel
    {
        public string Text { get; set; }
        public ICommand ShowCommand { get; set; }
    }

    /// <summary>Virus scans through Microsoft Defender, and the review of what the first scan found.</summary>
    public partial class MainViewModel
    {
        private const string VirusIdle = "Uses Microsoft Defender, the antivirus built into Windows. A quick scan usually takes a few minutes.";

        private bool virusBusy;
        private bool virusStopAsked;
        private string virusStatus = VirusIdle;
        private bool showReview;
        private bool reviewStarted;
        private string reviewNote = "";

        public ICommand QuickVirusScanCommand { get; private set; }
        public ICommand FullVirusScanCommand { get; private set; }
        public ICommand StopVirusScanCommand { get; private set; }
        public ICommand ConfirmReviewCommand { get; private set; }
        public ICommand OpenReviewCommand { get; private set; }

        public ObservableCollection<string> ReviewLines { get; private set; }
        public ObservableCollection<ReviewItemViewModel> ReviewItems { get; private set; }

        /// <summary>Works out what Windows knows about a startup item. Replaceable so tests do not read real files.</summary>
        public Func<AutorunItem, TrustNote> ReviewTrust = Trust.Describe;

        public bool VirusBusy { get { return virusBusy; } private set { if (Set(ref virusBusy, value)) Raise("CanVirusScan"); } }
        public bool CanVirusScan { get { return !virusBusy; } }
        public string VirusStatus { get { return virusStatus; } private set { Set(ref virusStatus, value); } }

        /// <summary>True while Home shows "this is what SecHUD will treat as normal".</summary>
        public bool ShowReview { get { return showReview; } private set { Set(ref showReview, value); } }
        public string ReviewNote { get { return reviewNote; } private set { Set(ref reviewNote, value); } }

        private void InitCare()
        {
            ReviewLines = new ObservableCollection<string>();
            ReviewItems = new ObservableCollection<ReviewItemViewModel>();
            QuickVirusScanCommand = new RelayCommand(o => RunVirusScan("quick", ""));
            FullVirusScanCommand = new RelayCommand(o => RunVirusScan("full", ""));
            StopVirusScanCommand = new RelayCommand(o => StopVirusScan());
            ConfirmReviewCommand = new RelayCommand(o => ConfirmReview());
            OpenReviewCommand = new RelayCommand(o => { StartReview(); Go("home"); });

            try
            {
                VirusState last = Store.Load<VirusState>(Store.VirusPath);
                if (last != null && !string.IsNullOrEmpty(last.Summary)) VirusStatus = LastScanText(last.When, last.Summary);
            }
            catch { }
        }

        private static string LastScanText(string when, string summary)
        {
            string time = FriendlyTime(when, DateTime.Now);
            if (time.Length == 0) return summary;
            bool clock = time.EndsWith("M", StringComparison.Ordinal); // "3:34 PM" reads "today at 3:34 PM"
            return "Last scan " + (clock ? "today at " + time : (time == "Yesterday" ? "yesterday" : "on " + time)) + ": " + summary;
        }

        // ---- virus scans ----

        /// <summary>
        /// Starts a Defender scan: "quick", "full", or "file" with the path of one file. Windows only
        /// lets some PCs start a scan with permission, so when Defender says so the user is asked
        /// once and the scan is started again with Windows' own permission prompt.
        /// </summary>
        public async void RunVirusScan(string kind, string path)
        {
            if (VirusBusy)
            {
                FooterNote = "A virus scan is already running.";
                return;
            }

            VirusBusy = true;
            virusStopAsked = false;
            VirusStatus = kind == "file"
                ? "Scanning " + Guide.FileName(path) + " with Microsoft Defender."
                : (kind == "full" ? "Full scan running. This can take an hour or more." : "Quick scan running. This usually takes a few minutes.") + " You can keep using the PC.";

            VirusScanResult result;
            try
            {
                if (demoMode)
                {
                    await Task.Delay(300);
                    result = new VirusScanResult
                    {
                        Kind = kind, Target = path ?? "", Outcome = Defender.Clean,
                        Summary = "Demo: no real scan was run. A real " + (kind == "file" ? "file scan" : kind + " scan") + " reports its result here."
                    };
                }
                else if (kind == "file" && !File.Exists(path))
                {
                    result = new VirusScanResult
                    {
                        Kind = kind, Target = path ?? "", Outcome = Defender.Failed,
                        Summary = "That file is not there any more: " + path,
                        Advice = "The startup entry or port may point at a program that was deleted. If the placard is still showing, removing the entry is safe."
                    };
                }
                else
                {
                    result = await Task.Run(() => Defender.Scan(kind, path, false));
                    if (result.Outcome == Defender.Permission)
                    {
                        string question = "Windows needs your permission to start this scan.\n\n"
                            + "If you continue, Windows asks whether to allow Microsoft's malware protection tool to make changes. Answer Yes to start the scan.";
                        if (Ask != null && Ask(question)) result = await Task.Run(() => Defender.Scan(kind, path, true));
                        else result = new VirusScanResult { Kind = kind, Target = path ?? "", Outcome = Defender.Failed, Summary = "The scan was not started." };
                    }
                }
            }
            catch (Exception ex)
            {
                Store.LogError("virus scan", ex);
                result = new VirusScanResult { Kind = kind, Target = path ?? "", Outcome = Defender.Failed, Summary = "The scan could not be run: " + ex.Message };
            }

            if (virusStopAsked)
                result = new VirusScanResult { Kind = kind, Target = path ?? "", Outcome = Defender.Failed, Summary = "The scan was stopped before it finished." };
            try { FinishVirusScan(result); }
            finally { VirusBusy = false; } // last, so the result is on screen before the buttons come back
        }

        private void FinishVirusScan(VirusScanResult result)
        {
            string now = DateTime.Now.ToString("s");
            VirusStatus = LastScanText(now, result.Summary);
            bool worrying = result.Outcome == Defender.Found || result.Outcome == Defender.Unsure || result.Outcome == Defender.Skipped;

            if (!demoMode)
            {
                try { Store.Save(Store.VirusPath, new VirusState { When = now, Kind = result.Kind, Outcome = result.Outcome, Summary = result.Summary }); }
                catch (Exception ex) { Store.LogError("virus state", ex); }
                AddEvents(new List<EventEntry>
                {
                    new EventEntry { Ts = now, Type = "virus-scan", Severity = worrying ? "high" : "info", Msg = "virus scan (" + result.Kind + "): " + result.Summary }
                });
            }

            // A scan of one file was asked for by name, and anything but a plain clean result needs to be seen.
            if ((result.Kind == "file" || result.Outcome != Defender.Clean) && ShowMessage != null && !virusStopAsked)
                ShowMessage(result.Summary + (string.IsNullOrEmpty(result.Advice) ? "" : "\n\n" + result.Advice));
            else
                FooterNote = result.Summary;
        }

        private async void StopVirusScan()
        {
            if (!VirusBusy || virusStopAsked) return;
            virusStopAsked = true;
            VirusStatus = "Stopping the scan...";
            if (demoMode) return;
            try { await Task.Run(() => Defender.Cancel(false)); }
            catch (Exception ex) { Store.LogError("stop virus scan", ex); }
        }

        internal void ScanCardFile(AlertCard card)
        {
            if (card == null || string.IsNullOrEmpty(card.FilePath)) return;
            RunVirusScan("file", card.FilePath);
        }

        /// <summary>
        /// Opens VirusTotal's page for the file. Only the file's SHA-256 fingerprint goes into the
        /// address. The file itself is never sent anywhere.
        /// </summary>
        internal async void CheckCardFileOnline(AlertCard card)
        {
            if (card == null || string.IsNullOrEmpty(card.FilePath)) return;
            string path = card.FilePath;
            try
            {
                if (demoMode)
                {
                    FooterNote = DemoNote;
                    return;
                }
                if (!File.Exists(path))
                {
                    if (ShowMessage != null) ShowMessage("That file is not there any more:\n\n" + path);
                    return;
                }
                string fingerprint = await Task.Run(() => Updater.Sha256File(path));
                string address = Guide.VirusTotalUrl(fingerprint);
                if (address.Length == 0) return;
                OpenPage(address);
                FooterNote = "Opened VirusTotal for this file's fingerprint. Only the fingerprint was sent, not the file. No matches there means nobody has checked this file before.";
            }
            catch (Exception ex)
            {
                Store.LogError("check file online", ex);
                if (ShowMessage != null) ShowMessage("Could not read the file to work out its fingerprint.\n\n" + ex.Message);
            }
        }

        // ---- the first-run review ----

        /// <summary>After the first full scan of a new install, show what was found before it is taken as normal.</summary>
        private void MaybeStartReview(ScanResult result)
        {
            if (result == null || result.IsQuick || demoMode || reviewStarted) return;
            if (config == null || config.Reviewed) return;
            StartReview();
        }

        /// <summary>
        /// Builds the review from the last scan. The totals appear at once. Working out which startup
        /// items Windows can vouch for means reading every program file, so that part fills in after.
        /// </summary>
        public async void StartReview()
        {
            if (lastResult == null || ReviewLines == null) return;
            reviewStarted = true;
            ScanResult scan = lastResult;
            List<AutorunItem> autoruns = (scan.Autoruns ?? new List<AutorunItem>()).Where(a => a != null).ToList();
            Func<ReviewSummary> build = () => Guide.Review(new ReviewFacts
            {
                Devices = scan.Devices, Ports = scan.Ports, Autoruns = autoruns, Router = scan.Router, PcRows = scan.PcRows
            });

            bool needsLook = !demoMode && autoruns.Any(a => a.Note == null);
            ShowReviewSummary(build(), needsLook ? "Looking over what starts with Windows..." : "");
            ShowReview = true;
            if (!needsLook) return;

            try
            {
                Func<AutorunItem, TrustNote> reader = ReviewTrust;
                await Task.Run(() =>
                {
                    foreach (AutorunItem a in autoruns)
                    {
                        if (a.Note != null) continue;
                        try { a.Note = reader(a); } catch { }
                    }
                });
            }
            catch (Exception ex)
            {
                Store.LogError("review", ex);
            }
            ShowReviewSummary(build(), "");
        }

        private void ShowReviewSummary(ReviewSummary summary, string busy)
        {
            ReviewLines.Clear();
            foreach (string line in summary.Lines) ReviewLines.Add(line);
            ReviewItems.Clear();
            foreach (ReviewItem item in summary.Items)
            {
                string where = item.Show;
                ReviewItems.Add(new ReviewItemViewModel { Text = item.Text, ShowCommand = new RelayCommand(o => Go(where)) });
            }
            if (!string.IsNullOrEmpty(busy)) ReviewNote = busy;
            else ReviewNote = summary.Items.Count == 0 ? "Nothing stands out. Everything it found looks ordinary." : "Worth a look before you accept:";
        }

        private void ConfirmReview()
        {
            try
            {
                if (!demoMode)
                {
                    AppConfig updated = Store.LoadConfig();
                    updated.Reviewed = true;
                    Store.Save(Store.ConfigPath, updated);
                    config = updated;
                }
                ShowReview = false;
                FooterNote = "Accepted. From now on SecHUD tells you about what is new.";
            }
            catch (Exception ex)
            {
                Store.LogError("review", ex);
                FooterNote = "Could not save that: " + ex.Message;
            }
        }
    }
}
