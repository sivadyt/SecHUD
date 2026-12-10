using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Input;

namespace SecHUD
{
    public class CrashViewModel
    {
        public string Program { get; set; }
        public string Sentence { get; set; }
        public string Verdict { get; set; }
        public bool Repeating { get; set; }
        public ICommand AdviceCommand { get; set; }
        /// <summary>Opens the browser on a web search for this program crashing.</summary>
        public ICommand LookUpCommand { get; set; }
    }

    public class ProgramRowViewModel
    {
        public string Name { get; set; }
        public string Publisher { get; set; }
        public string Detail { get; set; }
        public string Size { get; set; }
        /// <summary>How long this program's bar is next to the biggest one, 0 to 110. 0 when sorted by date.</summary>
        public double Bar { get; set; }
        /// <summary>True when something of this program starts with Windows.</summary>
        public bool StartsWithWindows { get; set; }
        public ICommand UninstallCommand { get; set; }
    }

    /// <summary>The PC care area: crashed programs, junk files and installed programs.</summary>
    public partial class MainViewModel
    {
        private bool careLoading;
        private bool careLoaded;
        private string careTitle = "Looking at this PC...";
        private string careSub = "Reading crash records, measuring leftovers and listing programs. Nothing is changed.";
        private string crashNote = "";
        private string tempText = "", tempDetail = "", binText = "", binDetail = "", cleanLabel = "Nothing to clean up";
        private bool cleanTemp = true, cleanBin = true, canClean;
        private string programFilter = "";
        private string programOrder = "newest";
        private string programsTitle = "Programs";
        private string programsNote = "";
        private bool measuringPrograms;
        private JunkInfo tempJunk = new JunkInfo();
        private JunkInfo binJunk = new JunkInfo();
        private List<InstalledProgram> allPrograms = new List<InstalledProgram>();

        public ObservableCollection<CrashViewModel> Crashes { get; private set; }
        public ObservableCollection<ProgramRowViewModel> Programs { get; private set; }
        public ICommand RefreshCareCommand { get; private set; }
        public ICommand CleanJunkCommand { get; private set; }
        public ICommand OpenStorageCommand { get; private set; }
        public ICommand SortNewestCommand { get; private set; }
        public ICommand SortBiggestCommand { get; private set; }

        public string CareTitle { get { return careTitle; } private set { Set(ref careTitle, value); } }
        public string CareSub { get { return careSub; } private set { Set(ref careSub, value); } }
        /// <summary>Shown in place of the crash list when there is nothing in it.</summary>
        public string CrashNote { get { return crashNote; } private set { if (Set(ref crashNote, value)) Raise("HasCrashNote"); } }
        public bool HasCrashNote { get { return crashNote.Length > 0; } }
        public string TempText { get { return tempText; } private set { Set(ref tempText, value); } }
        public string TempDetail { get { return tempDetail; } private set { Set(ref tempDetail, value); } }
        public string BinText { get { return binText; } private set { Set(ref binText, value); } }
        public string BinDetail { get { return binDetail; } private set { Set(ref binDetail, value); } }
        public string CleanLabel { get { return cleanLabel; } private set { Set(ref cleanLabel, value); } }
        public bool CanClean { get { return canClean; } private set { Set(ref canClean, value); } }
        public bool CleanTemp { get { return cleanTemp; } set { if (Set(ref cleanTemp, value)) UpdateCleanLabel(); } }
        public bool CleanBin { get { return cleanBin; } set { if (Set(ref cleanBin, value)) UpdateCleanLabel(); } }
        public string ProgramsTitle { get { return programsTitle; } private set { Set(ref programsTitle, value); } }
        /// <summary>How much room the programs take together, and whether sizes are still being measured.</summary>
        public string ProgramsNote { get { return programsNote; } private set { Set(ref programsNote, value); } }
        /// <summary>The two sort buttons. Each one is true while its order is showing, and choosing one switches to it.</summary>
        public bool BiggestFirst { get { return programOrder == "biggest"; } set { if (value) SetProgramOrder("biggest"); } }
        public bool NewestFirst { get { return programOrder != "biggest"; } set { if (value) SetProgramOrder("newest"); } }

        private void SetProgramOrder(string order)
        {
            if (programOrder == order) return;
            programOrder = order;
            Raise("BiggestFirst");
            Raise("NewestFirst");
            ShowPrograms();
        }
        /// <summary>What is typed in "Find a program". The list narrows as you type.</summary>
        public string ProgramFilter { get { return programFilter; } set { if (Set(ref programFilter, value ?? "")) ShowPrograms(); } }

        private void InitPcCare()
        {
            Crashes = new ObservableCollection<CrashViewModel>();
            Programs = new ObservableCollection<ProgramRowViewModel>();
            RefreshCareCommand = new RelayCommand(o => LoadCare(true));
            CleanJunkCommand = new RelayCommand(o => CleanJunk());
            OpenStorageCommand = new RelayCommand(o => OpenPage("ms-settings:storagesense"));
            SortNewestCommand = new RelayCommand(o => SetProgramOrder("newest"));
            SortBiggestCommand = new RelayCommand(o => SetProgramOrder("biggest"));
        }

        /// <summary>Called when the PC care area is opened. Reads everything once, then only when asked to refresh.</summary>
        public void LoadCare()
        {
            LoadCare(false);
        }

        public async void LoadCare(bool again)
        {
            if (careLoading || (careLoaded && !again) || Crashes == null) return;
            careLoading = true;
            try
            {
                DateTime now = DateTime.Now;
                List<CrashEvent> crashes;
                List<InstalledProgram> programs;
                if (demoMode)
                {
                    crashes = Enumerable.Range(0, 4).Select(i => new CrashEvent { Program = "Plex Media Server.exe", When = now.AddHours(-3 - 20 * i) }).ToList();
                    crashes.Add(new CrashEvent { Program = "Spotify.exe", When = now.AddDays(-1), Hang = true });
                    tempJunk = new JunkInfo { Bytes = 1717986918, Count = 2140 };
                    binJunk = new JunkInfo { Bytes = 817889280, Count = 312 };
                    programs = new List<InstalledProgram>
                    {
                        new InstalledProgram { Name = "Free PDF Converter", Publisher = "ConvertSoft Ltd", Installed = now.AddDays(-3), Bytes = 222298112, Folder = @"C:\Users\you\AppData\Local\Temp", UninstallString = "demo" },
                        new InstalledProgram { Name = "Plex Media Server", Publisher = "Plex, Inc.", Installed = now.AddMonths(-9), Bytes = 503316480, UninstallString = "demo" },
                        new InstalledProgram { Name = "Space Colony (a game)", Publisher = "Example Games", Installed = now.AddMonths(-2), Bytes = 51539607552, Measured = true, UninstallString = "demo" },
                        new InstalledProgram { Name = "Steam", Publisher = "Valve Corporation", Installed = now.AddYears(-1), Bytes = 1181116006, UninstallString = "demo" },
                        new InstalledProgram { Name = "Photo Editor", Publisher = "Example Software", Installed = now.AddMonths(-5), Bytes = 2362232012, UninstallString = "demo" }
                    };
                }
                else
                {
                    crashes = await Task.Run(() => { try { return PcCare.CrashReader() ?? new List<CrashEvent>(); } catch { return null; } });
                    tempJunk = await Task.Run(() => { try { return PcCare.MeasureTemp(DateTime.Now); } catch { return new JunkInfo(); } });
                    binJunk = await Task.Run(() => { try { return PcCare.BinReader() ?? new JunkInfo(); } catch { return new JunkInfo(); } });
                    programs = await Task.Run(() => { try { return PcCare.ProgramReader() ?? new List<InstalledProgram>(); } catch { return new List<InstalledProgram>(); } });
                }

                ShowCrashes(crashes, now);
                ShowJunk();
                allPrograms = programs;
                ShowPrograms();
                careLoaded = true;
                ShowCareHeadline();
                if (!demoMode) MeasureProgramFolders(programs);
            }
            catch (Exception ex)
            {
                Store.LogError("pc care", ex);
                CareTitle = "PC care could not read this PC.";
                CareSub = ex.Message;
            }
            finally
            {
                careLoading = false;
            }
        }

        private void ShowCrashes(List<CrashEvent> crashes, DateTime now)
        {
            Crashes.Clear();
            if (crashes == null)
            {
                CrashNote = "Windows would not let SecHUD read its crash records.";
                return;
            }
            foreach (CrashRow row in PcCare.SummarizeCrashes(crashes, now).Take(12))
            {
                string advice = row.Program + "\n\n" + row.Advice;
                string program = row.Program;
                bool onlyHangs = row.OnlyHangs;
                Crashes.Add(new CrashViewModel
                {
                    Program = row.Program, Sentence = row.Sentence, Verdict = row.Verdict, Repeating = row.Repeating,
                    AdviceCommand = new RelayCommand(o => { if (ShowMessage != null) ShowMessage(advice); }),
                    LookUpCommand = new RelayCommand(o => LookUpCrash(program, onlyHangs))
                });
            }
            CrashNote = Crashes.Count == 0 ? "No program crashed in the last 7 days." : "";
        }

        /// <summary>Opens the browser on a web search for this program crashing. Nothing is searched before this is pressed.</summary>
        private void LookUpCrash(string program, bool onlyHangs)
        {
            string windows;
            try { windows = PcCare.WindowsName() ?? ""; } catch { windows = ""; }
            string search = PcCare.LookupUrl(program, onlyHangs, windows);
            if (search.Length == 0) return;
            OpenPage(search);
            FooterNote = "Opened a web search in your browser.";
        }

        private void ShowJunk()
        {
            TempText = PcCare.SizeText(tempJunk.Bytes);
            TempDetail = tempJunk.Count == 0
                ? "Nothing older than a day. Newer files are left alone, in case a program is still using them."
                : tempJunk.Count + (tempJunk.Count == 1 ? " scratch file" : " scratch files") + " that programs left behind. Only ones older than a day are removed.";
            BinText = PcCare.SizeText(binJunk.Bytes);
            BinDetail = binJunk.Count == 0
                ? "Empty."
                : binJunk.Count + (binJunk.Count == 1 ? " file" : " files") + " you already deleted. After this they cannot be brought back.";
            UpdateCleanLabel();
        }

        private long SelectedJunk()
        {
            return (cleanTemp ? tempJunk.Bytes : 0) + (cleanBin ? binJunk.Bytes : 0);
        }

        private void UpdateCleanLabel()
        {
            bool anything = (cleanTemp && tempJunk.Count > 0) || (cleanBin && binJunk.Count > 0);
            CanClean = anything;
            CleanLabel = anything ? "Clean up " + PcCare.SizeText(SelectedJunk()) : "Nothing to clean up";
        }

        private void ShowCareHeadline()
        {
            int repeating = Crashes.Count(c => c.Repeating);
            long junk = tempJunk.Bytes + binJunk.Bytes;
            CareTitle = repeating == 0 ? "This PC is in good shape." : (repeating == 1 ? "One program keeps crashing." : repeating + " programs keep crashing.");
            CareSub = (junk >= 104857600 ? PcCare.SizeText(junk) + " of leftovers can go. " : "There is very little to clean up. ")
                + "Nothing here is urgent, and nothing is changed until you press a button.";
        }

        private void ShowPrograms()
        {
            if (Programs == null) return;
            DateTime now = DateTime.Now;
            List<AutorunItem> autoruns = lastResult == null ? new List<AutorunItem>() : (lastResult.Autoruns ?? new List<AutorunItem>());
            Programs.Clear();
            long biggest = allPrograms.Count == 0 ? 0 : allPrograms.Max(p => p.Bytes);
            foreach (InstalledProgram program in PcCare.Sort(allPrograms, programOrder, programFilter))
            {
                InstalledProgram current = program;
                bool starts = PcCare.IsOwnFolder(current.Folder)
                    && autoruns.Any(a => a != null && (a.Command ?? "").IndexOf(current.Folder, StringComparison.OrdinalIgnoreCase) >= 0);
                Programs.Add(new ProgramRowViewModel
                {
                    Name = current.Name, Publisher = current.Publisher ?? "", StartsWithWindows = starts,
                    Size = current.Bytes > 0 ? PcCare.SizeText(current.Bytes) + (current.Partial ? "+" : "") : "",
                    Bar = BiggestFirst && biggest > 0 && current.Bytes > 0 ? Math.Max(2, 110.0 * current.Bytes / biggest) : 0,
                    Detail = PcCare.ProgramDetail(current, now) + (starts ? " Starts with Windows." : ""),
                    UninstallCommand = new RelayCommand(o => Uninstall(current))
                });
            }
            ProgramsTitle = "Programs, " + allPrograms.Count + " installed" + (Programs.Count != allPrograms.Count ? ", " + Programs.Count + " shown" : "");
            long total = allPrograms.Sum(p => p.Bytes);
            int unknown = allPrograms.Count(p => p.Bytes == 0);
            ProgramsNote = allPrograms.Count == 0 ? "" : (measuringPrograms
                ? "Still measuring the programs that do not report a size. The list updates when that is done."
                : "Together they take " + PcCare.SizeText(total) + "."
                    + (unknown == 0 ? "" : " " + unknown + (unknown == 1 ? " program gives" : " programs give") + " no size and could not be measured.")
                    + (allPrograms.Any(p => p.Partial) ? " A size with a + is at least that big: measuring it took too long to finish." : ""));
        }

        /// <summary>
        /// Many programs, games above all, never tell Windows how big they are. Their own folder is
        /// measured in the background so "biggest first" is not missing the biggest ones.
        /// </summary>
        private async void MeasureProgramFolders(List<InstalledProgram> programs)
        {
            try
            {
                List<InstalledProgram> unknown = programs.Where(p => p.Bytes == 0 && PcCare.IsOwnFolder(p.Folder)).Take(80).ToList();
                if (unknown.Count == 0) return;
                measuringPrograms = true;
                ShowPrograms();
                await Task.Run(() =>
                {
                    // Ten seconds for one program, a minute and a half for all of them. A folder that is not
                    // finished in time is shown as "at least this much", never as if it were the whole size.
                    var clock = System.Diagnostics.Stopwatch.StartNew();
                    foreach (InstalledProgram program in unknown)
                    {
                        if (clock.ElapsedMilliseconds > 90000) break;
                        bool complete;
                        long bytes = PcCare.FolderBytes(program.Folder, 10000, out complete);
                        if (bytes > 0) { program.Bytes = bytes; program.Measured = true; program.Partial = !complete; }
                    }
                });
                measuringPrograms = false;
                if (ReferenceEquals(allPrograms, programs)) ShowPrograms();
            }
            catch (Exception ex)
            {
                measuringPrograms = false;
                Store.LogError("measure programs", ex);
            }
        }

        private void Uninstall(InstalledProgram program)
        {
            if (program == null) return;
            string question = "Uninstall " + program.Name + "?\n\n"
                + "This starts the program's own uninstaller, the same one Windows uses. Follow its steps to finish. Windows may ask for permission.";
            if (Confirm == null || !Confirm(question)) return;
            if (demoMode) { FooterNote = DemoNote; return; }
            string problem = PcCare.Starter(program.UninstallString) ?? "";
            if (problem.Length > 0)
            {
                if (ShowMessage != null) ShowMessage("The uninstaller for " + program.Name + " could not be started.\n\n" + problem);
                return;
            }
            AddEvents(new List<EventEntry> { new EventEntry { Ts = DateTime.Now.ToString("s"), Type = "uninstall", Severity = "info", Msg = "started the uninstaller for " + program.Name } });
            FooterNote = "The uninstaller for " + program.Name + " has started. When it is done, press Refresh to update the list.";
        }

        private async void CleanJunk()
        {
            if (!CanClean || careLoading) return;
            bool temp = cleanTemp && tempJunk.Count > 0;
            bool bin = cleanBin && binJunk.Count > 0;
            var lines = new List<string>();
            if (temp)
            {
                lines.Add(tempJunk.Count + " temporary files older than a day (" + PcCare.SizeText(tempJunk.Bytes) + "), for example:");
                lines.AddRange(tempJunk.Files.Take(6).Select(file => "    " + Guide.FileName(file)));
            }
            if (bin) lines.Add("Everything in the Recycle Bin: " + binJunk.Count + " files (" + PcCare.SizeText(binJunk.Bytes) + "). These cannot be brought back afterwards.");
            string question = "Clean up " + PcCare.SizeText(SelectedJunk()) + "?\n\n" + string.Join("\n", lines) + "\n\nFiles a program is still using are skipped. Nothing else is touched.";
            if (Confirm == null || !Confirm(question)) return;

            careLoading = true;
            try
            {
                long freed = 0;
                string problem = "";
                if (demoMode)
                {
                    freed = SelectedJunk();
                    if (temp) tempJunk = new JunkInfo();
                    if (bin) binJunk = new JunkInfo();
                }
                else
                {
                    JunkInfo measured = tempJunk;
                    if (temp) freed += (await Task.Run(() => PcCare.CleanTemp(measured))).Bytes;
                    if (bin)
                    {
                        long before = binJunk.Bytes;
                        problem = await Task.Run(() => PcCare.BinEmptier()) ?? "";
                        if (problem.Length == 0) freed += before;
                    }
                    tempJunk = await Task.Run(() => PcCare.MeasureTemp(DateTime.Now));
                    binJunk = await Task.Run(() => { try { return PcCare.BinReader() ?? new JunkInfo(); } catch { return new JunkInfo(); } });
                    AddEvents(new List<EventEntry> { new EventEntry { Ts = DateTime.Now.ToString("s"), Type = "cleanup", Severity = "info", Msg = "cleaned up " + PcCare.SizeText(freed) + " of junk files" } });
                }
                ShowJunk();
                ShowCareHeadline();
                FooterNote = "Freed " + PcCare.SizeText(freed) + "." + (tempJunk.Count > 0 && temp ? " Some files were in use and were left alone." : "");
                if (problem.Length > 0 && ShowMessage != null) ShowMessage("The Recycle Bin could not be emptied.\n\n" + problem);
            }
            catch (Exception ex)
            {
                Store.LogError("clean junk", ex);
                if (ShowMessage != null) ShowMessage("The clean-up stopped.\n\n" + ex.Message);
            }
            finally
            {
                careLoading = false;
            }
        }
    }
}
