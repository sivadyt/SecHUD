using System;
using System.Linq;
using System.Threading;
using System.Windows;
using System.Windows.Threading;

namespace SecHUD
{
    public partial class App : Application
    {
        private Mutex instanceLock;
        private string selfTestError;
        private bool selfTest;

        protected override void OnStartup(StartupEventArgs e)
        {
            base.OnStartup(e);

            // "Update drivers now" starts this program again with administrator rights and this argument. It asks
            // Windows Update to install the named driver updates, writes what happened to a file and exits. No
            // window, and none of the rest of the startup.
            string[] driverInstall = Drivers.ParseInstallArguments(e.Args);
            if (driverInstall != null)
            {
                Shutdown(Drivers.RunInstall(driverInstall[0], driverInstall.Skip(1)));
                return;
            }

            // "--after-update" is how a copy that has just updated itself starts the new version.
            bool afterUpdate = e.Args.Any(a => string.Equals(a, "--after-update", StringComparison.OrdinalIgnoreCase));

            // "--test-update" offers the latest release whatever version this copy is, to try the update button.
            if (e.Args.Any(a => string.Equals(a, "--test-update", StringComparison.OrdinalIgnoreCase))) Updater.OfferAnyRelease = true;

            // "--demo" opens the window on made-up findings: nothing is scanned and nothing real is shown or
            // changed. It is for screenshots. "--self-test=<file>" does the same, opens every screen once,
            // writes what went wrong (or OK) to the file and exits. The build runs it on every change.
            string selfTestFile = e.Args.Where(a => a.StartsWith("--self-test", StringComparison.OrdinalIgnoreCase))
                .Select(a => a.Contains("=") ? a.Substring(a.IndexOf('=') + 1).Trim('"') : "").FirstOrDefault();
            selfTest = selfTestFile != null;
            if (selfTest || e.Args.Any(a => string.Equals(a, "--demo", StringComparison.OrdinalIgnoreCase)))
            {
                RunDemo(selfTestFile);
                return;
            }

            // Administrator mode, when the user has switched it on. "--elevated" marks a copy that was started
            // again to get the rights, so it never asks twice in a row.
            bool askedForAdmin = Elevation.HasFlag(e.Args);
            string adminNote = "";
            try
            {
                if (StartInAdminMode(e.Args, askedForAdmin, out adminNote))
                {
                    Shutdown();
                    return;
                }
            }
            catch (Exception ex)
            {
                Store.LogError("administrator mode", ex);
            }

            // One copy at a time: two scanners would fight over the same data files. After an update, or
            // after being started again for administrator rights, the old copy is still closing, so the
            // new one waits for it to let go.
            bool isFirst = false;
            DateTime giveUp = DateTime.UtcNow.AddSeconds(afterUpdate || askedForAdmin ? 30 : 0);
            while (true)
            {
                try
                {
                    instanceLock = new Mutex(true, @"Local\SecHUD.App", out isFirst);
                }
                catch (UnauthorizedAccessException)
                {
                    // A copy with administrator rights holds it, and this copy may not even look at it. Either way one is running.
                    instanceLock = null;
                    isFirst = false;
                }
                if (isFirst || DateTime.UtcNow >= giveUp) break;
                if (instanceLock != null) instanceLock.Dispose();
                instanceLock = null;
                Thread.Sleep(300);
            }
            if (!isFirst)
            {
                MessageBox.Show("SecHUD is already running. Look for its icon in the system tray.",
                    "SecHUD", MessageBoxButton.OK, MessageBoxImage.Information);
                Shutdown();
                return;
            }

            // Clears away what the last update set aside. Does nothing when there is nothing to clear.
            Updater.CleanupAfterUpdate(Updater.AppDir);

            DispatcherUnhandledException += OnUnhandledException;
            ShutdownMode = ShutdownMode.OnExplicitShutdown;

            var window = new MainWindow();
            MainWindow = window;

            // "--tray" is how the Start with Windows entry launches it: watching, but out of the way.
            bool startHidden = e.Args.Any(a => string.Equals(a, "--tray", StringComparison.OrdinalIgnoreCase));
            if (afterUpdate) window.AnnounceUpdated();
            else window.Announce(adminNote);
            if (!startHidden || afterUpdate) window.Show();
        }

        /// <summary>
        /// Decides how this copy starts when administrator mode is on. Returns true when another copy has
        /// been started in its place and this one should close.
        ///
        /// A normal copy hands over to the protected copy through its task, and Windows does not ask. The
        /// first time (or when this copy is newer than the protected one) it asks Windows once, and the copy
        /// that comes back with the rights makes the protected copy and the tasks, then hands over to it.
        /// </summary>
        private static bool StartInAdminMode(string[] args, bool askedForAdmin, out string note)
        {
            note = "";
            AppConfig startConfig = Store.LoadConfig();
            bool wanted = startConfig != null && startConfig.RunAsAdmin;
            string state = Elevation.State();
            string self = System.Reflection.Assembly.GetExecutingAssembly().Location;

            if (!wanted)
            {
                // The switch is off but a task still started the protected copy: take the tasks away.
                if (state == Elevation.Elevated && AdminStart.IsProtectedCopy) AdminStart.RemoveTasks();
                return false;
            }

            if (state == Elevation.Able && !askedForAdmin)
            {
                if (AdminStart.Ready() && !AdminStart.IsStale(self))
                {
                    bool tray = args.Any(a => string.Equals(a, "--tray", StringComparison.OrdinalIgnoreCase));
                    string task = tray && AdminStart.Exists(AdminStart.SignInTask) ? AdminStart.SignInTask : AdminStart.OpenTask;
                    if (AdminStart.Run(task)) return true;
                }
                string outcome = Elevation.Relaunch(self, args);
                if (outcome.Length == 0) return true;
                note = outcome == Elevation.Declined
                    ? "Windows was not given permission, so SecHUD is running without administrator rights this time."
                    : "SecHUD could not start as administrator: " + outcome;
                return false;
            }

            if (state == Elevation.Elevated && !AdminStart.IsProtectedCopy)
            {
                // A newer copy replaces the protected one, so an older one still running has to close first.
                AdminStart.StopProtectedCopies();
                bool atSignIn;
                try { atSignIn = StartupEntry.IsEnabled(); } catch { atSignIn = false; }
                string problem = AdminStart.Setup(Updater.AppDir, Elevation.CurrentUserSid(), atSignIn);
                if (problem.Length > 0)
                {
                    note = "Administrator mode is on, but its start without a prompt could not be set up: " + problem;
                    return false;
                }
                startConfig.AdminLauncher = self;
                Store.Save(Store.ConfigPath, startConfig);
                try { StartupEntry.SetRunValue(false, null); } catch { } // the task at sign-in replaces it
                System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(AdminStart.ProtectedExe, Elevation.Arguments(args))
                {
                    UseShellExecute = false,
                    WorkingDirectory = AdminStart.ProtectedDir
                });
                return true;
            }
            return false;
        }

        /// <summary>The demo keeps its files in a scratch folder and runs next to a real copy without disturbing it.</summary>
        private void RunDemo(string selfTestFile)
        {
            string scratch = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "SecHUD-demo-" + Guid.NewGuid().ToString("N"));
            int exitCode = 0;
            try
            {
                System.IO.Directory.CreateDirectory(scratch);
                Store.UseDirectory(scratch);
                DispatcherUnhandledException += OnUnhandledException;
                ShutdownMode = ShutdownMode.OnExplicitShutdown;

                var window = new MainWindow(true);
                MainWindow = window;
                window.Show();
                if (!selfTest) return; // the demo stays open until its window is closed

                string pictures = string.IsNullOrEmpty(selfTestFile) ? "" : System.IO.Path.GetDirectoryName(selfTestFile);
                string problem = window.RunSelfTest(pictures);
                if (string.IsNullOrEmpty(problem)) problem = selfTestError ?? "";
                exitCode = problem.Length == 0 ? 0 : 1;
                WriteSelfTest(selfTestFile, problem.Length == 0 ? "OK: every screen opened." : "FAILED\r\n" + problem);
            }
            catch (Exception ex)
            {
                exitCode = 1;
                if (selfTest) WriteSelfTest(selfTestFile, "FAILED\r\n" + ex);
                else MessageBox.Show("The demo could not start:\n\n" + ex.Message, "SecHUD", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
            Environment.ExitCode = exitCode;
            Shutdown(exitCode);
        }

        private static void WriteSelfTest(string file, string text)
        {
            try { if (!string.IsNullOrEmpty(file)) System.IO.File.WriteAllText(file, text); } catch { }
        }

        private void OnUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
        {
            if (selfTest)
            {
                // No message box during the self test: the first error is kept and reported at the end.
                if (selfTestError == null) selfTestError = e.Exception.ToString();
                e.Handled = true;
                return;
            }
            Store.LogError("ui", e.Exception);
            MessageBox.Show("Something went wrong:\n\n" + e.Exception.Message
                + "\n\nDetails were saved to:\n" + Store.ErrorPath,
                "SecHUD", MessageBoxButton.OK, MessageBoxImage.Warning);
            e.Handled = true;
        }

        /// <summary>
        /// Lets go of the one-copy lock early. Called just before an update starts the new
        /// version, so the new copy is never told that SecHUD is already running.
        /// </summary>
        public void ReleaseInstanceLock()
        {
            if (instanceLock == null) return;
            try { instanceLock.ReleaseMutex(); } catch { }
            instanceLock.Dispose();
            instanceLock = null;
        }

        /// <summary>
        /// Administrator mode was switched off while the protected copy was running. A program cannot delete
        /// itself, so a few seconds after it closes Windows' own command line removes the folder.
        /// </summary>
        private void RemoveProtectedCopyIfSwitchedOff()
        {
            try
            {
                if (selfTest || !AdminStart.IsProtectedCopy || !Elevation.IsElevated) return;
                AppConfig current = Store.LoadConfig();
                if (current == null || current.RunAsAdmin) return;
                System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("cmd.exe", AdminStart.CleanupCommand(true))
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    WorkingDirectory = Environment.SystemDirectory
                });
            }
            catch (Exception ex)
            {
                Store.LogError("administrator mode", ex);
            }
        }

        protected override void OnExit(ExitEventArgs e)
        {
            RemoveProtectedCopyIfSwitchedOff();
            ReleaseInstanceLock();
            base.OnExit(e);
        }
    }
}
