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

            // One copy at a time: two scanners would fight over the same data files. After an
            // update the old copy is still closing, so the new one waits for it to let go.
            // "--elevated" marks a copy that was started again to get administrator rights. The copy that
            // started it is still closing, so this one waits for it as well.
            bool askedForAdmin = Elevation.HasFlag(e.Args);
            bool isFirst = false;
            DateTime giveUp = DateTime.UtcNow.AddSeconds(afterUpdate || askedForAdmin ? 30 : 0);
            while (true)
            {
                instanceLock = new Mutex(true, @"Local\SecHUD.App", out isFirst);
                if (isFirst || DateTime.UtcNow >= giveUp) break;
                instanceLock.Dispose();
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

            // Administrator mode, when the user has switched it on: start again through Windows' own
            // permission prompt and close this copy. A no at the prompt just carries on without the rights.
            string adminNote = "";
            try
            {
                AppConfig startConfig = Store.LoadConfig();
                if (Elevation.ShouldRelaunch(startConfig != null && startConfig.RunAsAdmin, Elevation.State(), askedForAdmin))
                {
                    string outcome = Elevation.Relaunch(System.Reflection.Assembly.GetExecutingAssembly().Location, e.Args);
                    if (outcome.Length == 0)
                    {
                        Shutdown();
                        return;
                    }
                    adminNote = outcome == Elevation.Declined
                        ? "Windows was not given permission, so SecHUD is running without administrator rights this time."
                        : "SecHUD could not start as administrator: " + outcome;
                }
            }
            catch (Exception ex)
            {
                Store.LogError("administrator mode", ex);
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

        protected override void OnExit(ExitEventArgs e)
        {
            ReleaseInstanceLock();
            base.OnExit(e);
        }
    }
}
