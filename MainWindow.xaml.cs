using System;
using System.ComponentModel;
using System.Reflection;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;

namespace SecHUD
{
    public partial class MainWindow : Window
    {
        private readonly MainViewModel viewModel = new MainViewModel();
        private System.Windows.Forms.NotifyIcon tray;
        private bool exiting;
        private bool trayHintShown;
        private readonly bool demo;

        public MainWindow() : this(false)
        {
        }

        /// <summary>"demo" shows made-up findings: no scanning, no tray icon, and closing the window ends the program.</summary>
        public MainWindow(bool demo)
        {
            this.demo = demo;
            InitializeComponent();
            DataContext = viewModel;
            viewModel.AlertRaised += OnAlert;
            viewModel.UpdateFound += OnUpdateFound;
            viewModel.Confirm = AskYesNo;
            viewModel.Ask = AskFriendly;
            viewModel.PickProgram = BrowseForProgram;
            viewModel.PickFile = BrowseForFileToScan;
            viewModel.PickFolder = BrowseForFolderToScan;
            viewModel.RestartRequested += OnRestartRequested;
            viewModel.ShowMessage = ShowInfo;
            viewModel.Navigate = GoTo;
            viewModel.RestartAsAdmin = RestartAsAdmin;
            viewModel.CopyToClipboard = CopyText;
            viewModel.PropertyChanged += OnViewModelChanged;
            RestorePlacement();
            if (demo)
            {
                viewModel.LoadDemo();
                return;
            }
            SetupTray();

            // Started here, not on Loaded, so monitoring also runs when the app starts hidden in the tray.
            viewModel.Start();
        }

        /// <summary>
        /// Demo only. Opens every area and tab once, with findings in every list, and lets the window
        /// draw each one. A mistake in a layout shows up here as an error, not on someone's screen.
        /// Returns what went wrong, or "" when everything opened.
        /// </summary>
        public string RunSelfTest(string pictureFolder)
        {
            if (!demo) return "the self test only runs in the demo";
            try
            {
                viewModel.Ask = question => true;
                viewModel.Confirm = question => false;
                viewModel.ShowMessage = text => { };
                viewModel.CopyToClipboard = text => { };
                viewModel.PageOpener = address => { };

                foreach (string place in new[] { "home", "events", "devices", "ports", "autoruns", "router", "checks", "settings" })
                {
                    GoTo(place);
                    Settle();
                }
                NavTimeline.IsChecked = true; TabHistory.IsChecked = true; Settle();
                NavSettings.IsChecked = true; TabIgnored.IsChecked = true; Settle();
                TabSetup.IsChecked = true; Settle();
                viewModel.UseCustomCommand.Execute(null); Settle();
                viewModel.UseRecommendedCommand.Execute(null); Settle();

                Snapshot(pictureFolder, "settings", 1100);
                viewModel.DemoShowDoors();
                GoTo("devices"); Settle();
                Snapshot(pictureFolder, "doors", 1100);
                GoTo("home"); Settle();
                Snapshot(pictureFolder, "home", 1100);
                if (viewModel.Cards.Count == 0) return "the demo has no placards on Home";
                foreach (CardViewModel card in viewModel.Cards)
                {
                    card.CopyCommand.Execute(null);
                    card.LookupCommand.Execute(null);
                    card.CheckOnlineCommand.Execute(null);
                    card.ExplainCommand.Execute(null);
                }
                viewModel.HelperReportCommand.Execute(null);
                viewModel.FullDetectionCommand.Execute(null);
                if (viewModel.Caught.Count == 0) return "the demo's list of what Defender caught is empty";
                Settle();
                NavSettings.IsChecked = true; TabIgnored.IsChecked = true; Settle();
                Snapshot(pictureFolder, "undo", 1100);
                GoTo("care"); Settle();
                if (viewModel.Crashes.Count == 0 || viewModel.Programs.Count == 0) return "the demo's PC care screen is empty";
                viewModel.SortBiggestCommand.Execute(null);
                viewModel.ProgramFilter = "e"; viewModel.ProgramFilter = "";
                Settle();
                Snapshot(pictureFolder, "care", 1200);
                GoTo("drivers"); Settle();
                if (viewModel.DriverRows.Count == 0) return "the demo's driver list is empty";
                viewModel.CheckDriverUpdatesCommand.Execute(null);
                viewModel.ShowWindowsDrivers = true; viewModel.ShowWindowsDrivers = false;
                viewModel.DriverFilter = "e"; viewModel.DriverFilter = "";
                Settle();
                Snapshot(pictureFolder, "drivers", 1200);
                GoTo("care"); Settle();
                GoTo("home"); Settle();

                // The first-run review, opened on request in the demo, then accepted.
                viewModel.OpenReviewCommand.Execute(null);
                Settle();
                if (!viewModel.ShowReview || viewModel.ReviewItems.Count == 0) return "the demo's review is empty";
                Snapshot(pictureFolder, "review", 1500);
                viewModel.ConfirmReviewCommand.Execute(null);
                Settle();
                if (viewModel.ShowReview) return "the review stayed open after it was accepted";
                return "";
            }
            catch (Exception ex)
            {
                return ex.ToString();
            }
            finally
            {
                exiting = true; // the caller shuts the program down next, and sets the exit code itself
            }
        }

        /// <summary>
        /// Demo only. Saves a picture of what the window is showing. The build machine's screen is
        /// small, so the content is zoomed out until "height" units of it fit in the window, and the
        /// picture is drawn at a matching higher resolution. The result looks like a taller window.
        /// </summary>
        private void Snapshot(string folder, string name, double height)
        {
            if (string.IsNullOrEmpty(folder) || ActualWidth < 1 || ActualHeight < 1) return;
            double zoom = Math.Min(1.0, ActualHeight / height);
            RootBorder.LayoutTransform = new System.Windows.Media.ScaleTransform(zoom, zoom);
            Settle();

            double dpi = 96.0 / zoom;
            int pixelsWide = (int)Math.Round(ActualWidth / zoom);
            int pixelsHigh = (int)Math.Round(ActualHeight / zoom);
            var bitmap = new System.Windows.Media.Imaging.RenderTargetBitmap(pixelsWide, pixelsHigh, dpi, dpi, System.Windows.Media.PixelFormats.Pbgra32);
            bitmap.Render(this);
            var encoder = new System.Windows.Media.Imaging.PngBitmapEncoder();
            encoder.Frames.Add(System.Windows.Media.Imaging.BitmapFrame.Create(bitmap));
            using (System.IO.FileStream file = System.IO.File.Create(System.IO.Path.Combine(folder, "sechud-" + name + ".png"))) encoder.Save(file);

            RootBorder.LayoutTransform = null; // back to normal size
            Settle();
        }

        /// <summary>Lets the window finish measuring, binding and drawing what was just shown.</summary>
        private void Settle()
        {
            UpdateLayout();
            Dispatcher.Invoke(System.Windows.Threading.DispatcherPriority.ApplicationIdle, new Action(() => { }));
        }

        // ---- window chrome ----

        private void TitleBar_MouseLeftButtonDown(object sender, MouseButtonEventArgs e)
        {
            if (e.ClickCount == 2)
            {
                ToggleMaximize();
                return;
            }
            if (e.ButtonState == MouseButtonState.Pressed && WindowState == WindowState.Normal) DragMove();
        }

        private void Maximize_Click(object sender, RoutedEventArgs e)
        {
            ToggleMaximize();
        }

        private void ToggleMaximize()
        {
            WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
        }

        /// <summary>A maximized window hangs a few pixels past each screen edge. This pulls the frame back in.</summary>
        protected override void OnStateChanged(EventArgs e)
        {
            base.OnStateChanged(e);
            RootBorder.Margin = WindowState == WindowState.Maximized ? new Thickness(7) : new Thickness(0);
        }

        // ---- window size, remembered between runs ----

        private void RestorePlacement()
        {
            try
            {
                Rect work = SystemParameters.WorkArea;
                WindowPlacement saved = Store.Load<WindowPlacement>(Store.WindowPath);
                if (saved != null && saved.Width >= MinWidth && saved.Height >= MinHeight)
                {
                    Width = saved.Width;
                    Height = saved.Height;
                }
                // Never start larger than the screen it opens on.
                if (Width > work.Width) Width = Math.Max(MinWidth, work.Width);
                if (Height > work.Height) Height = Math.Max(MinHeight, work.Height);
                if (saved != null && saved.Maximized)
                {
                    WindowState = WindowState.Maximized;
                    RootBorder.Margin = new Thickness(7);
                }
            }
            catch (Exception ex)
            {
                Store.LogError("window size", ex);
            }
        }

        private void SavePlacement()
        {
            try
            {
                Rect bounds = RestoreBounds; // the size it has when not maximized
                bool usable = !bounds.IsEmpty && bounds.Width >= MinWidth && bounds.Height >= MinHeight;
                Store.Save(Store.WindowPath, new WindowPlacement
                {
                    Width = usable ? bounds.Width : Width,
                    Height = usable ? bounds.Height : Height,
                    Maximized = WindowState == WindowState.Maximized
                });
            }
            catch (Exception ex)
            {
                Store.LogError("window size", ex);
            }
        }

        /// <summary>When a tab is hidden while it is the one on screen, fall back to the first tab of its area.</summary>
        private void OnViewModelChanged(object sender, PropertyChangedEventArgs e)
        {
            if (e.PropertyName == "ShowProxmoxTab" && !viewModel.ShowProxmoxTab && TabProxmox.IsChecked == true) TabDevices.IsChecked = true;
            if (e.PropertyName == "ShowRouterTab" && !viewModel.ShowRouterTab && TabRouter.IsChecked == true) TabDevices.IsChecked = true;
            if (e.PropertyName == "ShowLogsTab" && !viewModel.ShowLogsTab && TabLogs.IsChecked == true) TabEvents.IsChecked = true;
        }

        /// <summary>Home asks to show a list ("More details", "Show them"): open the right area and the right tab in it.</summary>
        private void GoTo(string where)
        {
            switch (where)
            {
                case "home": NavHome.IsChecked = true; break;
                case "settings": NavSettings.IsChecked = true; break;
                case "events": NavTimeline.IsChecked = true; TabEvents.IsChecked = true; break;
                case "devices": NavInventory.IsChecked = true; TabDevices.IsChecked = true; break;
                case "ports": NavInventory.IsChecked = true; TabPorts.IsChecked = true; break;
                case "autoruns": NavInventory.IsChecked = true; TabAutoruns.IsChecked = true; break;
                case "checks": NavInventory.IsChecked = true; TabChecks.IsChecked = true; break;
                case "care": NavCare.IsChecked = true; TabCare.IsChecked = true; break;
                case "drivers": NavCare.IsChecked = true; TabDrivers.IsChecked = true; break;
                case "router":
                    NavInventory.IsChecked = true;
                    if (viewModel.ShowRouterTab) TabRouter.IsChecked = true; else TabChecks.IsChecked = true;
                    break;
            }
        }

        /// <summary>PC care reads crash records, leftovers and the program list the first time it is opened, not at startup.</summary>
        private void NavCare_Checked(object sender, RoutedEventArgs e)
        {
            if (viewModel != null) viewModel.LoadCare();
        }

        /// <summary>The driver list is read the first time its tab is opened.</summary>
        private void TabDrivers_Checked(object sender, RoutedEventArgs e)
        {
            if (viewModel != null) viewModel.LoadDrivers();
        }

        private void CopyText(string text)
        {
            Clipboard.SetDataObject(text ?? "", true);
        }

        private void Minimize_Click(object sender, RoutedEventArgs e)
        {
            WindowState = WindowState.Minimized;
        }

        private void Close_Click(object sender, RoutedEventArgs e)
        {
            Close();
        }

        /// <summary>Closing the window keeps the monitor running in the tray. Exit is in the tray menu.</summary>
        protected override void OnClosing(CancelEventArgs e)
        {
            SavePlacement();
            if (demo && !exiting)
            {
                OnTrayExit(this, EventArgs.Empty); // the demo has no tray icon to come back from
                return;
            }
            if (!exiting)
            {
                e.Cancel = true;
                Hide();
                if (!trayHintShown && tray != null)
                {
                    trayHintShown = true;
                    tray.ShowBalloonTip(4000, "SecHUD is still watching",
                        "Right-click the tray icon and choose Exit to stop it.",
                        System.Windows.Forms.ToolTipIcon.Info);
                }
            }
            base.OnClosing(e);
        }

        // ---- questions and messages from the view model ----

        private bool AskYesNo(string question)
        {
            return MessageBox.Show(this, question, "SecHUD", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No)
                   == MessageBoxResult.Yes;
        }

        private bool AskFriendly(string question)
        {
            return MessageBox.Show(this, question, "SecHUD", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.Yes)
                   == MessageBoxResult.Yes;
        }

        /// <summary>The standard Windows "open file" window, limited to programs. Null when cancelled.</summary>
        private string BrowseForProgram()
        {
            var dialog = new Microsoft.Win32.OpenFileDialog
            {
                Title = "Choose the program to ignore",
                Filter = "Programs (*.exe)|*.exe",
                CheckFileExists = true,
                InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles)
            };
            return dialog.ShowDialog(this) == true ? dialog.FileName : null;
        }

        private string BrowseForFileToScan()
        {
            var dialog = new Microsoft.Win32.OpenFileDialog
            {
                Title = "Choose the file to scan",
                Filter = "All files (*.*)|*.*",
                CheckFileExists = true,
                InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)
            };
            return dialog.ShowDialog(this) == true ? dialog.FileName : null;
        }

        private string BrowseForFolderToScan()
        {
            using (var dialog = new System.Windows.Forms.FolderBrowserDialog())
            {
                dialog.Description = "Choose the folder to scan. Everything inside it is checked.";
                dialog.ShowNewFolderButton = false;
                return dialog.ShowDialog() == System.Windows.Forms.DialogResult.OK ? dialog.SelectedPath : null;
            }
        }

        private void ShowInfo(string text)
        {
            MessageBox.Show(this, text, "SecHUD", MessageBoxButton.OK, MessageBoxImage.Information);
        }

        // ---- device name box: Enter saves, Escape cancels ----

        private void NameBox_KeyDown(object sender, KeyEventArgs e)
        {
            var box = sender as TextBox;
            if (box == null) return;

            if (e.Key == Key.Enter)
            {
                var binding = box.GetBindingExpression(TextBox.TextProperty);
                if (binding != null) binding.UpdateSource();
                Keyboard.ClearFocus();
                e.Handled = true;
            }
            else if (e.Key == Key.Escape)
            {
                var binding = box.GetBindingExpression(TextBox.TextProperty);
                if (binding != null) binding.UpdateTarget();
                Keyboard.ClearFocus();
                e.Handled = true;
            }
        }

        // ---- tray icon ----

        private void SetupTray()
        {
            System.Drawing.Icon icon = null;
            try
            {
                icon = System.Drawing.Icon.ExtractAssociatedIcon(Assembly.GetExecutingAssembly().Location);
            }
            catch { }

            tray = new System.Windows.Forms.NotifyIcon();
            tray.Icon = icon ?? System.Drawing.SystemIcons.Shield;
            tray.Text = "SecHUD";
            tray.Visible = true;
            tray.DoubleClick += OnTrayOpen;

            var menu = new System.Windows.Forms.ContextMenuStrip();
            menu.Items.Add("Open SecHUD", null, OnTrayOpen);
            menu.Items.Add("Scan now", null, OnTrayScan);
            menu.Items.Add(new System.Windows.Forms.ToolStripSeparator());
            menu.Items.Add("Exit", null, OnTrayExit);
            tray.ContextMenuStrip = menu;
        }

        private void OnTrayOpen(object sender, EventArgs e)
        {
            Show();
            if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
            Activate();
        }

        private void OnTrayScan(object sender, EventArgs e)
        {
            viewModel.ScanCommand.Execute(null);
        }

        /// <summary>Shown by App right after an update restarted the program.</summary>
        public void AnnounceUpdated()
        {
            viewModel.AnnounceUpdated();
        }

        public void Announce(string note)
        {
            viewModel.Announce(note);
        }

        /// <summary>
        /// Administrator mode was just switched on: start again through Windows' permission prompt. When the
        /// new copy has started, this one closes, and the new one waits for it to go.
        /// </summary>
        private string RestartAsAdmin()
        {
            string outcome = Elevation.Relaunch(System.Reflection.Assembly.GetExecutingAssembly().Location, new string[0]);
            if (outcome.Length > 0) return outcome;
            Dispatcher.BeginInvoke(new Action(() => OnTrayExit(this, EventArgs.Empty)));
            return "";
        }

        /// <summary>The new version is in place: start it, then close this copy. The new one waits for this one to go.</summary>
        private void OnRestartRequested(string exePath)
        {
            try
            {
                var app = Application.Current as App;
                if (app != null) app.ReleaseInstanceLock();
                System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(exePath, "--after-update")
                {
                    UseShellExecute = false,
                    WorkingDirectory = System.IO.Path.GetDirectoryName(exePath) ?? ""
                });
            }
            catch (Exception ex)
            {
                Store.LogError("restart after update", ex);
                ShowInfo("The update is installed, but SecHUD could not start itself again.\n\nPlease open SecHUD again.");
            }
            OnTrayExit(this, EventArgs.Empty);
        }

        private void OnTrayExit(object sender, EventArgs e)
        {
            exiting = true;
            SavePlacement();
            viewModel.Shutdown();
            if (tray != null)
            {
                tray.Visible = false;
                tray.Dispose();
                tray = null;
            }
            Application.Current.Shutdown();
        }

        private void OnUpdateFound(string message)
        {
            if (tray == null) return;
            tray.ShowBalloonTip(8000, "SecHUD update", message, System.Windows.Forms.ToolTipIcon.Info);
        }

        private void OnAlert(string message)
        {
            if (tray == null) return;
            tray.ShowBalloonTip(6000, "SecHUD alert", message, System.Windows.Forms.ToolTipIcon.Warning);
        }
    }
}
