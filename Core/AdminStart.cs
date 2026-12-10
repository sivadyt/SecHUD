using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace SecHUD
{
    /// <summary>
    /// How administrator mode starts SecHUD with administrator rights without Windows asking each time.
    ///
    /// Windows only lets a program skip its permission prompt when an administrator arranged that
    /// beforehand, and the safe way to arrange it has two parts:
    ///   1. A copy of SecHUD in Program Files, where only administrators can change files. The normal
    ///      install folder can be written to by any program running as the user, so starting THAT with
    ///      full rights and no prompt would hand those rights to anything that swapped the file.
    ///   2. Two tasks in Windows' Task Scheduler that start the protected copy with the highest rights:
    ///      one at sign-in, one that the normal copy runs when SecHUD is opened by hand.
    /// Setting this up takes administrator rights once. Turning it off removes all of it.
    /// </summary>
    public static class AdminStart
    {
        public const string OpenTask = @"\SecHUD Open";
        public const string SignInTask = @"\SecHUD Sign-in";

        /// <summary>Runs schtasks.exe with the arguments and returns its exit code (0 is success). Tests swap it.</summary>
        public static Func<string, int> TaskTool = RunTaskTool;
        /// <summary>Tests point this at a scratch folder.</summary>
        public static string ProtectedDirOverride;
        /// <summary>Locks a folder so only administrators can change it. Tests swap it where Windows is not there.</summary>
        public static Action<string> Protector = Protect;

        public static string ProtectedDir
        {
            get
            {
                if (!string.IsNullOrEmpty(ProtectedDirOverride)) return ProtectedDirOverride;
                return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "SecHUD");
            }
        }

        public static string ProtectedExe
        {
            get { return Path.Combine(ProtectedDir, Updater.ExeName); }
        }

        /// <summary>The keys the autorun watch will see for SecHUD's own two tasks, so they can be pre-approved.</summary>
        public static string[] AutorunKeys
        {
            get { return new[] { "task|" + OpenTask, "task|" + SignInTask }; }
        }

        /// <summary>True when this program is the protected copy.</summary>
        public static bool IsProtectedCopy
        {
            get { return SameFolder(Updater.AppDir, ProtectedDir); }
        }

        public static bool SameFolder(string a, string b)
        {
            if (string.IsNullOrEmpty(a) || string.IsNullOrEmpty(b)) return false;
            try
            {
                return string.Equals(Path.GetFullPath(a).TrimEnd('\\', '/'), Path.GetFullPath(b).TrimEnd('\\', '/'), StringComparison.OrdinalIgnoreCase);
            }
            catch { return false; }
        }

        /// <summary>True when the protected copy and the task that opens it are both in place.</summary>
        public static bool Ready()
        {
            try { return File.Exists(ProtectedExe) && Exists(OpenTask); }
            catch { return false; }
        }

        public static bool Exists(string task)
        {
            try { return TaskTool("/query /tn \"" + task + "\"") == 0; }
            catch { return false; }
        }

        /// <summary>Starts a task now. A user may run their own task without administrator rights: that is the whole point.</summary>
        public static bool Run(string task)
        {
            try { return TaskTool("/run /tn \"" + task + "\"") == 0; }
            catch { return false; }
        }

        public static bool Delete(string task)
        {
            try { return TaskTool("/delete /tn \"" + task + "\" /f") == 0; }
            catch { return false; }
        }

        /// <summary>
        /// A task for the Task Scheduler, as the XML schtasks reads. It runs as this user with the highest
        /// rights the account has, on mains or battery, with no time limit, at normal priority.
        /// </summary>
        public static string TaskXml(string exePath, string arguments, string userSid, bool atSignIn, string description)
        {
            Func<string, string> x = text => SecurityElement.Escape(text ?? "") ?? "";
            int cut = (exePath ?? "").LastIndexOfAny(new[] { '\\', '/' });
            string folder = cut > 0 ? exePath.Substring(0, cut) : "";
            var xml = new StringBuilder();
            xml.AppendLine("<?xml version=\"1.0\" encoding=\"UTF-16\"?>");
            xml.AppendLine("<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">");
            xml.AppendLine("  <RegistrationInfo><Description>" + x(description) + "</Description></RegistrationInfo>");
            xml.AppendLine("  <Triggers>");
            if (atSignIn) xml.AppendLine("    <LogonTrigger><Enabled>true</Enabled><UserId>" + x(userSid) + "</UserId></LogonTrigger>");
            xml.AppendLine("  </Triggers>");
            xml.AppendLine("  <Principals><Principal id=\"Author\"><UserId>" + x(userSid) + "</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>");
            xml.AppendLine("  <Settings>");
            xml.AppendLine("    <MultipleInstancesPolicy>Parallel</MultipleInstancesPolicy>");
            xml.AppendLine("    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>");
            xml.AppendLine("    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>");
            xml.AppendLine("    <AllowHardTerminate>true</AllowHardTerminate>");
            xml.AppendLine("    <StartWhenAvailable>false</StartWhenAvailable>");
            xml.AppendLine("    <AllowStartOnDemand>true</AllowStartOnDemand>");
            xml.AppendLine("    <Enabled>true</Enabled>");
            xml.AppendLine("    <Hidden>false</Hidden>");
            xml.AppendLine("    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>");
            xml.AppendLine("    <Priority>4</Priority>");
            xml.AppendLine("  </Settings>");
            xml.AppendLine("  <Actions Context=\"Author\"><Exec><Command>" + x(exePath) + "</Command>"
                + (string.IsNullOrEmpty(arguments) ? "" : "<Arguments>" + x(arguments) + "</Arguments>")
                + "<WorkingDirectory>" + x(folder) + "</WorkingDirectory></Exec></Actions>");
            xml.AppendLine("</Task>");
            return xml.ToString();
        }

        /// <summary>Adds or replaces a task from its XML. Needs administrator rights, because the task asks for the highest ones.</summary>
        public static bool Register(string task, string xml)
        {
            string file = Path.Combine(Path.GetTempPath(), "sechud-task-" + Guid.NewGuid().ToString("N") + ".xml");
            try
            {
                File.WriteAllText(file, xml, Encoding.Unicode);
                return TaskTool("/create /tn \"" + task + "\" /xml \"" + file + "\" /f") == 0;
            }
            catch { return false; }
            finally { try { File.Delete(file); } catch { } }
        }

        /// <summary>
        /// Puts the protected copy and the tasks in place. Returns "" when everything is there, otherwise
        /// what went wrong. Run with administrator rights.
        /// </summary>
        public static string Setup(string sourceDir, string userSid, bool startAtSignIn)
        {
            try
            {
                string dir = ProtectedDir;
                Directory.CreateDirectory(dir);
                Protector(dir);
                if (!SameFolder(sourceDir, dir))
                {
                    if (!File.Exists(Path.Combine(sourceDir ?? "", Updater.ExeName))) return "SecHUD could not find its own program file.";
                    foreach (string name in Updater.ProgramFiles)
                    {
                        string from = Path.Combine(sourceDir, name);
                        if (File.Exists(from)) File.Copy(from, Path.Combine(dir, name), true);
                    }
                }
                if (!File.Exists(ProtectedExe)) return "The protected copy could not be written.";

                if (!Register(OpenTask, TaskXml(ProtectedExe, "", userSid, false, "Opens SecHUD with administrator rights. Added by SecHUD's administrator mode.")))
                    return "Windows would not add the task that opens SecHUD.";
                return SetSignIn(startAtSignIn, userSid) ? "" : "Windows would not add the task that starts SecHUD at sign-in.";
            }
            catch (UnauthorizedAccessException)
            {
                return "Windows would not let SecHUD write to Program Files.";
            }
            catch (IOException ex)
            {
                return "The protected copy is in use: " + ex.Message;
            }
            catch (Exception ex)
            {
                return ex.Message;
            }
        }

        /// <summary>Adds or removes the task that starts SecHUD, hidden in the tray, when this user signs in.</summary>
        public static bool SetSignIn(bool enabled, string userSid)
        {
            if (!enabled) return !Exists(SignInTask) || Delete(SignInTask);
            return Register(SignInTask, TaskXml(ProtectedExe, "--tray", userSid, true,
                "Starts SecHUD with administrator rights when you sign in. Added by SecHUD's administrator mode."));
        }

        /// <summary>Removes both tasks. The protected copy cannot delete itself while it runs: see RemoveCopyCommand.</summary>
        public static void RemoveTasks()
        {
            if (Exists(OpenTask)) Delete(OpenTask);
            if (Exists(SignInTask)) Delete(SignInTask);
        }

        /// <summary>Deletes the protected folder. Only ever a folder called SecHUD, and never the one this program runs from.</summary>
        public static void RemoveCopy()
        {
            try
            {
                string dir = ProtectedDir;
                if (IsProtectedCopy || !Directory.Exists(dir)) return;
                if (!string.Equals(Path.GetFileName(dir.TrimEnd('\\', '/')), "SecHUD", StringComparison.OrdinalIgnoreCase)) return;
                Directory.Delete(dir, true);
            }
            catch (Exception ex)
            {
                Store.LogError("administrator mode", ex);
            }
        }

        /// <summary>
        /// One command line that removes the tasks and the protected copy, for cmd.exe. It is used with
        /// Windows' permission prompt when administrator mode is switched off from a copy without the rights,
        /// and a few seconds after the protected copy closes.
        /// </summary>
        public static string CleanupCommand(bool waitFirst)
        {
            string dir = ProtectedDir;
            // Never anything but a folder called SecHUD: this ends in "rd /s".
            bool safe = string.Equals(Path.GetFileName(dir.TrimEnd('\\', '/')), "SecHUD", StringComparison.OrdinalIgnoreCase) && dir.IndexOf('"') < 0;
            return "/c \"" + (waitFirst ? "ping -n 4 127.0.0.1 >nul & " : "")
                + "schtasks /delete /tn \"" + OpenTask + "\" /f & schtasks /delete /tn \"" + SignInTask + "\" /f"
                + (safe ? " & rd /s /q \"" + dir + "\"" : "") + "\"";
        }

        /// <summary>
        /// True when the copy being started is newer than the protected one, so the protected one should be
        /// replaced (which takes one permission prompt) before it is used. A protected copy that has updated
        /// itself is the newer one and is left alone.
        /// </summary>
        public static bool IsStale(Version starting, Version protectedVersion, bool sameContent, DateTime startingWritten, DateTime protectedWritten)
        {
            if (starting == null || protectedVersion == null) return false;
            if (starting > protectedVersion) return true;
            if (starting < protectedVersion) return false;
            return !sameContent && startingWritten > protectedWritten;
        }

        public static bool IsStale(string startingExe)
        {
            try
            {
                string kept = ProtectedExe;
                if (!File.Exists(startingExe) || !File.Exists(kept) || SameFolder(Path.GetDirectoryName(startingExe), ProtectedDir)) return false;
                return IsStale(AssemblyName.GetAssemblyName(startingExe).Version, AssemblyName.GetAssemblyName(kept).Version,
                    Fingerprint(startingExe) == Fingerprint(kept), File.GetLastWriteTimeUtc(startingExe), File.GetLastWriteTimeUtc(kept));
            }
            catch { return false; }
        }

        private static string Fingerprint(string file)
        {
            using (SHA256 sha = SHA256.Create())
            using (FileStream stream = File.OpenRead(file))
            {
                return BitConverter.ToString(sha.ComputeHash(stream));
            }
        }

        /// <summary>Closes other SecHUD processes that run from the protected folder, so their files can be replaced.</summary>
        public static void StopProtectedCopies()
        {
            int self = Process.GetCurrentProcess().Id;
            foreach (Process process in Process.GetProcessesByName("SecHUD"))
            {
                try
                {
                    if (process.Id == self) continue;
                    string file = process.MainModule == null ? "" : process.MainModule.FileName;
                    if (!SameFolder(Path.GetDirectoryName(file), ProtectedDir)) continue;
                    process.Kill();
                    process.WaitForExit(8000);
                }
                catch { }
                finally { process.Dispose(); }
            }
        }

        /// <summary>Only administrators and Windows itself may change the folder. Everyone else may read and run what is in it.</summary>
        private static void Protect(string dir)
        {
            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(true, false); // nothing inherited from above
            security.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
            const InheritanceFlags all = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl, all, PropagationFlags.None, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl, all, PropagationFlags.None, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null), FileSystemRights.ReadAndExecute, all, PropagationFlags.None, AccessControlType.Allow));
            new DirectoryInfo(dir).SetAccessControl(security);
        }

        /// <summary>True when ordinary users have no way to change what is in the folder. Used by the build's own check.</summary>
        public static bool IsProtected(string dir)
        {
            DirectorySecurity security = new DirectoryInfo(dir).GetAccessControl();
            const FileSystemRights changing = FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles
                | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership | FileSystemRights.WriteAttributes | FileSystemRights.WriteExtendedAttributes;
            var trusted = new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid };
            foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                if (rule.AccessControlType != AccessControlType.Allow || (rule.FileSystemRights & changing) == 0) continue;
                var who = (SecurityIdentifier)rule.IdentityReference;
                if (!trusted.Any(t => who.IsWellKnown(t))) return false;
            }
            return true;
        }

        private static int RunTaskTool(string arguments)
        {
            var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "schtasks.exe"), arguments)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using (Process process = Process.Start(start))
            {
                if (process == null) return -1;
                process.OutputDataReceived += (s, e) => { };
                process.ErrorDataReceived += (s, e) => { };
                process.BeginOutputReadLine();
                process.BeginErrorReadLine();
                if (!process.WaitForExit(20000))
                {
                    try { process.Kill(); } catch { }
                    return -1;
                }
                return process.ExitCode;
            }
        }
    }
}
