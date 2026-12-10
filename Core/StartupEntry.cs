using System;
using System.IO;
using System.Reflection;
using Microsoft.Win32;

namespace SecHUD
{
    /// <summary>"Start with Windows": one value under the current user's Run key. No admin needed.</summary>
    public static class StartupEntry
    {
        private const string RunPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
        private const string ValueName = "SecHUD";

        /// <summary>The key the autorun watch will see for this entry, so it can be pre-approved.</summary>
        public static string AutorunKey
        {
            get { return "run|HKCU\\" + ValueName + "|" + Command; }
        }

        private static string Command
        {
            get { return "\"" + Assembly.GetExecutingAssembly().Location + "\" --tray"; }
        }

        /// <summary>The Run entry for a copy of SecHUD at this path.</summary>
        public static string CommandFor(string exePath)
        {
            return "\"" + exePath + "\" --tray";
        }

        public static bool IsEnabled()
        {
            if (HasRunValue()) return true;
            // In administrator mode a task at sign-in stands in for the Run entry.
            try { return File.Exists(AdminStart.ProtectedExe) && AdminStart.Exists(AdminStart.SignInTask); }
            catch { return false; }
        }

        public static bool HasRunValue()
        {
            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey(RunPath))
                {
                    return key != null && key.GetValue(ValueName) != null;
                }
            }
            catch
            {
                return false;
            }
        }

        public static void Set(bool enabled)
        {
            // The protected copy starts through its task, with its rights. A Run entry would start it without them.
            if (AdminStart.IsProtectedCopy && Elevation.IsElevated)
            {
                AdminStart.SetSignIn(enabled, Elevation.CurrentUserSid());
                SetRunValue(false, null);
                return;
            }
            SetRunValue(enabled, Command);
        }

        public static void SetRunValue(bool enabled, string command)
        {
            using (RegistryKey key = Registry.CurrentUser.CreateSubKey(RunPath))
            {
                if (key == null) return;
                if (enabled) key.SetValue(ValueName, command);
                else if (key.GetValue(ValueName) != null) key.DeleteValue(ValueName, false);
            }
        }
    }
}
