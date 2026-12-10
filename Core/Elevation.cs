using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace SecHUD
{
    /// <summary>
    /// Administrator mode: an optional switch that makes SecHUD run with administrator rights. It is
    /// off unless the user turns it on.
    ///
    /// This class knows what rights the program has and how to ask Windows for more through its own
    /// permission prompt. AdminStart holds the part that lets later starts skip the prompt safely.
    /// </summary>
    public static class Elevation
    {
        /// <summary>Running with administrator rights now.</summary>
        public const string Elevated = "elevated";
        /// <summary>An administrator account running without those rights: Windows can ask for them.</summary>
        public const string Able = "able";
        /// <summary>A standard account. Asking would mean typing another person's password, and SecHUD would then run as that person.</summary>
        public const string Unable = "unable";

        /// <summary>What Relaunch returns when the user said no at Windows' prompt.</summary>
        public const string Declined = "declined";
        /// <summary>The argument a relaunched copy carries, so it never asks twice in a row.</summary>
        public const string Flag = "--elevated";

        public static Func<string> StateReader = ReadState;
        /// <summary>Starts a program with Windows' permission prompt. Returns "" when it started, Declined, or what went wrong.</summary>
        public static Func<string, string, string> Starter = StartElevated;

        public static string State()
        {
            try { return StateReader() ?? Unable; }
            catch { return Unable; }
        }

        public static bool IsElevated
        {
            get { return State() == Elevated; }
        }

        /// <summary>The Windows ID of the account SecHUD runs as, or "" where it cannot be read.</summary>
        public static string CurrentUserSid()
        {
            try
            {
                using (WindowsIdentity identity = WindowsIdentity.GetCurrent()) { return identity.User == null ? "" : identity.User.Value; }
            }
            catch { return ""; }
        }

        /// <summary>
        /// Ask for administrator rights at start only when the switch is on, the account can have them,
        /// and this copy is not already the result of asking.
        /// </summary>
        public static bool ShouldRelaunch(bool wanted, string state, bool alreadyAsked)
        {
            return wanted && state == Able && !alreadyAsked;
        }

        public static bool HasFlag(IEnumerable<string> arguments)
        {
            return (arguments ?? new string[0]).Any(a => string.Equals(a, Flag, StringComparison.OrdinalIgnoreCase));
        }

        /// <summary>The command line for the relaunched copy: the same arguments, plus the flag once.</summary>
        public static string Arguments(IEnumerable<string> arguments)
        {
            var parts = (arguments ?? new string[0])
                .Where(a => !string.IsNullOrWhiteSpace(a) && !string.Equals(a, Flag, StringComparison.OrdinalIgnoreCase))
                .Select(a => a.IndexOf(' ') >= 0 && !a.StartsWith("\"", StringComparison.Ordinal) ? "\"" + a + "\"" : a)
                .ToList();
            parts.Add(Flag);
            return string.Join(" ", parts);
        }

        /// <summary>Starts this program again with Windows' permission prompt. Returns "" when the new copy started.</summary>
        public static string Relaunch(string exePath, IEnumerable<string> arguments)
        {
            if (string.IsNullOrEmpty(exePath)) return "SecHUD could not find its own program file.";
            try { return Starter(exePath, Arguments(arguments)) ?? ""; }
            catch (Exception ex) { return ex.Message; }
        }

        /// <summary>
        /// How to open a web page, a Windows settings page or a file. A program with administrator rights
        /// hands these to the desktop instead of opening them itself, so the browser (or whatever opens
        /// the file) starts the normal way and not with administrator rights.
        /// Returns the program to start and its argument.
        /// </summary>
        public static string[] OpenCommand(string program, string argument, bool elevated)
        {
            program = program ?? "";
            argument = argument ?? "";
            if (elevated && argument.Length == 0 && IsShellTarget(program)) return new[] { "explorer.exe", "\"" + program + "\"" };
            return new[] { program, argument };
        }

        /// <summary>True for an address (https://..., ms-settings:...) or a full path to a file or folder. False for a program name.</summary>
        public static bool IsShellTarget(string target)
        {
            target = (target ?? "").Trim();
            if (target.Length < 4 || target.IndexOf('"') >= 0) return false;
            if (target.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || target.EndsWith(".cmd", StringComparison.OrdinalIgnoreCase)
                || target.EndsWith(".bat", StringComparison.OrdinalIgnoreCase)) return false;
            int colon = target.IndexOf(':');
            if (colon == 1) return char.IsLetter(target[0]) && target.Length > 3 && (target[2] == '\\' || target[2] == '/'); // C:\folder\file
            if (colon < 2) return false;
            return target.Substring(0, colon).All(c => char.IsLetterOrDigit(c) || c == '+' || c == '-' || c == '.') && char.IsLetter(target[0]);
        }

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetTokenInformation(IntPtr token, int informationClass, out int information, int length, out int returned);

        private const int TokenElevationType = 18;
        private const int ElevationTypeLimited = 3;

        private static string ReadState()
        {
            using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
            {
                if (new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)) return Elevated;
                // "Limited" is how Windows marks an administrator whose rights are held back until they say yes.
                int type, returned;
                if (GetTokenInformation(identity.Token, TokenElevationType, out type, sizeof(int), out returned) && type == ElevationTypeLimited) return Able;
                return Unable;
            }
        }

        private static string StartElevated(string exePath, string arguments)
        {
            try
            {
                var start = new ProcessStartInfo(exePath, arguments)
                {
                    UseShellExecute = true,
                    Verb = "runas",
                    WorkingDirectory = Path.GetDirectoryName(exePath) ?? ""
                };
                using (Process process = Process.Start(start)) { return ""; }
            }
            catch (Win32Exception ex)
            {
                // 1223: the user closed Windows' prompt or pressed No.
                return ex.NativeErrorCode == 1223 ? Declined : ex.Message;
            }
        }
    }
}
