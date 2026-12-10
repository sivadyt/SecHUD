using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;

namespace SecHUD
{
    /// <summary>
    /// Remembers which new listening ports have already been reported, so a port that Windows opens and
    /// closes on its own all day is reported once, not every time it comes back. A different program on
    /// the same port is a different finding and is reported again.
    /// </summary>
    public static class PortAlerts
    {
        /// <summary>After this many days a port that shows up again is news again.</summary>
        public const int RepeatDays = 30;

        private const string Stamp = "yyyy-MM-ddTHH:mm:ss";

        /// <summary>True when this port, opened by this program, was already reported in the last 30 days.</summary>
        public static bool Reported(IEnumerable<string> alerted, int port, string process, DateTime now)
        {
            foreach (string entry in alerted ?? new string[0])
            {
                int knownPort; string knownProcess; DateTime when;
                if (!Parse(entry, out knownPort, out knownProcess, out when)) continue;
                if (knownPort != port || (now - when).TotalDays >= RepeatDays) continue;
                if (SameProgram(knownProcess, process)) return true;
            }
            return false;
        }

        public static void Remember(List<string> alerted, int port, string process, DateTime now)
        {
            if (alerted == null) return;
            alerted.RemoveAll(entry =>
            {
                int knownPort; string knownProcess; DateTime when;
                return !Parse(entry, out knownPort, out knownProcess, out when) || (knownPort == port && SameProgram(knownProcess, process));
            });
            alerted.Add(port.ToString(CultureInfo.InvariantCulture) + "|" + Name(process) + "|" + now.ToString(Stamp, CultureInfo.InvariantCulture));
        }

        /// <summary>Drops what is too old to matter, and anything that cannot be read.</summary>
        public static void Tidy(List<string> alerted, DateTime now)
        {
            if (alerted == null) return;
            alerted.RemoveAll(entry =>
            {
                int port; string process; DateTime when;
                return !Parse(entry, out port, out process, out when) || (now - when).TotalDays >= RepeatDays;
            });
            // A PC cannot open more ports than this in a month. The cap only guards a damaged file.
            if (alerted.Count > 500) alerted.RemoveRange(0, alerted.Count - 500);
        }

        /// <summary>The alert line. The usual use of the port is named when SecHUD knows it, so the line explains itself.</summary>
        public static string Text(int port, string process, string programNote)
        {
            var parts = new List<string>();
            if (!string.IsNullOrWhiteSpace(process)) parts.Add(process.Trim());
            if (!string.IsNullOrWhiteSpace(programNote)) parts.Add(programNote.Trim());
            DoorInfo door = Doors.Lookup(port);
            if (door != null) parts.Add("usually " + door.Name);
            return "new listening port " + port + (parts.Count == 0 ? "" : " (" + string.Join(", ", parts) + ")");
        }

        private static string Name(string process)
        {
            return (process ?? "").Trim().Replace("|", " ");
        }

        /// <summary>Windows cannot always say which program owns a port. A blank or a bare process number matches any name.</summary>
        private static bool SameProgram(string a, string b)
        {
            a = Name(a); b = Name(b);
            if (a.Length == 0 || b.Length == 0) return true;
            if (a.StartsWith("pid ", StringComparison.OrdinalIgnoreCase) || b.StartsWith("pid ", StringComparison.OrdinalIgnoreCase)) return true;
            return string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
        }

        private static bool Parse(string entry, out int port, out string process, out DateTime when)
        {
            port = 0; process = ""; when = DateTime.MinValue;
            string[] parts = (entry ?? "").Split('|');
            if (parts.Length != 3) return false;
            process = parts[1];
            return int.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out port)
                && DateTime.TryParseExact(parts[2], Stamp, CultureInfo.InvariantCulture, DateTimeStyles.None, out when);
        }
    }
}
