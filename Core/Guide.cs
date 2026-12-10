using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace SecHUD
{
    /// <summary>What SecHUD knows about one kind of open port, in words anyone can follow.</summary>
    public class DoorInfo
    {
        public int[] Ports { get; set; }
        public string Name { get; set; }
        /// <summary>The technical name, shown small: "RDP", "NetBIOS and SMB".</summary>
        public string Also { get; set; }
        public string What { get; set; }
        /// <summary>"leave" (normal, keep it), "optional" (off unless you use it) or "off" (turn it off).</summary>
        public string Verdict { get; set; }
        public string HowTo { get; set; }
        /// <summary>A word that identifies this service in a router forward's name, when it has one.</summary>
        public string Keyword { get; set; }
    }

    /// <summary>One open door on one device, ready to show.</summary>
    public class DoorRow
    {
        public string Name { get; set; }
        public string PortsText { get; set; }
        public string What { get; set; }
        public string Reach { get; set; }
        public bool Internet { get; set; }
        public string Verdict { get; set; }
        public string VerdictText { get; set; }
        public string HowTo { get; set; }
        public bool Known { get; set; }
        public List<int> Ports { get; set; }
    }

    /// <summary>
    /// The built-in list of common ports. Everything here is written for SecHUD: what the port is
    /// for, and whether a home user should keep it. A port that is not in the list is reported as
    /// unknown, never guessed at.
    /// </summary>
    public static class Doors
    {
        public const string Leave = "leave";
        public const string Optional = "optional";
        public const string Off = "off";

        private const string DeviceSettings = "Open the device's own settings page or app, find this feature and switch it off.";

        public static readonly DoorInfo[] Known =
        {
            new DoorInfo { Ports = new[] { 21 }, Name = "Old-style file transfer", Also = "FTP", Verdict = Off,
                What = "Lets other devices send and fetch files with no protection. Anyone on the network can read what goes over it, passwords included.",
                HowTo = "Open the device's own settings page or app, find FTP and switch it off. If you need to move files, use the device's newer sharing option." },
            new DoorInfo { Ports = new[] { 22 }, Name = "Remote command line", Also = "SSH", Verdict = Optional,
                What = "Lets someone sign in and type commands on this device. Normal on servers, NAS boxes and Linux computers.",
                HowTo = "On a NAS or router, look for SSH in its settings and switch it off. On Windows: Settings, System, Optional features, remove OpenSSH Server." },
            new DoorInfo { Ports = new[] { 23 }, Name = "Outdated remote control", Also = "Telnet", Verdict = Off,
                What = "An old way to control a device. Everything typed, passwords included, can be read by others on the network.",
                HowTo = "Open the device's own settings page, find Telnet and switch it off. If there is no switch, check for a firmware update from the maker." },
            new DoorInfo { Ports = new[] { 25 }, Name = "Mail server", Also = "SMTP", Verdict = Optional,
                What = "Accepts email from other computers. Unusual at home unless you run your own mail server.",
                HowTo = "Stop or uninstall the mail server program if you do not use it." },
            new DoorInfo { Ports = new[] { 53 }, Name = "Name lookup", Also = "DNS", Verdict = Leave,
                What = "Answers the question \"where is this website\" for other devices. Normal on routers." },
            new DoorInfo { Ports = new[] { 80 }, Name = "Web page", Also = "HTTP", Verdict = Leave,
                What = "The device shows a settings or status page in a browser. Normal on routers, printers, cameras and TVs." },
            new DoorInfo { Ports = new[] { 443 }, Name = "Secure web page", Also = "HTTPS", Verdict = Leave,
                What = "The device shows a protected settings or status page in a browser. Normal on routers, NAS boxes and cameras." },
            new DoorInfo { Ports = new[] { 135 }, Name = "Windows housekeeping", Also = "RPC", Verdict = Leave,
                What = "Windows uses this to run its own services. It is always on, and turning it off breaks things." },
            new DoorInfo { Ports = new[] { 139, 445 }, Name = "File and printer sharing", Also = "NetBIOS and SMB", Verdict = Optional,
                What = "Lets other devices in your home open shared folders and printers on this device.",
                HowTo = "On that PC: Control Panel, Network and Sharing Center, Change advanced sharing settings, then turn off file and printer sharing." },
            new DoorInfo { Ports = new[] { 515, 631, 9100 }, Name = "Printing", Also = "LPD, IPP and raw printing", Verdict = Leave,
                What = "Lets devices send print jobs. Normal on printers." },
            new DoorInfo { Ports = new[] { 554 }, Name = "Camera video stream", Also = "RTSP", Verdict = Leave,
                What = "Sends live video to apps and recorders. Normal on cameras and video doorbells.",
                HowTo = "In the camera's app or settings page, turn off remote viewing or port forwarding. Use the maker's app to watch from outside your home." },
            new DoorInfo { Ports = new[] { 1433 }, Name = "Database", Also = "Microsoft SQL Server", Verdict = Optional,
                What = "A program that stores data for other programs. Unusual on a home PC unless you build software.",
                HowTo = "Stop the SQL Server service in the Services app, or uninstall it if you do not use it." },
            new DoorInfo { Ports = new[] { 3306 }, Name = "Database", Also = "MySQL", Verdict = Optional,
                What = "A program that stores data for other programs. Unusual on a home PC unless you build software.",
                HowTo = "Stop the MySQL service in the Services app, or uninstall it if you do not use it." },
            new DoorInfo { Ports = new[] { 5432 }, Name = "Database", Also = "PostgreSQL", Verdict = Optional,
                What = "A program that stores data for other programs. Unusual on a home PC unless you build software.",
                HowTo = "Stop the PostgreSQL service in the Services app, or uninstall it if you do not use it." },
            new DoorInfo { Ports = new[] { 1883, 8883 }, Name = "Smart home messages", Also = "MQTT", Verdict = Leave,
                What = "Smart home devices and hubs use this to talk to each other." },
            new DoorInfo { Ports = new[] { 2869 }, Name = "Windows device discovery", Also = "UPnP", Verdict = Leave,
                What = "Windows opens this for a moment when it talks to the router, TVs, consoles and media players on your network, then closes it again. It comes and goes on its own." },
            new DoorInfo { Ports = new[] { 3389 }, Name = "Remote Desktop", Also = "RDP", Verdict = Optional,
                What = "Lets someone see and control this PC from another computer, using your Windows password. It is one of the first things attackers try.",
                HowTo = "On that PC: Settings, System, Remote Desktop, then switch Remote Desktop off." },
            new DoorInfo { Ports = new[] { 5000 }, Name = "Device setup service", Also = "UPnP", Verdict = Leave,
                What = "Lets devices find and set each other up. Normal on routers, NAS boxes and TVs." },
            new DoorInfo { Ports = new[] { 5357 }, Name = "Device discovery", Also = "WSD", Verdict = Leave,
                What = "Helps Windows find printers and other devices on your network." },
            new DoorInfo { Ports = new[] { 5900 }, Name = "Screen sharing", Also = "VNC", Verdict = Optional,
                What = "Lets someone see and control this device's screen from another computer.",
                HowTo = "Close or uninstall the screen sharing program (VNC) on that device, or turn off Screen Sharing in its settings." },
            new DoorInfo { Ports = new[] { 7000 }, Name = "AirPlay", Also = "AirPlay", Verdict = Leave,
                What = "Lets Apple devices send video and music to this device." },
            new DoorInfo { Ports = new[] { 8006 }, Name = "Proxmox control page", Also = "Proxmox", Verdict = Leave,
                What = "The page used to manage a Proxmox server. Normal if you run one." },
            new DoorInfo { Ports = new[] { 8008, 8009 }, Name = "Casting", Also = "Google Cast", Verdict = Leave,
                What = "Lets phones and computers send video or music to this TV or speaker." },
            new DoorInfo { Ports = new[] { 8080, 8443, 9000 }, Name = "Extra web page", Also = "alternative web ports", Verdict = Optional,
                What = "A second web page, often the control panel of a program or device. Fine if you know which one it is.",
                HowTo = "Find out which program or device feature shows this page (try opening it in a browser), then close or uninstall it if you do not use it." },
            new DoorInfo { Ports = new[] { 32400 }, Name = "Plex Media Server", Also = "Plex", Verdict = Leave, Keyword = "plex",
                What = "Streams your movies and shows to your TVs and phones.",
                HowTo = "In Plex: Settings, Remote Access, then Disable Remote Access. Plex keeps working inside your home." },
            new DoorInfo { Ports = new[] { 62078 }, Name = "iPhone sync", Also = "lockdown service", Verdict = Leave,
                What = "iPhones and iPads keep this open to sync with a computer. Normal." }
        };

        public static DoorInfo Lookup(int port)
        {
            return Known.FirstOrDefault(d => d.Ports.Contains(port));
        }

        public static string VerdictText(string verdict, bool internet)
        {
            if (internet) return verdict == Leave ? "Keep it, but home only" : "Close it to the internet";
            if (verdict == Leave) return "Leave it on";
            return verdict == Off ? "Turn it off" : "Off, unless you use it";
        }

        /// <summary>A door that the internet can reach is one step more serious than the same door at home.</summary>
        public static string Escalate(string verdict, bool internet)
        {
            if (!internet) return verdict;
            return verdict == Leave ? Optional : Off;
        }

        /// <summary>
        /// True when a router forward leads to this door. The router only lists forwards that programs
        /// asked for, and some routers hide where a forward goes, so the name is used as a second clue.
        /// </summary>
        public static bool ReachesInternet(DoorInfo door, IEnumerable<int> ports, string deviceIp, IEnumerable<ForwardInfo> forwards)
        {
            if (forwards == null) return false;
            var wanted = new HashSet<int>(ports ?? new int[0]);
            foreach (ForwardInfo f in forwards)
            {
                if (f == null) continue;
                bool sameDevice = !string.IsNullOrEmpty(deviceIp) && string.Equals(f.InternalClient, deviceIp, StringComparison.OrdinalIgnoreCase);
                if (sameDevice && wanted.Contains(f.InternalPort)) return true;
                if (door != null && !string.IsNullOrEmpty(door.Keyword)
                    && (f.Description ?? "").IndexOf(door.Keyword, StringComparison.OrdinalIgnoreCase) >= 0) return true;
            }
            return false;
        }

        /// <summary>Turns a port check of one device into rows: one per service, most worth a look first.</summary>
        public static List<DoorRow> Describe(IEnumerable<PortHit> hits, string deviceIp, RouterSnapshot router)
        {
            var rows = new List<DoorRow>();
            var seen = new HashSet<DoorInfo>();
            bool routerKnown = router != null && router.Found;
            List<ForwardInfo> forwards = routerKnown ? router.Forwards : new List<ForwardInfo>();
            List<PortHit> list = (hits ?? new List<PortHit>()).Where(h => h != null).OrderBy(h => h.Port).ToList();

            foreach (PortHit hit in list)
            {
                DoorInfo door = Lookup(hit.Port);
                if (door != null && !seen.Add(door)) continue;

                List<int> ports = door == null
                    ? new List<int> { hit.Port }
                    : list.Select(h => h.Port).Where(p => door.Ports.Contains(p)).Distinct().ToList();
                bool internet = ReachesInternet(door, ports, deviceIp, forwards);
                string verdict = Escalate(door == null ? Optional : door.Verdict, internet);
                string service = (hit.Service ?? "").Trim();

                rows.Add(new DoorRow
                {
                    Known = door != null,
                    Ports = ports,
                    Name = door != null ? door.Name : (service.Length > 0 ? service : "Port " + hit.Port),
                    PortsText = (ports.Count == 1 ? "Port " : "Ports ") + Guide.JoinWords(ports.Select(p => p.ToString()))
                        + (door != null && !string.Equals(door.Also, door.Name, StringComparison.OrdinalIgnoreCase) ? ", also called " + door.Also : ""),
                    What = door != null ? door.What : "SecHUD has no plain description for this port. Copy it and look it up before deciding.",
                    Internet = internet,
                    Reach = internet
                        ? "Reachable from the internet through your router."
                        : (routerKnown ? "SecHUD found no door on your router leading to it." : "SecHUD could not ask your router whether the internet can reach it."),
                    Verdict = verdict,
                    VerdictText = door == null && !internet ? "Check what it is" : VerdictText(door == null ? Optional : door.Verdict, internet),
                    HowTo = verdict == Leave ? "" : (door != null && !string.IsNullOrEmpty(door.HowTo) ? door.HowTo : DeviceSettings)
                });
            }

            // Most worth a look first: turn off, then anything the internet can reach, then "off unless you use it".
            Func<DoorRow, int> rank = r => r.Verdict == Off ? 0 : (r.Verdict == Optional ? (r.Internet ? 1 : 2) : 3);
            return rows.OrderBy(rank).ThenBy(r => r.Ports.Min()).ToList();
        }

        /// <summary>
        /// The doors of the PC SecHUD runs on. Windows itself gives the list, so it is complete: ports
        /// that are in the built-in list are explained, and the rest are shown with the program that
        /// opened them.
        /// </summary>
        public static List<DoorRow> DescribeOwn(IEnumerable<PortInfo> ports, string ownIp, RouterSnapshot router)
        {
            List<PortInfo> list = (ports ?? new List<PortInfo>()).Where(p => p != null).OrderBy(p => p.Port).ToList();
            List<DoorRow> rows = Describe(list.Select(p => new PortHit { Port = p.Port, Service = p.Process ?? "" }), ownIp, router);
            foreach (DoorRow row in rows.Where(r => !r.Known))
            {
                PortInfo port = list.FirstOrDefault(p => p.Port == row.Ports[0]);
                string program = port == null || string.IsNullOrWhiteSpace(port.Process) ? "" : port.Process.Trim();
                row.Name = program.Length > 0 ? program : "Port " + row.Ports[0];
                row.What = (program.Length > 0 ? "Opened by the program " + program + ". " : "") + "SecHUD has no plain description for this port.";
                row.HowTo = "Close or uninstall the program that opened it, if you do not use it.";
            }
            return rows;
        }

        public static string Summary(List<DoorRow> rows)
        {
            if (rows == null || rows.Count == 0) return "No common doors are open on this device.";
            int look = rows.Count(r => r.Verdict != Leave);
            return rows.Count + (rows.Count == 1 ? " door open" : " doors open")
                + (look == 0 ? ", all normal." : ", " + look + " worth a look.");
        }

        /// <summary>One line for a port on this PC: what it is and whether to keep it. Empty when the port is not in the list.</summary>
        public static string Plain(int port)
        {
            DoorInfo door = Lookup(port);
            if (door == null) return "";
            return door.Name + ". " + door.What + " " + VerdictText(door.Verdict, false) + ".";
        }
    }

    /// <summary>One thing on the Home screen that needs the user: what happened, why it matters, what to do.</summary>
    public class AlertCard
    {
        public AlertCard()
        {
            Keys = new List<string>();
            Place = "pc"; Level = "caution";
            Title = What = Why = Do = Detail = When = LookupQuery = Show = FilePath = "";
            Primary = Secondary = Third = PrimaryLabel = SecondaryLabel = ThirdLabel = "";
        }

        /// <summary>device, devices, port, autorun, autoruns, forward, detection, detections or check.</summary>
        public string Kind { get; set; }
        /// <summary>Where it lives on the way in: pc, router or network.</summary>
        public string Place { get; set; }
        /// <summary>"act" (red) or "caution" (yellow).</summary>
        public string Level { get; set; }
        public string Title { get; set; }
        public string What { get; set; }
        public string Why { get; set; }
        public string Do { get; set; }
        /// <summary>The technical line (a command, a path) for More details and Copy.</summary>
        public string Detail { get; set; }
        public string When { get; set; }
        /// <summary>What to search the web for. Never holds a user name, an address or a device ID.</summary>
        public string LookupQuery { get; set; }
        /// <summary>The program file behind this finding, when there is one. Scan this file and Check the file online use it.</summary>
        public string FilePath { get; set; }
        /// <summary>Which list More details opens: devices, ports, autoruns, router, events or checks.</summary>
        public string Show { get; set; }
        /// <summary>Action ids: approve, remove, close, ignore, dismiss, show, security, approve-all.</summary>
        public string Primary { get; set; }
        public string Secondary { get; set; }
        public string Third { get; set; }
        public string PrimaryLabel { get; set; }
        public string SecondaryLabel { get; set; }
        public string ThirdLabel { get; set; }
        /// <summary>The items this card stands for: MAC addresses, port numbers, autorun keys, forward keys or "ts|message".</summary>
        public List<string> Keys { get; set; }

        public string Tag
        {
            get
            {
                string where = Place == "router" ? "on your router" : (Place == "network" ? "on your network" : "on this PC");
                return (Level == "act" ? "Act now, " : "Caution, ") + where;
            }
        }
    }

    /// <summary>Everything the Home screen is built from, taken from the last scan.</summary>
    public class CardFacts
    {
        public CardFacts()
        {
            UnknownDevices = new List<DeviceRecord>();
            NewPorts = new List<PortInfo>();
            NewAutoruns = new List<AutorunItem>();
            NewForwards = new List<ForwardInfo>();
            OpenDetections = new List<EventEntry>();
            PcRows = new List<CheckRow>();
            NetRows = new List<CheckRow>();
        }

        public List<DeviceRecord> UnknownDevices { get; set; }
        public List<PortInfo> NewPorts { get; set; }
        public List<AutorunItem> NewAutoruns { get; set; }
        public List<ForwardInfo> NewForwards { get; set; }
        public List<EventEntry> OpenDetections { get; set; }
        public List<CheckRow> PcRows { get; set; }
        public List<CheckRow> NetRows { get; set; }
        public bool Elevated { get; set; }
        /// <summary>Looks up who made a device from its MAC address. Optional.</summary>
        public Func<string, string> Maker { get; set; }
    }

    /// <summary>What the first-run review is built from: the whole of the first scan, not only what is new.</summary>
    public class ReviewFacts
    {
        public List<DeviceRecord> Devices { get; set; }
        public List<PortInfo> Ports { get; set; }
        public List<AutorunItem> Autoruns { get; set; }
        public RouterSnapshot Router { get; set; }
        public List<CheckRow> PcRows { get; set; }
    }

    public class ReviewItem
    {
        public string Text { get; set; }
        /// <summary>Which list "Show me" opens.</summary>
        public string Show { get; set; }
    }

    public class ReviewSummary
    {
        public ReviewSummary()
        {
            Lines = new List<string>();
            Items = new List<ReviewItem>();
        }

        /// <summary>The totals, one sentence each.</summary>
        public List<string> Lines { get; private set; }
        /// <summary>What is worth a look before it is accepted as normal.</summary>
        public List<ReviewItem> Items { get; private set; }
    }

    public class StationInfo
    {
        public string Name { get; set; }
        public string State { get; set; }
        /// <summary>idle, ok, caution or act.</summary>
        public string Level { get; set; }
    }

    /// <summary>
    /// Turns scan results into plain language: the alert cards on Home, the four stations of the
    /// "way in" line, and the text that Copy puts on the clipboard.
    /// </summary>
    public static class Guide
    {
        /// <summary>More than this many of one kind are shown as a single card, so Home never floods.</summary>
        public const int GroupAbove = 3;

        private static readonly string[] CoveredChecks = { "LISTENING PORTS", "AUTORUNS", "DETECTIONS", "ROUTER FORWARDS" };

        public static List<AlertCard> BuildCards(CardFacts facts)
        {
            var cards = new List<AlertCard>();
            if (facts == null) return cards;

            AddAutoruns(cards, facts.NewAutoruns ?? new List<AutorunItem>());
            AddPorts(cards, facts.NewPorts ?? new List<PortInfo>());
            AddDetections(cards, facts.OpenDetections ?? new List<EventEntry>());
            AddForwards(cards, facts.NewForwards ?? new List<ForwardInfo>());
            AddDevices(cards, facts.UnknownDevices ?? new List<DeviceRecord>(), facts.Maker);
            AddChecks(cards, facts.PcRows ?? new List<CheckRow>(), "pc", facts.UnknownDevices != null && facts.UnknownDevices.Count > 0);
            AddChecks(cards, facts.NetRows ?? new List<CheckRow>(), "network", facts.UnknownDevices != null && facts.UnknownDevices.Count > 0);

            // The status must never say "all clear" while a row is flagged.
            if (cards.Count == 0 && facts.Elevated)
            {
                cards.Add(new AlertCard
                {
                    Kind = "check", Place = "pc", Level = "caution", Show = "checks",
                    Title = "Something is flagged",
                    What = "One of SecHUD's checks is flagged, but it has no plain description for it yet.",
                    Why = "A flagged check means something changed since SecHUD last saw it.",
                    Do = "Open the checks list and look for the yellow row.",
                    Primary = "show", PrimaryLabel = "Show the checks"
                });
            }

            Func<AlertCard, int> place = c => c.Place == "pc" ? 0 : (c.Place == "router" ? 1 : 2);
            return cards.OrderBy(c => c.Level == "act" ? 0 : 1).ThenBy(place).ToList();
        }

        private static void AddAutoruns(List<AlertCard> cards, List<AutorunItem> items)
        {
            items = items.Where(a => a != null).ToList();
            if (items.Count > GroupAbove)
            {
                bool anyWarn = items.Any(a => a.Note != null && a.Note.Level == "warn");
                cards.Add(new AlertCard
                {
                    Kind = "autoruns", Place = "pc", Level = anyWarn ? "act" : "caution", Show = "autoruns",
                    Title = items.Count + " new programs now start with Windows",
                    What = items.Count + " things were added to what Windows starts by itself: " + JoinWords(items.Take(3).Select(a => ShortName(a.Name)))
                        + (items.Count > 3 ? " and " + (items.Count - 3) + " more." : "."),
                    Why = "Several at once usually means you installed or updated something. It is also how unwanted programs stay on a PC.",
                    Do = "Open the list and go through them one at a time. Each one can be kept or removed, and a removed one can be put back.",
                    Primary = "show", PrimaryLabel = "Show them",
                    Keys = items.Select(a => a.Key).ToList()
                });
                return;
            }

            foreach (AutorunItem a in items)
            {
                string level = a.Note == null ? "" : (a.Note.Level ?? "");
                string noteText = a.Note == null ? "" : (a.Note.Text ?? "").Trim();
                var card = new AlertCard
                {
                    Kind = "autorun", Place = "pc", Show = "autoruns",
                    Level = level == "warn" ? "act" : "caution",
                    Title = "A new program now starts with Windows",
                    What = "\"" + ShortName(a.Name) + "\" was added to the things Windows starts by itself (" + KindWords(a.Kind) + ").",
                    Why = noteText.Length > 0
                        ? Sentence(noteText)
                        : "Programs that start by themselves keep running after every restart. That is normal for software you installed, and it is also how unwanted programs stay on a PC.",
                    Detail = string.IsNullOrEmpty(a.Command) ? (a.Name ?? "") : a.Name + ": " + a.Command,
                    LookupQuery = LookupName(a) + " startup",
                    FilePath = RealPath(a.Note == null ? "" : a.Note.Path),
                    Keys = new List<string> { a.Key }
                };
                if (level == "ok")
                {
                    card.Do = "This looks like ordinary software. If you installed or updated something, keep it.";
                    card.Primary = "approve"; card.PrimaryLabel = "It's mine, keep it";
                    card.Secondary = "remove"; card.SecondaryLabel = "Remove it";
                }
                else if (level == "warn")
                {
                    card.Do = "If you did not just install something, remove it. You can put it back later.";
                    card.Primary = "remove"; card.PrimaryLabel = "Remove it";
                    card.Secondary = "approve"; card.SecondaryLabel = "It's mine, keep it";
                }
                else
                {
                    card.Do = "If you just installed something, keep it. If you have no idea what this is, look it up first. Removing it is safe: you can put it back later.";
                    card.Primary = "approve"; card.PrimaryLabel = "It's mine, keep it";
                    card.Secondary = "remove"; card.SecondaryLabel = "Remove it";
                }
                cards.Add(card);
            }
        }

        private static void AddPorts(List<AlertCard> cards, List<PortInfo> ports)
        {
            var groups = ports.Where(p => p != null)
                .GroupBy(p => string.IsNullOrEmpty(p.Path) ? "name:" + (p.Process ?? "") : p.Path, StringComparer.OrdinalIgnoreCase);
            foreach (var group in groups)
            {
                PortInfo first = group.First();
                List<int> numbers = group.Select(p => p.Port).Distinct().OrderBy(n => n).ToList();
                string program = string.IsNullOrWhiteSpace(first.Process) ? "A program" : first.Process.Trim();
                bool warn = group.Any(p => p.Note != null && p.Note.Level == "warn");
                string noteText = group.Select(p => p.Note == null ? "" : (p.Note.Text ?? "").Trim()).FirstOrDefault(t => t.Length > 0) ?? "";
                DoorInfo door = numbers.Count == 1 ? Doors.Lookup(numbers[0]) : null;
                bool canIgnore = !string.IsNullOrEmpty(first.Path);

                cards.Add(new AlertCard
                {
                    Kind = "port", Place = "pc", Level = warn ? "act" : "caution", Show = "ports",
                    Title = program + " opened a new door on this PC",
                    What = program + " started listening on " + (numbers.Count == 1 ? "port " : "ports ") + JoinWords(numbers.Take(6).Select(n => n.ToString()))
                        + (numbers.Count > 6 ? " and " + (numbers.Count - 6) + " more" : "") + "."
                        + (door == null ? "" : " That port is normally " + door.Name + "."),
                    Why = "A listening port lets other devices connect to this program." + (noteText.Length > 0 ? " " + Sentence(noteText) : ""),
                    Do = "If you installed or started this program yourself, approve it."
                        + (canIgnore ? " If it opens different ports every time, ignore the program so it stops asking." : "")
                        + " If you do not know it, look it up.",
                    Detail = first.Path ?? "",
                    FilePath = RealPath(first.Path),
                    LookupQuery = FileName(string.IsNullOrEmpty(first.Path) ? program : first.Path) + " port " + numbers[0],
                    Primary = "approve", PrimaryLabel = "It's mine, approve",
                    Secondary = canIgnore ? "ignore" : "", SecondaryLabel = canIgnore ? "Always ignore this program" : "",
                    Keys = numbers.Select(n => n.ToString()).ToList()
                });
            }
        }

        private static void AddForwards(List<AlertCard> cards, List<ForwardInfo> forwards)
        {
            var groups = forwards.Where(f => f != null)
                .GroupBy(f => string.IsNullOrWhiteSpace(f.Description) ? "key:" + f.Key : f.Description.Trim(), StringComparer.OrdinalIgnoreCase);
            foreach (var group in groups)
            {
                ForwardInfo first = group.First();
                bool named = !string.IsNullOrWhiteSpace(first.Description);
                string name = named ? first.Description.Trim() : "A program";
                List<ForwardInfo> list = group.OrderBy(f => f.ExternalPort).ToList();
                int count = list.Count;
                string portsText = JoinWords(list.Take(8).Select(f => f.ExternalPort.ToString())) + (count > 8 ? " and " + (count - 8) + " more" : "");

                cards.Add(new AlertCard
                {
                    Kind = "forward", Place = "router", Level = "caution", Show = "router",
                    Title = name + (count == 1 ? " opened a port on your router" : " has opened " + count + " ports on your router"),
                    What = (count == 1 ? "Port " + portsText + " on your router now leads" : "Ports " + portsText + " on your router now lead")
                        + " from the internet to a device in your home.",
                    Why = "Each open port is a door from the internet into your home network.",
                    Do = (named ? "If you use " + name + " from outside your home, keep " : "If you know which program asked for this, keep ")
                        + (count == 1 ? "it" : "them") + ". Otherwise close " + (count == 1 ? "it" : "them")
                        + ". If the program keeps asking for new ones, switch the feature off in the program itself.",
                    Detail = string.Join(", ", list.Select(f => f.Protocol + " " + f.ExternalPort)),
                    LookupQuery = named ? name + " port forwarding" : "",
                    Primary = "close", PrimaryLabel = count == 1 ? "Close it" : "Close all " + count,
                    Secondary = named ? "ignore" : "", SecondaryLabel = named ? "Ignore " + Shorten(name, 22) : "",
                    Third = "approve", ThirdLabel = count == 1 ? "Keep it, approve" : "Keep them, approve",
                    Keys = list.Select(f => f.Key).ToList()
                });
            }
        }

        private static void AddDevices(List<AlertCard> cards, List<DeviceRecord> devices, Func<string, string> maker)
        {
            devices = devices.Where(d => d != null).ToList();
            if (devices.Count > GroupAbove)
            {
                cards.Add(new AlertCard
                {
                    Kind = "devices", Place = "network", Level = "caution", Show = "devices",
                    Title = devices.Count + " new devices joined your network",
                    What = devices.Count + " devices that SecHUD has not seen before are connected.",
                    Why = "Guests, new gadgets or a router reset are the usual reasons. If none of those fit, someone may be using your Wi-Fi.",
                    Do = "Open the device list and approve the ones you recognise. If some stay unexplained, change your Wi-Fi password.",
                    Primary = "show", PrimaryLabel = "Show them",
                    Keys = devices.Select(d => d.Mac).ToList()
                });
                return;
            }

            foreach (DeviceRecord d in devices)
            {
                string made = maker == null ? "" : (maker(d.Mac) ?? "").Trim();
                string name = string.IsNullOrWhiteSpace(d.Name) ? "A device" : "\"" + d.Name.Trim() + "\"";
                string what;
                if (made.Length == 0) what = name + " from a maker SecHUD does not know is connected.";
                else if (made.IndexOf("private", StringComparison.OrdinalIgnoreCase) >= 0)
                    what = name + " is connected. It uses a made-up hardware address, which phones, tablets and laptops do for privacy.";
                else what = name + " made by " + TitleCase(made) + " is connected.";

                cards.Add(new AlertCard
                {
                    Kind = "device", Place = "network", Level = "caution", Show = "devices",
                    Title = "A new device joined your network",
                    What = what,
                    Why = "A new phone, TV, console or a guest is the usual reason. If nobody added anything, someone may be using your Wi-Fi.",
                    Do = "Check your own devices first. If it is yours, approve it. If you cannot explain it, change your Wi-Fi password.",
                    Detail = "Address " + (d.Ip ?? "") + ", device ID " + (d.Mac ?? ""),
                    When = d.FirstSeen ?? "",
                    Primary = "approve", PrimaryLabel = "It's mine, approve",
                    Secondary = "show", SecondaryLabel = "Show it in the list",
                    Keys = new List<string> { d.Mac }
                });
            }
        }

        private static void AddDetections(List<AlertCard> cards, List<EventEntry> detections)
        {
            detections = detections.Where(e => e != null).ToList();
            if (detections.Count > GroupAbove)
            {
                cards.Add(new AlertCard
                {
                    Kind = "detections", Place = "pc", Show = "events",
                    Level = detections.Any(e => e.Severity == "high") ? "act" : "caution",
                    Title = detections.Count + " detections need a look",
                    What = "Windows reported " + detections.Count + " things that match SecHUD's detection rules. The newest: " + Sentence(detections[detections.Count - 1].Msg),
                    Why = "The rules catch things like password guessing, new accounts and cleared logs.",
                    Do = "Open the timeline and go through them. Dismiss the ones you did yourself.",
                    Primary = "show", PrimaryLabel = "Show them",
                    Keys = detections.Select(DetectionKey).ToList()
                });
                return;
            }

            foreach (EventEntry e in detections)
            {
                AlertCard special = DefenderCard(e);
                if (special != null) { cards.Add(special); continue; }
                cards.Add(new AlertCard
                {
                    Kind = "detection", Place = "pc", Show = "events",
                    Level = e.Severity == "high" ? "act" : "caution",
                    Title = "Windows reported something that needs a look",
                    What = Sentence(e.Msg),
                    Why = "It matched one of SecHUD's detection rules" + (string.IsNullOrEmpty(e.Technique) ? "" : " (ATT&CK " + e.Technique + ")")
                        + ". The rules catch things like password guessing, new accounts and cleared logs.",
                    Do = "If you did this yourself, dismiss it. If not, copy this alert and ask someone you trust.",
                    When = e.Ts ?? "",
                    LookupQuery = string.IsNullOrEmpty(e.Technique) ? "" : "MITRE ATT&CK " + e.Technique,
                    Primary = "dismiss", PrimaryLabel = "I've looked, dismiss",
                    Keys = new List<string> { DetectionKey(e) }
                });
            }
        }

        private const string DefenderFound = "Defender detected malware:";
        private const string DefenderOff = "Defender real-time protection was disabled";

        /// <summary>Defender's own reports get their own words: what it found, and how to check it was dealt with.</summary>
        private static AlertCard DefenderCard(EventEntry e)
        {
            string message = (e.Msg ?? "").Trim();
            if (message.StartsWith(DefenderFound, StringComparison.OrdinalIgnoreCase))
            {
                string threat = message.Substring(DefenderFound.Length).Trim();
                return new AlertCard
                {
                    Kind = "detection", Place = "pc", Level = "act", Show = "events", When = e.Ts ?? "",
                    Title = "Windows Defender found a threat",
                    What = threat.Length > 0 ? "Defender detected " + threat + " on this PC." : "Defender detected a threat on this PC.",
                    Why = "Defender normally blocks or quarantines what it finds straight away. It is still worth a minute to make sure it did.",
                    Do = "Open Windows Security, then Protection history. The item should say Quarantined or Removed. If it says action needed, choose Remove.",
                    LookupQuery = threat,
                    Primary = "security", PrimaryLabel = "Open Windows Security",
                    Secondary = "dismiss", SecondaryLabel = "I've checked, dismiss",
                    Keys = new List<string> { DetectionKey(e) }
                };
            }
            if (message.StartsWith(DefenderOff, StringComparison.OrdinalIgnoreCase))
            {
                return new AlertCard
                {
                    Kind = "detection", Place = "pc", Level = "act", Show = "events", When = e.Ts ?? "",
                    Title = "Defender's live protection was turned off",
                    What = "Real-time protection, the part of Defender that checks files as they are opened, was switched off.",
                    Why = "Installing another antivirus does this on purpose. So does malware, as its first step.",
                    Do = "If you did not just install another antivirus or switch it off yourself, open Windows Security and turn real-time protection back on.",
                    LookupQuery = "",
                    Primary = "security", PrimaryLabel = "Open Windows Security",
                    Secondary = "dismiss", SecondaryLabel = "I did this, dismiss",
                    Keys = new List<string> { DetectionKey(e) }
                };
            }
            return null;
        }

        public static string DetectionKey(EventEntry e)
        {
            return (e.Ts ?? "") + "|" + (e.Msg ?? "");
        }

        private static void AddChecks(List<AlertCard> cards, List<CheckRow> rows, string place, bool unknownDevices)
        {
            foreach (CheckRow row in rows)
            {
                if (row == null || !row.IsAlert) continue;
                string label = (row.Label ?? "").ToUpperInvariant();
                string value = row.Value ?? "";
                if (CoveredChecks.Contains(label)) continue;

                var card = new AlertCard { Kind = "check", Place = place, Level = "caution", Show = "checks", Primary = "show", PrimaryLabel = "Show the checks" };
                card.Keys.Add(label);

                if (label == "LAN DEVICES")
                {
                    // Unknown devices have their own cards. This one is for a watched device that stopped answering.
                    if (value.IndexOf("down", StringComparison.OrdinalIgnoreCase) < 0) continue;
                    card.Place = "network"; card.Show = "devices";
                    card.Title = "A device you are watching went offline";
                    card.What = "A device you asked SecHUD to watch has stopped answering.";
                    card.Why = "For something that should always be on, such as a camera or a NAS, that means it lost power, lost its connection or was unplugged.";
                    card.Do = "Check that it is plugged in and connected. The alert clears by itself when it comes back.";
                    card.PrimaryLabel = "Show the devices";
                }
                else if (label == "ANTIVIRUS")
                {
                    card.Level = "act";
                    card.Title = "No antivirus is protecting this PC";
                    card.What = "Windows reports that real-time protection is off or out of date (" + value + ").";
                    card.Why = "Without it, a bad download can run unchecked. Malware often switches it off first.";
                    card.Do = "Open Windows Security and turn real-time protection back on. If it will not stay on, ask someone you trust to look at this PC.";
                    card.Primary = "security"; card.PrimaryLabel = "Open Windows Security";
                    card.Secondary = "show"; card.SecondaryLabel = "Show the checks";
                }
                else if (label == "FIREWALL")
                {
                    card.Level = "act";
                    card.Title = "The Windows firewall is partly off";
                    card.What = "Windows reports " + value + " switched on.";
                    card.Why = "The firewall stops other devices from reaching programs on this PC. With it off, every open port is exposed.";
                    card.Do = "Open Windows Security, go to Firewall and network protection, and turn every profile on.";
                    card.Primary = "security"; card.PrimaryLabel = "Open Windows Security";
                    card.Secondary = "show"; card.SecondaryLabel = "Show the checks";
                }
                else if (label.StartsWith("FAILED LOGINS", StringComparison.Ordinal))
                {
                    card.Title = "Someone keeps getting the password wrong";
                    card.What = "There were " + value + " failed sign-in attempts on this PC in the last 24 hours.";
                    card.Why = "A few are ordinary typos. Many can mean someone, or a program, is guessing your password.";
                    card.Do = "If it was not you, change your Windows password. If you do not use Remote Desktop, turn it off. The alert clears when the attempts stop.";
                }
                else if (label == "GATEWAY")
                {
                    card.Level = "act"; card.Place = "router";
                    card.Title = "Your router looks like a different device";
                    card.What = "The hardware address of your router changed since SecHUD last saw it.";
                    card.Why = "That is expected after you replace or reset the router. If you did not, another device may be pretending to be the router to read your traffic.";
                    card.Do = "If you changed your router, approve the change. If not, restart the router and check the device list for anything you do not recognise.";
                    card.Primary = "approve-all"; card.PrimaryLabel = "I changed it, approve";
                    card.Secondary = "show"; card.SecondaryLabel = "Show the checks";
                }
                else if (label == "DNS SERVERS")
                {
                    card.Level = "act";
                    card.Title = "This PC's DNS setting changed";
                    card.What = "The servers this PC asks \"where is this website\" are different from before.";
                    card.Why = "Whoever runs those servers can send you to fake versions of real websites. A new router, a VPN or a setting you changed also causes this.";
                    card.Do = "If you changed your router, VPN or DNS on purpose, approve the change. If not, restart the router and run a virus scan.";
                    card.Primary = "approve-all"; card.PrimaryLabel = "I changed it, approve";
                    card.Secondary = "show"; card.SecondaryLabel = "Show the checks";
                }
                else if (label.StartsWith("WI-FI", StringComparison.Ordinal))
                {
                    card.Level = "act";
                    card.Title = "A new access point is using your Wi-Fi name";
                    card.What = "SecHUD can see an access point with your Wi-Fi name that it has not seen before.";
                    card.Why = "A new extender or mesh point looks like this. So does a copycat set up nearby to make your devices connect to it.";
                    card.Do = "If you added an extender or mesh point, approve it. If not, do not type passwords on Wi-Fi until it is gone, and see whether it is still there tomorrow.";
                    card.Primary = "approve-all"; card.PrimaryLabel = "It's mine, approve";
                    card.Secondary = "show"; card.SecondaryLabel = "Show the checks";
                }
                else if (place == "network")
                {
                    card.Title = TitleCase(label) + " is not answering";
                    card.What = "The check for " + TitleCase(label) + " reports: " + value + ".";
                    card.Why = "You asked SecHUD to keep an eye on this one.";
                    card.Do = "Check that it is switched on and connected. The alert clears by itself when it answers again.";
                }
                else
                {
                    card.Title = TitleCase(label) + " needs a look";
                    card.What = "The check reports: " + value + ".";
                    card.Why = "This is one of the things SecHUD watches on this PC.";
                    card.Do = "Open the checks list for the details.";
                }
                cards.Add(card);
            }
        }

        // ---- the headline and the way-in line ----

        public static string Headline(int cards, bool scanned)
        {
            if (!scanned) return "Running the first scan.";
            if (cards == 0) return "All clear.";
            return cards == 1 ? "One thing needs you." : NumberWord(cards) + " things need you.";
        }

        public static string Subline(List<AlertCard> cards, bool scanned, string lastScan)
        {
            if (!scanned) return "This takes a minute or two. Whatever it finds first becomes your normal.";
            string tail = string.IsNullOrEmpty(lastScan) ? "" : " Last full scan at " + lastScan + ".";
            if (cards == null || cards.Count == 0) return "Nothing new on this PC, your network or your router." + tail;
            AlertCard first = cards[0];
            string where = first.Place == "router" ? "on your router" : (first.Place == "network" ? "on your network" : "on this PC");
            return (cards.Count == 1 ? "It is " + where + "." : "Start with the one " + where + ".") + " Everything else is clear." + tail;
        }

        /// <summary>The four stops on the way in, left to right: internet, router, network, this PC.</summary>
        public static List<StationInfo> Stations(List<AlertCard> cards, bool scanned, int devices, int guests,
            bool routerWatched, bool routerFound, int forwards)
        {
            cards = cards ?? new List<AlertCard>();
            Func<string, string> level = place =>
            {
                List<AlertCard> here = cards.Where(c => c.Place == place).ToList();
                if (here.Any(c => c.Level == "act")) return "act";
                return here.Count > 0 ? "caution" : (scanned ? "ok" : "idle");
            };
            Func<string, string, string> state = (place, calm) =>
            {
                int count = cards.Count(c => c.Place == place);
                if (!scanned) return "Waiting for the first scan";
                return count == 0 ? calm : calm + ". " + (count == 1 ? "1 thing needs you" : count + " things need you");
            };

            string routerCalm = !routerWatched ? "Not checked, turned off in Settings"
                : (!routerFound ? "Did not answer when asked about open ports"
                : (forwards == 0 ? "No ports open to the internet" : forwards + (forwards == 1 ? " port" : " ports") + " open to the internet"));
            string networkCalm = devices + (devices == 1 ? " device" : " devices") + (guests > 0 ? ", " + guests + (guests == 1 ? " guest" : " guests") : "");

            return new List<StationInfo>
            {
                new StationInfo { Name = "Internet", State = "Everything outside your home", Level = "idle" },
                new StationInfo { Name = "Router", State = state("router", routerCalm), Level = level("router") },
                new StationInfo { Name = "Your network", State = state("network", networkCalm), Level = level("network") },
                new StationInfo { Name = "This PC", State = state("pc", "Watched"), Level = level("pc") }
            };
        }

        // ---- copy and look up ----

        /// <summary>
        /// The text Copy puts on the clipboard: readable by anyone, and safe to paste in public.
        /// The user name, the PC name, network addresses and device IDs are taken out.
        /// </summary>
        public static string CopyText(AlertCard card, string userName, string machineName)
        {
            if (card == null) return "";
            var text = new StringBuilder();
            text.AppendLine("SecHUD alert: " + card.Title);
            text.AppendLine();
            text.AppendLine("What happened: " + card.What);
            text.AppendLine("Why it matters: " + card.Why);
            text.AppendLine("What SecHUD suggests: " + card.Do);
            if (!string.IsNullOrWhiteSpace(card.Detail)) text.AppendLine("Details: " + card.Detail);
            text.AppendLine();
            text.Append("Is this something to worry about, and what should I do?");
            return Scrub(text.ToString(), userName, machineName);
        }

        private static readonly Regex Ipv4 = new Regex(@"\b(?:\d{1,3}\.){3}\d{1,3}\b", RegexOptions.Compiled);
        private static readonly Regex Mac = new Regex(@"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b", RegexOptions.Compiled);

        public static string Scrub(string text, string userName, string machineName)
        {
            if (string.IsNullOrEmpty(text)) return "";
            text = Mac.Replace(text, "(device ID hidden)");
            text = Ipv4.Replace(text, "(address hidden)");
            text = ReplaceWord(text, userName, "(you)");
            text = ReplaceWord(text, machineName, "(this PC)");
            return text;
        }

        private static string ReplaceWord(string text, string word, string with)
        {
            word = (word ?? "").Trim();
            if (word.Length < 3) return text; // too short to replace safely
            return Regex.Replace(text, @"(?<![A-Za-z0-9])" + Regex.Escape(word) + @"(?![A-Za-z0-9])", with, RegexOptions.IgnoreCase);
        }

        /// <summary>The web search for Look it up. Only ever built from a program or feature name.</summary>
        public static string LookupUrl(string query)
        {
            query = (query ?? "").Trim();
            if (query.Length == 0) return "";
            return "https://www.google.com/search?q=" + Uri.EscapeDataString(query);
        }

        /// <summary>
        /// VirusTotal's page for a file, found by the file's SHA-256 fingerprint. Opening it sends the
        /// fingerprint only. The file itself never leaves the PC.
        /// </summary>
        public static string VirusTotalUrl(string sha256)
        {
            sha256 = (sha256 ?? "").Trim().ToLowerInvariant();
            if (sha256.Length != 64 || !sha256.All(c => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return "";
            return "https://www.virustotal.com/gui/file/" + sha256;
        }

        /// <summary>A full path on a drive or a share, or "" for anything else (a bare name, a registry key).</summary>
        private static string RealPath(string path)
        {
            path = (path ?? "").Trim().Trim('"');
            bool drive = path.Length > 3 && char.IsLetter(path[0]) && path[1] == ':' && (path[2] == '\\' || path[2] == '/');
            return drive || path.StartsWith("\\\\", StringComparison.Ordinal) ? path : "";
        }

        // ---- the first-run review: what the first scan found, before it is accepted as normal ----

        /// <summary>How many of one kind are listed by name in the review before the rest are summed up.</summary>
        public const int ReviewNamed = 6;

        public static ReviewSummary Review(ReviewFacts facts)
        {
            var summary = new ReviewSummary();
            if (facts == null) return summary;
            List<DeviceRecord> devices = (facts.Devices ?? new List<DeviceRecord>()).Where(d => d != null).ToList();
            List<PortInfo> ports = (facts.Ports ?? new List<PortInfo>()).Where(p => p != null).ToList();
            List<AutorunItem> autoruns = (facts.Autoruns ?? new List<AutorunItem>()).Where(a => a != null).ToList();
            RouterSnapshot router = facts.Router;

            int unnamed = devices.Count(d => string.IsNullOrWhiteSpace(d.Name));
            summary.Lines.Add(Count(devices.Count, "device", "devices") + " on your network" + (unnamed > 0 ? ", " + unnamed + " without a name." : "."));
            summary.Lines.Add(Count(autoruns.Count, "program or service starts", "programs and services start") + " with Windows by " + (autoruns.Count == 1 ? "itself." : "themselves."));
            summary.Lines.Add(Count(ports.Count, "port is", "ports are") + " open on this PC.");
            if (router == null || !router.Found) summary.Lines.Add("The router did not answer, so SecHUD does not know which ports it has open.");
            else summary.Lines.Add(Count(router.Forwards.Count, "port on your router is", "ports on your router are") + " open from the internet.");

            // Startup items that Windows cannot vouch for.
            List<AutorunItem> doubtful = autoruns.Where(a => a.Note != null && a.Note.Level == TrustNote.Warn).ToList();
            foreach (AutorunItem a in doubtful.Take(ReviewNamed))
                summary.Items.Add(new ReviewItem { Show = "autoruns", Text = "\"" + ShortName(a.Name) + "\" starts with Windows. " + Sentence((a.Note.Text ?? "").Trim()) });
            if (doubtful.Count > ReviewNamed)
                summary.Items.Add(new ReviewItem { Show = "autoruns", Text = "And " + (doubtful.Count - ReviewNamed) + " more startup items that are worth a look." });

            // Doors on this PC that a home user would normally keep shut.
            var seen = new HashSet<DoorInfo>();
            foreach (PortInfo p in ports.OrderBy(p => p.Port))
            {
                DoorInfo door = Doors.Lookup(p.Port);
                if (door == null || door.Verdict == Doors.Leave || !seen.Add(door)) continue;
                summary.Items.Add(new ReviewItem { Show = "ports", Text = door.Name + " is on, on this PC (port " + p.Port + "). " + Doors.VerdictText(door.Verdict, false) + "." });
            }

            // Every door from the internet is worth knowing about.
            if (router != null && router.Found)
            {
                var groups = router.Forwards.Where(f => f != null)
                    .GroupBy(f => string.IsNullOrWhiteSpace(f.Description) ? "A program" : f.Description.Trim(), StringComparer.OrdinalIgnoreCase).ToList();
                foreach (var group in groups.Take(ReviewNamed))
                {
                    List<int> numbers = group.Select(f => f.ExternalPort).Distinct().OrderBy(n => n).ToList();
                    summary.Items.Add(new ReviewItem
                    {
                        Show = "router",
                        Text = group.Key + (numbers.Count == 1 ? " has port " + numbers[0] : " has " + numbers.Count + " ports") + " open from the internet. Keep "
                            + (numbers.Count == 1 ? "it" : "them") + " only if you use it away from home."
                    });
                }
                if (groups.Count > ReviewNamed)
                    summary.Items.Add(new ReviewItem { Show = "router", Text = "And " + (groups.Count - ReviewNamed) + " more programs with ports open from the internet." });
            }

            foreach (CheckRow row in (facts.PcRows ?? new List<CheckRow>()).Where(r => r != null && r.IsAlert))
            {
                string label = (row.Label ?? "").ToUpperInvariant();
                if (label == "ANTIVIRUS") summary.Items.Add(new ReviewItem { Show = "checks", Text = "No antivirus is protecting this PC (" + row.Value + "). Turn it on in Windows Security first." });
                else if (label == "FIREWALL") summary.Items.Add(new ReviewItem { Show = "checks", Text = "The Windows firewall is partly off (" + row.Value + "). Turn it on in Windows Security first." });
            }
            return summary;
        }

        private static string Count(int n, string one, string many)
        {
            return n + " " + (n == 1 ? one : many);
        }

        // ---- words explained ----

        /// <summary>The words a placard can use that not everyone knows, each with one plain sentence.</summary>
        public static readonly KeyValuePair<string, string>[] Glossary =
        {
            new KeyValuePair<string, string>("port", "A numbered door on a computer. A program opens one so other devices can talk to it."),
            new KeyValuePair<string, string>("router", "The box from your internet provider, or one you bought, that connects your home to the internet and hands out Wi-Fi."),
            new KeyValuePair<string, string>("listening", "Waiting for other devices to connect. A program that is listening on a port has that door open."),
            new KeyValuePair<string, string>("signed", "Stamped by its maker with a digital signature that Windows can check. Unsigned does not mean bad, but nobody is vouching for it."),
            new KeyValuePair<string, string>("temp folder", "A scratch folder for short-lived files. Programs installed on purpose do not normally live there."),
            new KeyValuePair<string, string>("registry", "The settings database inside Windows. One part of it lists what starts with Windows."),
            new KeyValuePair<string, string>("service", "A program Windows runs in the background, with no window, often from the moment the PC starts."),
            new KeyValuePair<string, string>("scheduled task", "Something Windows runs by itself at a set time or when you sign in."),
            new KeyValuePair<string, string>("hardware address", "A device's built-in ID on the network, also called a MAC address. SecHUD uses it to tell devices apart."),
            new KeyValuePair<string, string>("firewall", "The part of Windows that decides which outside connections may reach programs on this PC."),
            new KeyValuePair<string, string>("DNS", "The phone book of the internet: it turns a website's name into the address your PC connects to."),
            new KeyValuePair<string, string>("access point", "A device that sends out Wi-Fi. Your router is one, and so is a mesh point or extender."),
            new KeyValuePair<string, string>("Remote Desktop", "A Windows feature that lets someone use this PC from another computer."),
            new KeyValuePair<string, string>("ATT&CK", "A public catalogue of the techniques attackers use. The code after it names the technique this matched."),
            new KeyValuePair<string, string>("quarantine", "Where an antivirus locks a bad file away so it cannot run. It is not deleted, but it is harmless there.")
        };

        /// <summary>The glossary words that appear in a text, in glossary order, each with its meaning.</summary>
        public static List<KeyValuePair<string, string>> WordsIn(string text)
        {
            text = text ?? "";
            return Glossary.Where(entry => Regex.IsMatch(text, @"(?<![A-Za-z])" + Regex.Escape(entry.Key) + @"(?:s|ed)?(?![A-Za-z])", RegexOptions.IgnoreCase)).ToList();
        }

        public static string CardText(AlertCard card)
        {
            return card == null ? "" : string.Join(" ", new[] { card.Title, card.What, card.Why, card.Do });
        }

        /// <summary>What "What do these words mean?" shows for a placard. Empty when it uses none of them.</summary>
        public static string ExplainWords(AlertCard card)
        {
            List<KeyValuePair<string, string>> words = WordsIn(CardText(card));
            return string.Join("\n\n", words.Select(w => char.ToUpperInvariant(w.Key[0]) + w.Key.Substring(1) + ": " + w.Value));
        }

        // ---- the helper report ----

        /// <summary>
        /// A short account of how this PC stands, to paste to whoever helps with it. Like Copy this
        /// alert, it leaves out the user name, the PC name, network addresses and device IDs.
        /// </summary>
        public static string HelperReport(string version, List<AlertCard> cards, IEnumerable<CheckRow> pcRows, IEnumerable<CheckRow> netRows,
            string virusStatus, string lastScan, string userName, string machineName)
        {
            cards = cards ?? new List<AlertCard>();
            var text = new StringBuilder();
            text.AppendLine("SecHUD " + version + " report" + (string.IsNullOrEmpty(lastScan) ? "" : ", last full scan at " + lastScan));
            text.AppendLine();
            text.AppendLine(cards.Count == 0 ? "Nothing is flagged right now." : Headline(cards.Count, true));
            foreach (AlertCard card in cards)
            {
                text.AppendLine();
                text.AppendLine("* " + card.Title + " (" + card.Tag + ")");
                text.AppendLine("  " + card.What);
                if (!string.IsNullOrWhiteSpace(card.Detail)) text.AppendLine("  Details: " + card.Detail);
            }
            text.AppendLine();
            text.AppendLine("Checks on this PC:");
            foreach (CheckRow row in (pcRows ?? new CheckRow[0]).Where(r => r != null))
                text.AppendLine("  " + row.Label + ": " + row.Value + (row.IsAlert ? "  <-- flagged" : ""));
            text.AppendLine("Checks on the network:");
            foreach (CheckRow row in (netRows ?? new CheckRow[0]).Where(r => r != null))
                text.AppendLine("  " + row.Label + ": " + row.Value + (row.IsAlert ? "  <-- flagged" : ""));
            if (!string.IsNullOrWhiteSpace(virusStatus))
            {
                text.AppendLine();
                text.AppendLine("Virus scan: " + virusStatus);
            }
            return Scrub(text.ToString().TrimEnd(), userName, machineName);
        }

        // ---- words ----

        public static string JoinWords(IEnumerable<string> items)
        {
            List<string> list = (items ?? new string[0]).Where(i => !string.IsNullOrEmpty(i)).ToList();
            if (list.Count == 0) return "";
            if (list.Count == 1) return list[0];
            return string.Join(", ", list.Take(list.Count - 1)) + " and " + list[list.Count - 1];
        }

        /// <summary>First letter up, and a full stop at the end.</summary>
        public static string Sentence(string text)
        {
            text = (text ?? "").Trim();
            if (text.Length == 0) return "";
            text = char.ToUpperInvariant(text[0]) + text.Substring(1);
            char last = text[text.Length - 1];
            return last == '.' || last == '!' || last == '?' ? text : text + ".";
        }

        public static string TitleCase(string text)
        {
            text = (text ?? "").Trim();
            if (text.Length == 0) return "";
            if (text.Any(char.IsLower)) return text; // already mixed case: leave names as they are
            string lower = text.ToLowerInvariant();
            return char.ToUpperInvariant(lower[0]) + lower.Substring(1);
        }

        public static string Shorten(string text, int max)
        {
            text = (text ?? "").Trim();
            return text.Length <= max ? text : text.Substring(0, max - 3).TrimEnd() + "...";
        }

        private static string NumberWord(int n)
        {
            string[] words = { "Zero", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine", "Ten" };
            return n >= 0 && n < words.Length ? words[n] : n.ToString();
        }

        private static string KindWords(string kind)
        {
            switch ((kind ?? "").ToLowerInvariant())
            {
                case "run": return "a startup entry in the registry";
                case "startup": return "a shortcut in the Startup folder";
                case "service": return "a Windows service";
                case "task": return "a scheduled task";
                default: return string.IsNullOrEmpty(kind) ? "a startup item" : kind;
            }
        }

        /// <summary>"HKCU\...\Run\Updater" and "\Vendor\Task name" become "Updater" and "Task name".</summary>
        private static string ShortName(string name)
        {
            name = (name ?? "").Trim();
            int cut = name.LastIndexOf('\\');
            string tail = cut >= 0 && cut < name.Length - 1 ? name.Substring(cut + 1) : name;
            return Shorten(tail.Length > 0 ? tail : name, 60);
        }

        public static string FileName(string path)
        {
            path = (path ?? "").Trim().Trim('"');
            int cut = Math.Max(path.LastIndexOf('\\'), path.LastIndexOf('/'));
            return cut >= 0 && cut < path.Length - 1 ? path.Substring(cut + 1) : path;
        }

        /// <summary>The program file behind a startup item when it is known, otherwise the item's own short name.</summary>
        private static string LookupName(AutorunItem a)
        {
            string path = a.Note == null ? "" : (a.Note.Path ?? "");
            string file = FileName(path);
            return file.Length > 0 ? file : ShortName(a.Name);
        }
    }
}
