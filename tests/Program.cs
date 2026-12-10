using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Threading;
using SecHUD;
using SecHUD.Setup;

/// <summary>
/// SecHUD's tests. Run them with run-tests.cmd. Everything here works on a temporary data
/// folder and fake inputs, so it never touches your real baselines or sends anything.
/// </summary>
static partial class Tests
{
    static int passed;
    static int failed;

    static void Check(string name, bool ok)
    {
        Console.WriteLine((ok ? "PASS  " : "FAIL  ") + name);
        if (ok) passed++; else failed++;
    }

    static RawEvent Ev(string log, int id, params string[] props)
    {
        return new RawEvent { Log = log, Id = id, TimeUtc = DateTime.UtcNow, Props = props.ToList() };
    }

    /// <summary>Hook for extra tests that only make sense on one platform.</summary>
    static partial void PlatformTests();

    static int Main()
    {
        string temp = Path.Combine(Path.GetTempPath(), "SecHUD-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(temp);
        Store.UseDirectory(temp);
        try
        {
            ConfigAndStorage();
            SecretsAreEncrypted();
            AntivirusDecoding();
            DetectionRules();
            CustomRules();
            AccountWatch();
            AutorunBaseline();
            Syslog();
            DiscordSafety();
            PortScanGuard();
            ProxmoxParsing();
            HistoryMath();
            SettingsParsing();
            GatewayAndDns();
            WifiTwins();
            RouterForwards();
            SingleItemApprovals();
            DenyRemovesAutoruns();
            ReportExport();
            UpdateCheck();
            ViewModel();
            QuietHours();
            DeviceMakers();
            WatchedDevices();
            RestoreDenied();
            LiveWatchHelpers();
            LiveAndQuietInTheWindow();
            UpdateInstall();
            SetupProgram();
            TrustNotes();
            GuestDevices();
            WeeklySummary();
            IgnoredPrograms();
            RouterDenyAndIgnore();
            WindowsOwnTasks();
            DoorsInPlainWords();
            PlainLanguageCards();
            RecommendedAndCustom();
            HomeScreen();
            DefenderScans();
            FirstRunReview();
            VirusScansInTheWindow();
            HelpersAndUndo();
            PcCareArea();
            AdministratorMode();
            DriversTab();
            PortAlertsOnce();
            PlatformTests();
        }
        catch (Exception ex)
        {
            Console.WriteLine("FAIL  a test crashed: " + ex);
            failed++;
        }
        finally
        {
            try { Directory.Delete(temp, true); } catch { }
        }

        Console.WriteLine();
        Console.WriteLine(failed == 0 ? "ALL " + passed + " PASSED" : failed + " FAILED, " + passed + " passed");
        return failed;
    }

    // ------------------------------------------------------------------

    static void ConfigAndStorage()
    {
        var config = AppConfig.CreateDefault();
        config.WatchedHosts.Add(new WatchedHost { Name = "site", Host = "example.org", Port = 443, Tls = true });
        var back = Store.FromJson<AppConfig>(Store.Pretty(Store.ToJson(config)));
        Check("config survives a save and load", back.WatchedHosts.Count == 1 && back.ScanSeconds == 120 && back.SyslogPort == 514 && back.WatchEvents && back.WatchWifi && back.WatchRouter);

        var old = Store.FromJson<AppConfig>("{\"scanSeconds\": 300, \"watchedHosts\":[{\"name\":\"x\",\"host\":\"\",\"port\":8006,\"tls\":true}]}");
        old.Normalize();
        Check("a config file from an older version gets the new defaults", old.ScanSeconds == 300 && old.WatchAutoruns && !old.SyslogEnabled && old.ProxmoxPort == 8006 && old.HomeWifiName == "" && old.WatchRouter);

        var oldState = Store.FromJson<AppState>("{\"level\":\"NOMINAL\",\"defenderOk\":true,\"firewallOk\":true,\"loginsOver\":false,\"hostsDown\":[],\"newPorts\":[],\"lastAlert\":\"\"}");
        oldState.Normalize();
        Check("a state file from an older version still loads", oldState.GatewayMac == "" && oldState.OpenItems != null && oldState.TrustedDns != null && oldState.NewForwards != null);

        config.Normalize();
        config.ScanSeconds = 5; config.SyslogPort = 99999; config.Normalize();
        Check("out-of-range settings are pulled back into range", config.ScanSeconds == 30 && config.SyslogPort == 514);

        Check("json is indented, and text inside strings is left alone", Store.Pretty("{\"a\":[],\"c\":\"x,{y}:\\\"z\"}").Contains("\"a\": []") && Store.Pretty("{\"c\":\"x,{y}:\\\"z\"}").Contains("\"x,{y}:\\\"z\""));
        Check("MAC addresses are normalised", Scanner.NormalizeMac("aa:bb:cc:dd:ee:0f") == "AA-BB-CC-DD-EE-0F" && Scanner.NormalizeMac("AABBCCDDEE0F") == "AA-BB-CC-DD-EE-0F" && Scanner.NormalizeMac("00-00-00-00-00-00") == null && Scanner.NormalizeMac("junk") == null);

        Store.Save(Store.DevicesPath, new List<DeviceRecord> { new DeviceRecord { Mac = "AA-BB-CC-00-00-01", Ip = "192.168.1.20", Name = "tv", Approved = true } });
        Check("device list survives a save and load", Store.Load<List<DeviceRecord>>(Store.DevicesPath)[0].Name == "tv");
    }

    static void SecretsAreEncrypted()
    {
        string stored = Secrets.Protect("s3cret-token");
        Check("secrets are not stored as plain text and decrypt again", Secrets.Unprotect(stored) == "s3cret-token" && !stored.Contains("s3cret"));
        Check("a damaged or empty secret reads as empty, not a crash", Secrets.Unprotect("not base64!!") == "" && Secrets.Protect("") == "" && Secrets.Unprotect("") == "");
    }

    static void AntivirusDecoding()
    {
        Check("Defender on and current is read as active", Antivirus.Decode("Windows Defender", 397568).Enabled && Antivirus.Decode("Windows Defender", 397568).UpToDate);
        Check("Defender off is read as inactive", !Antivirus.Decode("Windows Defender", 393472).Enabled);
        Check("an out-of-date product is noticed", Antivirus.Decode("X", 266256).Enabled && !Antivirus.Decode("X", 266256).UpToDate);

        var covered = Antivirus.ToRow(new List<AvProduct> { Antivirus.Decode("Windows Defender", 393472), Antivirus.Decode("Other AV", 266240) });
        Check("another antivirus covering for Defender is not an alert", !covered.IsAlert && covered.Ok && covered.Value.StartsWith("Other AV"));
        var nothing = Antivirus.ToRow(new List<AvProduct> { Antivirus.Decode("Windows Defender", 393472) });
        Check("no active antivirus at all is an alert", nothing.IsAlert && !nothing.Ok);
    }

    static void DetectionRules()
    {
        var found = Detector.Evaluate(new[] {
            Ev(Detector.Security, 4720, "backdoor", "PC", "S-1-5-21-1-2-3-1009"),
            Ev(Detector.Security, 4732, "-", "S-1-5-21-1-2-3-1009", "Administrators", "Builtin", "S-1-5-32-544"),
            Ev(Detector.Security, 4732, "-", "S-1-5-21-1-2-3-1009", "Users", "Builtin", "S-1-5-32-545"),
            Ev(Detector.Security, 1102),
            Ev(Detector.SystemLog, 7045, "EvilSvc", "C:\\Temp\\evil.exe", "user mode service", "auto start", "LocalSystem"),
            Ev(Detector.Security, 4624, "", "", "", "", "", "ty", "", "", "10", "", "", "", "", "", "", "", "", "", "192.168.1.50"),
            Ev(Detector.Security, 4624, "", "", "", "", "", "ty", "", "", "2"),
            Ev(Detector.Defender, 1116, "", "", "", "", "", "", "", "Trojan:Win32/Test"),
            Ev(Detector.Defender, 5001),
            Ev(Detector.Security, 9999) });

        Check("7 of 10 sample events raise a detection", found.Count == 7);
        Check("new user account -> T1136.001, high", found.Any(e => e.Technique == "T1136.001" && e.Msg.Contains("backdoor") && e.Severity == "high"));
        Check("only an add to Administrators fires T1098", found.Count(e => e.Technique == "T1098") == 1);
        Check("new service -> T1543.003, medium", found.Any(e => e.Technique == "T1543.003" && e.Severity == "medium" && e.Msg.Contains("EvilSvc")));
        Check("remote desktop logon -> T1021.001, info, with the source address", found.Any(e => e.Technique == "T1021.001" && e.Severity == "info" && e.Msg.Contains("192.168.1.50")));
        Check("log cleared -> T1070.001 and protection disabled -> T1562.001", found.Any(e => e.Technique == "T1070.001") && found.Any(e => e.Technique == "T1562.001"));
        Check("a malware detection is reported with its name", found.Any(e => e.Msg.Contains("Trojan:Win32/Test") && e.Technique == null));

        int read, denied;
        var source = new FakeEvents { DenySecurity = true };
        source.Items.Add(Ev(Detector.SystemLog, 104, "ty", "PC", "Application"));
        var partial = Detector.Run(source, DateTime.UtcNow.AddMinutes(-5), null, out read, out denied);
        Check("an unreadable Security log does not stop the other logs", denied == 1 && read == 2 && partial.Count == 1);
    }

    static void CustomRules()
    {
        if (File.Exists(Store.RulesPath)) File.Delete(Store.RulesPath);
        var none = Detector.LoadCustomRules();
        Check("first use writes an example rules file with nothing enabled", none.Count == 0 && File.Exists(Store.RulesPath) && File.ReadAllText(Store.RulesPath).Contains("\"enabled\": false"));

        Store.Save(Store.RulesPath, new List<CustomRule> {
            new CustomRule { Enabled = true, Log = "Security", Id = 4728, Contains = "", Technique = "T1098", Severity = "high", Message = "member added to a global group" },
            new CustomRule { Enabled = true, Log = "System", Id = 7040, Contains = "disabled", Technique = "", Severity = "weird", Message = "service start type changed" },
            new CustomRule { Enabled = false, Log = "System", Id = 1, Message = "off" },
            new CustomRule { Enabled = true, Log = "", Id = 5, Message = "no log" },
            new CustomRule { Enabled = true, Log = "Security", Id = 4720, Severity = "info", Message = "second opinion on new accounts" } });
        var rules = Detector.LoadCustomRules();
        Check("only complete, enabled custom rules are loaded", rules.Count == 3);

        int read, denied;
        var source = new FakeEvents();
        source.Items.Add(Ev("Security", 4728, "bob", "S-1-5-21-9", "Domain Admins"));
        source.Items.Add(Ev("System", 7040, "Windows Update", "auto start", "disabled"));
        source.Items.Add(Ev("System", 7040, "Print Spooler", "demand start", "auto start"));
        source.Items.Add(Ev("Security", 4720, "newguy"));
        var found = Detector.Run(source, DateTime.UtcNow.AddMinutes(-5), rules, out read, out denied);
        Check("a custom rule fires with its own technique and severity", found.Any(e => e.Technique == "T1098" && e.Severity == "high" && e.Msg.StartsWith("member added to a global group: bob")));
        Check("the 'contains' filter keeps unrelated events out", found.Count(e => e.Msg.StartsWith("service start type changed")) == 1);
        Check("an unknown severity falls back to medium", found.First(e => e.Msg.StartsWith("service start type changed")).Severity == "medium");
        Check("built-in and custom rules can both match one event", found.Count(e => e.Msg.Contains("newguy")) == 2);
    }

    static void AccountWatch()
    {
        Check("an Administrators member is read out of the Windows path", Accounts.ParseMemberName("\\\\PC\\root\\cimv2:Win32_UserAccount.Domain=\"PC\",Name=\"ty\"") == "PC\\ty" && Accounts.ParseMemberName("junk") == "" && Accounts.ParseMemberName(null) == "");

        var before = new List<string> { "user|ty", "user|Guest", "admin|PC\\ty" };
        var after = new List<string> { "user|ty", "user|backdoor", "admin|PC\\ty", "admin|PC\\backdoor" };
        var changes = Accounts.Diff(after, before, DateTime.Now);
        Check("a new local account is a high detection tagged T1136.001", changes.Any(e => e.Severity == "high" && e.Technique == "T1136.001" && e.Msg == "new local user account: backdoor"));
        Check("a new Administrators member is a high detection tagged T1098", changes.Any(e => e.Severity == "high" && e.Technique == "T1098" && e.Msg == "account added to Administrators: PC\\backdoor"));
        Check("a removed account is logged quietly", changes.Count == 3 && changes.Any(e => e.Severity == "info" && e.Msg == "local user account removed: Guest"));
        Check("no change means no events, whatever the letter case", Accounts.Diff(new List<string> { "USER|TY" }, new List<string> { "user|ty" }, DateTime.Now).Count == 0);

        var fromLog = new EventEntry { Technique = "T1136.001", Severity = "high", Msg = "new local user account created: backdoor" };
        var fromWatch = changes.First(e => e.Technique == "T1136.001");
        Check("the same new account seen two ways is only reported once", Accounts.IsRepeat(fromWatch, new[] { fromLog }) && Accounts.IsRepeat(fromLog, new[] { fromWatch })
            && !Accounts.IsRepeat(fromWatch, new[] { new EventEntry { Technique = "T1136.001", Msg = "new local user account created: someoneelse" } })
            && !Accounts.IsRepeat(new EventEntry { Technique = "T1070.001", Msg = "x: backdoor" }, new[] { fromLog }));
    }

    static void AutorunBaseline()
    {
        var current = new List<AutorunItem> {
            new AutorunItem { Kind = "run", Name = "HKCU\\Chat", Command = "a.exe" },
            new AutorunItem { Kind = "run", Name = "HKCU\\Chat2", Command = "evil.exe" },
            new AutorunItem { Kind = "service", Name = "WinDefend", Command = "C:\\x\\4.18.2\\MsMpEng.exe" },
            new AutorunItem { Kind = "task", Name = "\\Updater", Command = "" } };
        var fresh = Autoruns.MarkNew(current, new[] { "run|HKCU\\Chat|a.exe", "service|windefend", "task|\\Updater" });
        Check("only the unknown Run entry is flagged; a service whose path changed is not", fresh.Count == 1 && fresh[0].Name == "HKCU\\Chat2");
        Check("a Run entry whose command changed is flagged", Autoruns.MarkNew(new List<AutorunItem> { new AutorunItem { Kind = "run", Name = "HKCU\\Chat", Command = "other.exe" } }, new[] { "run|HKCU\\Chat|a.exe" }).Count == 1);
    }

    static void Syslog()
    {
        var m = SyslogServer.Parse(Encoding.UTF8.GetBytes("<38>Nov 18 04:40:01 pve sshd[991]: Failed password for root from 10.0.0.9 port 4242 ssh2\n"), "192.168.1.9", DateTime.Now);
        Check("a syslog line is split into severity and text", m != null && m.Severity == 6 && m.Text.StartsWith("Nov 18") && m.Source == "192.168.1.9" && !m.Text.Contains("\n"));
        Check("lines without a priority, and empty packets, are handled", SyslogServer.Parse(Encoding.UTF8.GetBytes("plain line"), "h", DateTime.Now).Text == "plain line" && SyslogServer.Parse(new byte[0], "h", DateTime.Now) == null);

        var rule = new SyslogAuthRule();
        EventEntry hit = null; int alerts = 0; DateTime start = DateTime.Now;
        for (int i = 0; i < 12; i++)
        {
            var a = rule.Check(new SyslogMessage { Time = start.AddSeconds(i), Source = "pve", Text = "pam_unix(sshd:auth): authentication failure; rhost=10.0.0.9" });
            if (a != null) { alerts++; hit = a; }
        }
        Check("a burst of login failures raises exactly one T1110 alert", alerts == 1 && hit.Technique == "T1110" && hit.Severity == "high");
        Check("ordinary lines never alert", rule.Check(new SyslogMessage { Time = start, Source = "pve", Text = "session opened for user root" }) == null);

        var server = new SyslogServer(); string error; SyslogMessage got = null;
        server.Received += x => got = x;
        bool listening = server.Start(15514, true, out error);
        using (var udp = new System.Net.Sockets.UdpClient())
        {
            byte[] data = Encoding.UTF8.GetBytes("<11>test: error line");
            udp.Send(data, data.Length, "127.0.0.1", 15514);
        }
        for (int i = 0; i < 60 && got == null; i++) Thread.Sleep(50);
        server.Stop();
        Check("the listener receives a real UDP packet", listening && got != null && got.Severity == 3 && got.Text == "test: error line");
    }

    static void DiscordSafety()
    {
        Check("real Discord webhook addresses are accepted", Discord.IsValidWebhook("https://discord.com/api/webhooks/123/abc") && Discord.IsValidWebhook("https://ptb.discord.com/api/webhooks/1/x"));
        Check("look-alike and non-https addresses are refused", !Discord.IsValidWebhook("http://discord.com/api/webhooks/1/x") && !Discord.IsValidWebhook("https://evil.example/api/webhooks/1/x")
            && !Discord.IsValidWebhook("https://discord.com.evil.example/api/webhooks/1/x") && !Discord.IsValidWebhook("https://discord.com/other") && !Discord.IsValidWebhook(""));
        Check("alert text is escaped before it goes into JSON", Discord.JsonEscape("a\"b\\c\nd\te") == "a\\\"b\\\\c\\nd e");
        string error;
        Check("sending to a non-Discord address is refused before any network use", !Discord.Send("https://example.com/x", "hi", out error) && error.Length > 0);
    }

    static void PortScanGuard()
    {
        Check("private addresses are recognised", PortScanner.IsPrivateAddress("192.168.1.20") && PortScanner.IsPrivateAddress("10.1.2.3") && PortScanner.IsPrivateAddress("172.20.0.1"));
        Check("public addresses and names are not", !PortScanner.IsPrivateAddress("8.8.8.8") && !PortScanner.IsPrivateAddress("172.32.0.1") && !PortScanner.IsPrivateAddress("example.com"));
        bool refused = false;
        try { PortScanner.ScanAsync("8.8.8.8", 100).Wait(); } catch { refused = true; }
        Check("a port check of a public address is refused", refused);
        Check("results are worded for the device row", PortScanner.Describe(new List<PortHit> { new PortHit { Port = 22, Service = "SSH" }, new PortHit { Port = 443, Service = "HTTPS" } }) == "open: 22 SSH, 443 HTTPS" && PortScanner.Describe(new List<PortHit>()) == "no common ports open");
    }

    static ProxmoxSnapshot SampleProxmox()
    {
        var snapshot = new ProxmoxSnapshot();
        Proxmox.Parse(snapshot,
            "{\"data\":[{\"node\":\"pve\",\"status\":\"online\",\"cpu\":0.1234,\"maxcpu\":8,\"mem\":8589934592,\"maxmem\":34359738368,\"uptime\":123456}]}",
            "{\"data\":[{\"vmid\":101,\"name\":\"web\",\"type\":\"qemu\",\"status\":\"running\",\"cpu\":0.05,\"mem\":1073741824,\"maxmem\":4294967296,\"node\":\"pve\"},{\"vmid\":100,\"name\":\"lab\",\"type\":\"lxc\",\"status\":\"stopped\",\"cpu\":0,\"mem\":0,\"maxmem\":2147483648}]}");
        return snapshot;
    }

    static void ProxmoxParsing()
    {
        var snapshot = SampleProxmox();
        Check("node load is summarised", snapshot.Summary == "pve online cpu 12% mem 25%");
        Check("guests are listed in id order with type, state and load", snapshot.Guests.Count == 2 && snapshot.Guests[0].Id == "100" && snapshot.Guests[0].Kind == "CT" && !snapshot.Guests[0].Running && snapshot.Guests[1].Cpu == "5%" && snapshot.Guests[1].Memory == "25%");
        Check("with no host or token, nothing is contacted", !Proxmox.Fetch(new AppConfig(), "").Configured);
    }

    static void HistoryMath()
    {
        DateTime now = new DateTime(2026, 11, 18, 4, 40, 0);
        var point = new HistoryPoint { Time = now.AddMinutes(-5), Online = 8, Unknown = 1, Elevated = true, HighEvents = 2 };
        point.Hosts["example.org"] = true; point.Hosts["PROXMOX API"] = false;
        var back = History.FromLine(History.ToLine(point));
        Check("a history line survives a save and load", back != null && back.Online == 8 && back.Elevated && back.HighEvents == 2 && back.Hosts["example.org"] && !back.Hosts["PROXMOX API"]);
        Check("a damaged history line is skipped", History.FromLine("garbage") == null && History.FromLine("") == null);

        var points = new List<HistoryPoint> { point,
            new HistoryPoint { Time = now.AddMinutes(-20), Online = 9, HighEvents = 1 },
            new HistoryPoint { Time = now.AddHours(-3).AddMinutes(-1), Online = 5 },
            new HistoryPoint { Time = now.AddHours(-30), Online = 99 } };
        points[1].Hosts["example.org"] = true; points[2].Hosts["example.org"] = false;
        double[] online = History.Hourly(points, now, 24, p => p.Online, false);
        double[] alerts = History.Hourly(points, now, 24, p => p.HighEvents, true);
        Check("hourly buckets take the peak, add up alerts, leave gaps, and drop old data", online[23] == 9 && online[20] == 5 && online[22] == -1 && alerts[23] == 3 && !online.Contains(99));
        Check("uptime is the share of scans a host answered", History.Uptime(points.Take(3))["example.org"] == 67 && History.Uptime(points.Take(3))["PROXMOX API"] == 0);
    }

    static void SettingsParsing()
    {
        var hosts = MainViewModel.ParseHosts("site, example.org, 443, tls\r\nnas, 192.168.1.5, 22, plain\r\n\r\nexample.net\r\nbad, , 99999");
        Check("watched hosts are read one per line with sensible defaults", hosts.Count == 4 && hosts[1].Port == 22 && !hosts[1].Tls && hosts[2].Host == "example.net" && hosts[2].Tls && hosts[2].Port == 443 && hosts[3].Port == 443);
        Check("the hosts box shows what it will read back", MainViewModel.ParseHosts(MainViewModel.FormatHosts(hosts)).Count == 4);
        Check("timestamps are shortened for the lists", MainViewModel.ShortTime("2026-11-18T03:41:07") == "11-18 03:41");
    }

    static void GatewayAndDns()
    {
        var gateway = typeof(Scanner).GetMethod("CheckGateway", BindingFlags.NonPublic | BindingFlags.Static);
        var events = new List<EventEntry>();
        object[] a1 = { "AA-BB-CC-11-22-33", false, events, DateTime.Now, false, "", false }; var g1 = (CheckRow)gateway.Invoke(null, a1);
        object[] a2 = { "DE-AD-BE-EF-00-01", false, events, DateTime.Now, false, a1[5], false }; var g2 = (CheckRow)gateway.Invoke(null, a2);
        object[] a3 = { "DE-AD-BE-EF-00-01", false, events, DateTime.Now, true, a2[5], false }; var g3 = (CheckRow)gateway.Invoke(null, a3);
        object[] a4 = { "DE-AD-BE-EF-00-01", true, events, DateTime.Now, true, a3[5], false }; var g4 = (CheckRow)gateway.Invoke(null, a4);
        Check("the first gateway MAC seen is trusted", !g1.IsAlert && (string)a1[5] == "AA-BB-CC-11-22-33");
        Check("a changed gateway MAC alerts once, tagged T1557.002, and stays flagged", g2.IsAlert && (bool)a2[6] && g3.IsAlert && events.Count(e => e.Technique == "T1557.002") == 1);
        Check("approving trusts the new gateway MAC", !g4.IsAlert && (string)a4[5] == "DE-AD-BE-EF-00-01" && !(bool)a4[6]);

        var dns = typeof(Scanner).GetMethod("CheckDns", BindingFlags.NonPublic | BindingFlags.Static);
        var trusted = new List<string>(); var dnsEvents = new List<EventEntry>();
        object[] d1 = { "192.168.1.1", false, dnsEvents, DateTime.Now, false, trusted, false }; var r1 = (CheckRow)dns.Invoke(null, d1);
        int trustedAfterFirst = trusted.Count;
        object[] d2 = { "6.6.6.6, 7.7.7.7", false, dnsEvents, DateTime.Now, false, trusted, false }; var r2 = (CheckRow)dns.Invoke(null, d2);
        object[] d3 = { "6.6.6.6, 7.7.7.7", true, dnsEvents, DateTime.Now, true, trusted, false }; var r3 = (CheckRow)dns.Invoke(null, d3);
        object[] d4 = { "192.168.1.1", false, dnsEvents, DateTime.Now, false, trusted, false }; var r4 = (CheckRow)dns.Invoke(null, d4);
        Check("the first DNS setting seen is trusted", !r1.IsAlert && r1.Value == "192.168.1.1" && trustedAfterFirst == 1);
        Check("a changed DNS setting alerts, tagged T1557", r2.IsAlert && (bool)d2[6] && dnsEvents.Count(e => e.Technique == "T1557") == 1);
        Check("approving adds it as a second trusted setting, so switching back and forth is quiet", !r3.IsAlert && trusted.Count == 2 && !r4.IsAlert && r3.Value == "6.6.6.6 +1");
    }

    const string NetshNetworks = "\r\nInterface name : Wi-Fi \r\nThere are 3 networks currently visible.\r\n\r\nSSID 1 : HomeNet\r\n    Network type            : Infrastructure\r\n    Authentication          : WPA2-Personal\r\n    Encryption              : CCMP \r\n    BSSID 1                 : aa:bb:cc:dd:ee:01\r\n         Signal             : 80%  \r\n         Radio type         : 802.11ax\r\n         Channel            : 44 \r\n    BSSID 2                 : aa:bb:cc:dd:ee:02\r\n         Signal             : 62%  \r\n\r\nSSID 2 : Neighbour\r\n    Network type            : Infrastructure\r\n    BSSID 1                 : 11:22:33:44:55:66\r\n\r\nSSID 3 : \r\n    BSSID 1                 : 99:88:77:66:55:44\r\n";

    static void WifiTwins()
    {
        var networks = Wifi.ParseNetworks(NetshNetworks);
        Check("netsh output is read into names and access points", networks.Count == 3 && networks["HomeNet"].Count == 2 && networks["HomeNet"][0] == "AA-BB-CC-DD-EE-01" && networks["Neighbour"].Count == 1 && networks[""].Count == 1);
        Check("the connected network name is read (and not confused with BSSID)", Wifi.ParseConnectedName("    Name                   : Wi-Fi\r\n    State                  : connected\r\n    SSID                   : HomeNet\r\n    AP BSSID               : aa:bb:cc:dd:ee:01\r\n") == "HomeNet" && Wifi.ParseConnectedName("There is no wireless interface on the system.") == "");

        if (File.Exists(Store.BssidsPath)) File.Delete(Store.BssidsPath);
        var scan = new WifiScan { Available = true, ConnectedName = "HomeNet", Networks = networks };
        var events = new List<EventEntry>(); List<string> stillNew;
        var first = Scanner.EvaluateWifi("", scan, false, events, DateTime.Now, new List<string>(), out stillNew);
        Check("the access points seen first become the baseline", !first.IsAlert && first.Value == "2 known | 0 new" && events.Any(e => e.Type == "baseline"));

        networks["HomeNet"].Add("DE-AD-BE-EF-00-99");
        events.Clear();
        var twin = Scanner.EvaluateWifi("", scan, false, events, DateTime.Now, new List<string>(), out stillNew);
        Check("a new access point using the home name alerts, tagged T1557.004", twin.IsAlert && twin.Value == "2 known | 1 new" && events.Count(e => e.Technique == "T1557.004" && e.Msg.Contains("DE-AD-BE-EF-00-99")) == 1 && stillNew.Count == 1);

        events.Clear();
        var again = Scanner.EvaluateWifi("", scan, false, events, DateTime.Now, stillNew, out stillNew);
        Check("it stays flagged but is not reported twice", again.IsAlert && events.Count == 0);
        var approved = Scanner.EvaluateWifi("", scan, true, events, DateTime.Now, stillNew, out stillNew);
        Check("approving adds it to the known access points", !approved.IsAlert && approved.Value == "3 known | 0 new");
        Check("a neighbour's network never matters", !Scanner.EvaluateWifi("HomeNet", new WifiScan { Available = true, Networks = new Dictionary<string, List<string>> { { "Neighbour", new List<string> { "11-22-33-44-55-66" } } } }, false, events, DateTime.Now, new List<string>(), out stillNew).IsAlert);
    }

    static void RouterForwards()
    {
        const string description = "<?xml version=\"1.0\"?><root xmlns=\"urn:schemas-upnp-org:device-1-0\"><device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType><deviceList><device><deviceList><device><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl/IPConn</controlURL></service></serviceList></device></deviceList></device></deviceList></device></root>";
        string control, service;
        Check("the router's port-mapping service is found in its description", Upnp.ParseDescription(description, "http://192.168.1.1:5000/rootDesc.xml", out control, out service) && control == "http://192.168.1.1:5000/ctl/IPConn" && service.EndsWith("WANIPConnection:1"));
        Check("a description pointing outside the local network is refused", !Upnp.ParseDescription(description.Replace("/ctl/IPConn", "http://203.0.113.9/ctl"), "http://192.168.1.1:5000/rootDesc.xml", out control, out service));
        Check("only http LOCATION headers are accepted", Upnp.ParseLocation("HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nLocation: http://192.168.1.1:5000/rootDesc.xml\r\nST: x\r\n\r\n") == "http://192.168.1.1:5000/rootDesc.xml" && Upnp.ParseLocation("HTTP/1.1 200 OK\r\nLOCATION: file:///c:/x\r\n") == null);

        const string mapping = "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><u:GetGenericPortMappingEntryResponse xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\"><NewRemoteHost></NewRemoteHost><NewExternalPort>25565</NewExternalPort><NewProtocol>tcp</NewProtocol><NewInternalPort>25565</NewInternalPort><NewInternalClient>192.168.1.50</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>Game server</NewPortMappingDescription><NewLeaseDuration>0</NewLeaseDuration></u:GetGenericPortMappingEntryResponse></s:Body></s:Envelope>";
        var forward = Upnp.ParseMapping(mapping);
        Check("a port mapping is read", forward != null && forward.ExternalPort == 25565 && forward.Protocol == "TCP" && forward.InternalClient == "192.168.1.50" && forward.Summary == "TCP 25565 -> 192.168.1.50:25565 (Game server)");
        Check("an answer with no mapping ends the list", Upnp.ParseMapping("<x/>") == null && Upnp.ParseMapping("not xml") == null);

        if (File.Exists(Store.ForwardsPath)) File.Delete(Store.ForwardsPath);
        var router = new RouterSnapshot { Found = true };
        router.Forwards.Add(forward);
        var events = new List<EventEntry>();
        var first = Scanner.EvaluateForwards(router, false, events, DateTime.Now, new List<string>());
        Check("forwards present on first sight become the baseline", !first.IsAlert && first.Value == "1 | 0 new");

        router.Forwards.Add(new ForwardInfo { ExternalPort = 3389, InternalPort = 3389, Protocol = "TCP", InternalClient = "192.168.1.50", Description = "" });
        events.Clear();
        var opened = Scanner.EvaluateForwards(router, false, events, DateTime.Now, new List<string>());
        Check("a forward that appears later alerts and is marked new", opened.IsAlert && opened.Value == "2 | 1 new" && router.Forwards[1].IsNew && events.Any(e => e.Severity == "high" && e.Msg.Contains("TCP 3389 -> 192.168.1.50:3389")));
    }

    static void SingleItemApprovals()
    {
        var scanner = new Scanner();
        Store.Save(Store.PortsPath, new List<int> { 80, 443 });
        scanner.ApprovePort(8080); scanner.ApprovePort(8080);
        Check("approving one port adds it to the baseline once", Store.Load<List<int>>(Store.PortsPath).SequenceEqual(new[] { 80, 443, 8080 }));

        Store.Save(Store.AutorunsPath, new List<string> { "run|HKCU\\Chat|a.exe" });
        scanner.ApproveAutorun("task|\\Updater");
        Check("approving one autorun adds it to the baseline", Store.Load<List<string>>(Store.AutorunsPath).Count == 2);

        scanner.ApproveForward("TCP|3389|192.168.1.50|3389");
        Check("approving one router forward adds it to the baseline", Store.Load<List<string>>(Store.ForwardsPath).Contains("TCP|3389|192.168.1.50|3389"));

        var state = AppState.CreateDefault();
        state.OpenItems.Add(new EventEntry { Ts = "2026-11-18T04:00:00", Msg = "one", Severity = "high" });
        state.OpenItems.Add(new EventEntry { Ts = "2026-11-18T04:01:00", Msg = "two", Severity = "high" });
        Store.Save(Store.StatePath, state);
        bool dismissed = scanner.DismissDetection("2026-11-18T04:00:00", "one");
        bool missing = scanner.DismissDetection("2026-11-18T04:00:00", "one");
        var after = Store.Load<AppState>(Store.StatePath);
        Check("dismissing one detection leaves the others open", dismissed && !missing && after.OpenItems.Count == 1 && after.OpenItems[0].Msg == "two");
    }

    static void DenyRemovesAutoruns()
    {
        Microsoft.Win32.RegistryHive hive; Microsoft.Win32.RegistryView view; string path, valueName;
        Check("a Run entry's name says which registry key it lives in",
            Autoruns.ParseRunName("HKCU\\Chat", out hive, out view, out path, out valueName) && hive == Microsoft.Win32.RegistryHive.CurrentUser && valueName == "Chat" && path.EndsWith("\\Run")
            && Autoruns.ParseRunName("HKLM once\\Up\\date", out hive, out view, out path, out valueName) && hive == Microsoft.Win32.RegistryHive.LocalMachine && path.EndsWith("RunOnce") && valueName == "Up\\date"
            && Autoruns.ParseRunName("HKLM 32\\X", out hive, out view, out path, out valueName) && view == Microsoft.Win32.RegistryView.Registry32);
        Check("a name that is not a Run entry is refused", !Autoruns.ParseRunName("Nonsense", out hive, out view, out path, out valueName) && !Autoruns.ParseRunName("HKXX\\Y", out hive, out view, out path, out valueName) && !Autoruns.ParseRunName(null, out hive, out view, out path, out valueName));

        string startupFile = Path.Combine(Store.Dir, "evil-shortcut.lnk");
        File.WriteAllText(startupFile, "x");
        string message;
        bool removed = Autoruns.Remove(new AutorunItem { Kind = "startup", Name = "evil-shortcut.lnk", Command = startupFile }, out message);
        Check("denying a startup file moves it out and keeps a copy", removed && !File.Exists(startupFile)
            && Directory.GetFiles(Store.QuarantineDir, "*evil-shortcut.lnk").Length == 1 && File.ReadAllText(Store.RemovedLogPath).Contains("evil-shortcut.lnk"));
        Check("denying something already gone is not an error", Autoruns.Remove(new AutorunItem { Kind = "startup", Name = "gone.lnk", Command = Path.Combine(Store.Dir, "gone.lnk") }, out message) && message == "it was already gone");
        Check("services are not touched, and you are told how to do it as administrator", !Autoruns.Remove(new AutorunItem { Kind = "service", Name = "EvilSvc", Command = "x.exe" }, out message) && message.Contains("sc config \"EvilSvc\" start= disabled"));
        Check("an unknown kind is refused", !Autoruns.Remove(new AutorunItem { Kind = "mystery", Name = "x" }, out message) && !Autoruns.Remove(null, out message));

        if (Path.DirectorySeparatorChar == '\\')
        {
            // Windows only, on a scratch key of its own (never the real Run key).
            const string scratch = "Software\\SecHUD-Tests";
            using (var key = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(scratch)) key.SetValue("ToRemove", "notepad.exe");
            bool deleted = Autoruns.DeleteRegistryValue(Microsoft.Win32.RegistryHive.CurrentUser, Microsoft.Win32.RegistryView.Default, scratch, "ToRemove");
            bool again = Autoruns.DeleteRegistryValue(Microsoft.Win32.RegistryHive.CurrentUser, Microsoft.Win32.RegistryView.Default, scratch, "ToRemove");
            Microsoft.Win32.Registry.CurrentUser.DeleteSubKeyTree(scratch, false);
            Check("a registry value is deleted once, and reported as gone the second time", deleted && !again);
        }

        var vm = new MainViewModel();
        string stillThere = Path.Combine(Store.Dir, "keep-me.lnk");
        File.WriteAllText(stillThere, "x");
        var row = new AutorunViewModel(vm) { RawKind = "startup", Kind = "STARTUP", Name = "keep-me.lnk", Command = stillThere, IsNew = true };
        vm.DenyAutorun(row);                 // no window attached, so nobody can say yes
        vm.Confirm = question => false;      // the user says no
        vm.DenyAutorun(row);
        Check("nothing is removed unless you answer yes", File.Exists(stillThere) && row.IsNew);
    }

    static ScanResult SampleResult()
    {
        var result = new ScanResult { Time = DateTime.Now, Config = new AppConfig(), Level = "ELEVATED", Elevated = true, Ticker = "04:40 new device 192.168.1.47" };
        result.PcRows.Add(new CheckRow("ANTIVIRUS", "Defender | sigs 3h", false, true));
        result.PcRows.Add(new CheckRow("DETECTIONS", "1 open", true, false));
        result.NetRows.Add(new CheckRow("LAN DEVICES", "3 | 1 unknown", true, false));
        result.Devices.Add(new DeviceRecord { Mac = "AA-BB-CC-00-00-01", Ip = "192.168.1.20", Name = "tv", Approved = true, Online = true, LastSeen = "2026-11-18T04:39:00" });
        result.Devices.Add(new DeviceRecord { Mac = "AA-BB-CC-00-00-03", Ip = "192.168.1.3", Name = "nas", Approved = true, Online = false, LastSeen = "2026-11-18T03:00:00" });
        result.Devices.Add(new DeviceRecord { Mac = "AA-BB-CC-00-00-02", Ip = "192.168.1.47", Name = "", Approved = false, Online = true, LastSeen = "2026-11-18T04:39:00" });
        result.Ports.Add(new PortInfo { Port = 445, Process = "System", IsNew = false });
        result.Ports.Add(new PortInfo { Port = 4444, Process = "nc", IsNew = true });
        result.Autoruns.Add(new AutorunItem { Kind = "run", Name = "HKCU\\<script>x", Command = "evil.exe \"&\"", Technique = "T1547.001", IsNew = true });
        result.Autoruns.Add(new AutorunItem { Kind = "service", Name = "Spooler", Command = "spoolsv.exe" });
        var detection = new EventEntry { Ts = DateTime.Now.ToString("s"), Type = "detection", Severity = "high", Msg = "new local user account created: backdoor", Technique = "T1136.001" };
        result.NewEvents.Add(new EventEntry { Ts = DateTime.Now.ToString("s"), Type = "level", Severity = "info", Msg = "status changed NOMINAL -> ELEVATED" });
        result.NewEvents.Add(detection);
        result.OpenDetections.Add(detection);
        result.Proxmox = SampleProxmox(); result.Proxmox.Configured = true; result.Proxmox.Ok = true;
        result.Router = new RouterSnapshot { Found = true, ExternalIp = "203.0.113.7" };
        result.Router.Forwards.Add(new ForwardInfo { ExternalPort = 3389, InternalPort = 3389, Protocol = "TCP", InternalClient = "192.168.1.50", IsNew = true });
        result.CustomRuleCount = 2;
        return result;
    }

    static void ReportExport()
    {
        var result = SampleResult();
        string html = Report.Build(result, result.NewEvents);
        Check("the report shows status, devices and ATT&CK links", html.Contains("ELEVATED") && html.Contains("192.168.1.47") && html.Contains("attack.mitre.org/techniques/T1136/001/"));
        Check("text from the system is escaped in the report", html.Contains("&lt;script&gt;x") && !html.Contains("<script>x"));
        Check("the router's public address is left out of the report", !html.Contains("203.0.113.7"));
        Check("technique ids are cleaned before they go into a link", Report.TechniqueLink("T1547.001\"><b>") == "<a href=\"https://attack.mitre.org/techniques/T1547/001b/\">T1547.001b</a>" && Report.TechniqueLink("") == "");
    }

    static void UpdateCheck()
    {
        Version v;
        Check("release tags are read as versions", Updater.TryParseVersion("v0.7.0", out v) && v == new Version(0, 7, 0) && Updater.TryParseVersion("V1.2.3-beta", out v) && v == new Version(1, 2, 3) && Updater.TryParseVersion("2", out v) && v == new Version(2, 0, 0));
        Check("a tag with no numbers is not a version", !Updater.TryParseVersion("latest", out v) && !Updater.TryParseVersion("", out v) && !Updater.TryParseVersion(null, out v));
        Check("0.6 and 0.6.0.0 count as the same version", Updater.Normalize(new Version(0, 6)) == Updater.Normalize(new Version(0, 6, 0, 0)));

        var current = new Version(0, 6, 0, 0);
        const string page = "https://github.com/sivadyt/SecHUD/releases/tag/v0.7.0";
        string json = "{\"tag_name\":\"v0.7.0\",\"name\":\"0.7.0\",\"html_url\":\"" + page + "\",\"body\":\"Added the thing.\\r\\nFixed the other thing.\",\"draft\":false,\"prerelease\":false,\"assets\":[{\"name\":\"SecHUD-v0.7.0.zip\"}]}";
        UpdateInfo info = Updater.ParseRelease(json, current);
        Check("a newer release is offered with its notes and page", info != null && info.Version == "0.7.0" && info.Url == page && info.Notes.StartsWith("Added the thing."));
        Check("the same or an older release is not offered", Updater.ParseRelease(json.Replace("v0.7.0", "v0.6.0"), current) == null && Updater.ParseRelease(json.Replace("v0.7.0", "v0.5.9"), current) == null);
        Check("drafts and pre-releases are not offered", Updater.ParseRelease(json.Replace("\"draft\":false", "\"draft\":true"), current) == null && Updater.ParseRelease(json.Replace("\"prerelease\":false", "\"prerelease\":true"), current) == null);
        Check("the update button can only open this project's page on github.com", Updater.SafeUrl("https://evil.example/sivadyt/SecHUD/releases") == Updater.ReleasesPage && Updater.SafeUrl("https://github.com/someone-else/SecHUD/releases/tag/v9") == Updater.ReleasesPage
            && Updater.SafeUrl("http://github.com/sivadyt/SecHUD/releases") == Updater.ReleasesPage && Updater.SafeUrl(null) == Updater.ReleasesPage && Updater.SafeUrl(page) == page);

        var vm = new MainViewModel();
        int announced = 0; vm.UpdateFound += x => announced++;
        vm.ApplyUpdate(info); vm.ApplyUpdate(info);
        Check("the window shows the update button and announces a version once", vm.UpdateAvailable && vm.UpdateLabel == "UPDATE AVAILABLE: V0.7.0" && vm.UpdateNotes.Contains("Added the thing.") && announced == 1);
        vm.ApplyUpdate(null);
        Check("with nothing newer the button is hidden", !vm.UpdateAvailable);
    }

    static void ViewModel()
    {
        DateTime now = DateTime.Now;
        History.Append(new HistoryPoint { Time = now.AddMinutes(-3), Online = 3, Unknown = 1, Elevated = true, HighEvents = 1 });

        var vm = new MainViewModel();
        var apply = typeof(MainViewModel).GetMethod("Apply", BindingFlags.NonPublic | BindingFlags.Instance);
        string alert = null; vm.AlertRaised += x => alert = x;
        apply.Invoke(vm, new object[] { SampleResult() });

        Check("the window gets its rows and status", vm.Level == "ELEVATED" && vm.IsElevated && vm.PcRows.Count == 2 && vm.PcRows[0].Label == "ANTIVIRUS" && vm.NetRows.Count == 1);
        Check("unknown devices are listed first, then by address", vm.Devices[0].Ip == "192.168.1.47" && vm.Devices[1].Ip == "192.168.1.3" && vm.Devices[2].Ip == "192.168.1.20");
        Check("device states read UNKNOWN, OFFLINE, ONLINE", vm.Devices[0].Status == "UNKNOWN" && vm.Devices[1].Status == "OFFLINE" && vm.Devices[2].Status == "ONLINE" && vm.DeviceSummary == "DEVICES (3) 1 UNKNOWN");
        Check("new ports, autoruns and forwards are listed first and flagged", vm.Ports[0].Port == 4444 && vm.Ports[0].Flag == "NEW" && vm.Autoruns[0].IsNew && vm.Forwards.Count == 1 && vm.Forwards[0].Flag == "NEW" && vm.Forwards[0].Target == "192.168.1.50:3389");
        Check("Proxmox guests and router status are shown", vm.Guests.Count == 2 && vm.ProxmoxStatus == "PVE ONLINE CPU 12% MEM 25%" && vm.RouterStatus.Contains("203.0.113.7") && vm.RulesInfo.Contains("2 OF YOUR OWN"));
        Check("an alert carries its ATT&CK technique", alert != null && alert.Contains("[T1136.001]"));
        Check("the open detection is marked so it can be dismissed", vm.Events.Count == 2 && vm.Events.Count(e => e.IsOpen) == 1 && vm.Events.First(e => e.IsOpen).Technique == "T1136.001");

        vm.EventFilter = "t1136"; int narrowed = vm.Events.Count; vm.EventFilter = "";
        Check("event search narrows the list and clears again", narrowed == 1 && vm.Events.Count == 2);
        Check("history charts have 24 hourly bars with the latest hour filled in", vm.DeviceBars.Count == 24 && vm.AlertBars.Count == 24 && vm.StatusBars.Count == 24 && vm.StatusBars[23].IsAlert && vm.AlertBars[23].IsAlert && vm.DeviceBars[23].Height >= 2);

        var onSyslog = typeof(MainViewModel).GetMethod("OnSyslogReceived", BindingFlags.NonPublic | BindingFlags.Instance);
        alert = null;
        for (int i = 0; i < 6; i++) onSyslog.Invoke(vm, new object[] { new SyslogMessage { Time = DateTime.Now, Source = "192.168.1.9", Severity = 4, Text = "sshd: Failed password for root" } });
        vm.DrainPending();
        Check("syslog lines appear, and a burst raises an alert and an event", vm.Logs.Count == 6 && alert != null && alert.Contains("T1110") && vm.Events[0].Technique == "T1110");
        vm.LogFilter = "nomatch"; int none = vm.Logs.Count; vm.LogFilter = "FAILED";
        Check("log search works without caring about upper or lower case", none == 0 && vm.Logs.Count == 6);
    }
}

static partial class Tests
{
    static void QuietHours()
    {
        int minutes;
        Check("times are read as 24-hour clock times", Quiet.TryParseTime("23:00", out minutes) && minutes == 1380 && Quiet.TryParseTime(" 7:30 ", out minutes) && minutes == 450 && Quiet.TryParseTime("7", out minutes) && minutes == 420);
        Check("nonsense times are refused", !Quiet.TryParseTime("25:00", out minutes) && !Quiet.TryParseTime("7:99", out minutes) && !Quiet.TryParseTime("soon", out minutes) && !Quiet.TryParseTime("", out minutes) && !Quiet.TryParseTime(null, out minutes) && !Quiet.TryParseTime("-1:00", out minutes));
        Check("a quiet window can run past midnight", Quiet.InWindow(1380, 420, 30) && Quiet.InWindow(1380, 420, 1400) && !Quiet.InWindow(1380, 420, 720) && !Quiet.InWindow(1380, 420, 420));
        Check("a daytime window, and an empty one", Quiet.InWindow(540, 1020, 600) && !Quiet.InWindow(540, 1020, 1200) && !Quiet.InWindow(600, 600, 600));

        var config = AppConfig.CreateDefault();
        var night = new DateTime(2026, 11, 18, 2, 15, 0);
        bool offByDefault = !Quiet.IsQuiet(config, night);
        config.QuietHours = true;
        Check("quiet hours are off until switched on, then follow the clock", offByDefault && Quiet.IsQuiet(config, night) && !Quiet.IsQuiet(config, night.AddHours(10)));
        config.QuietStart = "banana"; config.Normalize();
        Check("a hand-edited time that makes no sense goes back to the default", config.QuietStart == "23:00" && config.QuietEnd == "07:00");

        Check("protection being switched off, new accounts and tampering are urgent",
            Quiet.IsUrgent(new EventEntry { Type = "antivirus" }) && Quiet.IsUrgent(new EventEntry { Type = "firewall" }) && Quiet.IsUrgent(new EventEntry { Type = "gateway" })
            && Quiet.IsUrgent(new EventEntry { Type = "dns" }) && Quiet.IsUrgent(new EventEntry { Type = "wifi" })
            && Quiet.IsUrgent(new EventEntry { Type = "detection", Technique = "T1136.001" }) && Quiet.IsUrgent(new EventEntry { Type = "detection", Technique = "T1070.001" })
            && Quiet.IsUrgent(new EventEntry { Type = "detection", Technique = "", Msg = "Defender detected malware: X" }));
        Check("a new device, port or startup item can wait until morning",
            !Quiet.IsUrgent(new EventEntry { Type = "new-device", Msg = "new device 192.168.1.9" }) && !Quiet.IsUrgent(new EventEntry { Type = "new-port" })
            && !Quiet.IsUrgent(new EventEntry { Type = "new-autorun", Technique = "T1547.001" }) && !Quiet.IsUrgent(new EventEntry { Type = "host" }) && !Quiet.IsUrgent(null));

        var held = Enumerable.Range(1, 15).Select(i => "alert " + i).ToList();
        string digest = Quiet.Digest(held, "PC");
        Check("the morning summary counts everything and lists the first dozen", digest.StartsWith("SecHUD on PC: 15 alerts were held") && digest.Contains("- alert 12") && !digest.Contains("- alert 13") && digest.Contains("and 3 more")
            && Quiet.Digest(new List<string> { "one" }, "PC").Contains("1 alert was held"));
    }

    static void DeviceMakers()
    {
        Check("the maker table is packed into the program", Vendors.Count > 30000);
        Check("well-known makers are recognised from the MAC address", Vendors.Lookup("B8-27-EB-12-34-56").StartsWith("Raspberry Pi") && Vendors.Lookup("00:0c:29:aa:bb:cc") == "VMware" && Vendors.Lookup("F0D2F1000001") == "Amazon");
        Check("an address a phone made up for privacy is labelled, not guessed at", Vendors.IsRandomized("DA-A1-19-00-00-01") && Vendors.Lookup("DA-A1-19-00-00-01") == Vendors.PrivateLabel && Vendors.IsRandomized("02:00:00:00:00:01") && !Vendors.IsRandomized("B8-27-EB-12-34-56") && !Vendors.IsRandomized("00-0C-29-AA-BB-CC"));
        Check("an unknown or broken address gives no maker", Vendors.Lookup("FC-FF-FD-00-00-01") == "" && Vendors.Lookup("junk") == "" && Vendors.Lookup(null) == "" && Vendors.Lookup("") == "");

        var table = new Dictionary<int, string>();
        Vendors.Parse(new StringReader("AABBCC\tAcme\nbad line\n112233\tAcme\nZZZZZZ\tNope\n445566\t\n"), table);
        Check("the maker table skips lines it cannot read", table.Count == 2 && table[0xAABBCC] == "Acme" && ReferenceEquals(table[0xAABBCC], table[0x112233]));
    }

    static Dictionary<string, string> Seen(params string[] macThenIp)
    {
        var found = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i + 1 < macThenIp.Length; i += 2) found[macThenIp[i]] = macThenIp[i + 1];
        return found;
    }

    static void WatchedDevices()
    {
        const string cam = "B8-27-EB-00-00-01", tv = "AA-BB-CC-00-00-02", pc = "AA-BB-CC-00-00-03";
        Func<string, string> realResolver = Scanner.NameResolver;
        Scanner.NameResolver = ip => "";
        try
        {
            File.Delete(Store.DevicesPath);
            var config = AppConfig.CreateDefault();
            DateTime now = DateTime.Now;
            var events = new List<EventEntry>();
            List<DeviceRecord> devices;

            CheckRow first = Scanner.EvaluateLan(config, Seen(cam, "192.168.1.30", tv, "192.168.1.20", pc, "192.168.1.2"), "192.168.1.2", "192.168.1.1", false, events, now, out devices);
            Check("the first sweep becomes the device baseline", first.Value == "3 | 0 unknown" && !first.IsAlert && devices.All(d => d.Approved) && events.Count == 1 && events[0].Type == "baseline" && devices.First(d => d.Mac == pc).Name == Environment.MachineName);

            // Watch the camera, the way the Watch button does.
            devices.First(d => d.Mac == cam).Watched = true;
            devices.First(d => d.Mac == cam).Name = "camera";
            Store.Save(Store.DevicesPath, devices);

            events.Clear();
            CheckRow missedOnce = Scanner.EvaluateLan(config, Seen(tv, "192.168.1.20", pc, "192.168.1.2"), "192.168.1.2", "192.168.1.1", false, events, now, out devices);
            Check("one missed sweep is not an alert", !missedOnce.IsAlert && missedOnce.Value == "2 | 0 unknown" && events.Count == 0 && devices.First(d => d.Mac == cam).Missed == 1);

            CheckRow missedTwice = Scanner.EvaluateLan(config, Seen(pc, "192.168.1.2"), "192.168.1.2", "192.168.1.1", false, events, now, out devices);
            Check("a watched device missing twice in a row raises the alert", missedTwice.IsAlert && missedTwice.Value == "1 | 0 unknown | 1 down" && events.Count == 1 && events[0].Severity == "high" && events[0].Type == "device-watch" && events[0].Msg == "watched device camera (192.168.1.30) went offline");
            Check("a device that is not watched can go offline quietly", !events.Any(e => e.Msg.Contains("192.168.1.20")) && devices.First(d => d.Mac == tv).Missed == 1 && !devices.First(d => d.Mac == tv).Down);

            events.Clear();
            CheckRow stillDown = Scanner.EvaluateLan(config, Seen(pc, "192.168.1.2"), "192.168.1.2", "192.168.1.1", false, events, now, out devices);
            Check("the offline alert is raised once, and the row stays flagged", stillDown.IsAlert && events.Count == 0);

            CheckRow noSweep = Scanner.EvaluateLan(config, null, null, null, false, events, now, out devices);
            Check("when this PC is off the network, nothing is counted as missed", noSweep.Value == "no lan | 1 down" && noSweep.IsAlert && devices.First(d => d.Mac == cam).Missed == 3 && events.Count == 0);

            CheckRow back = Scanner.EvaluateLan(config, Seen(cam, "192.168.1.30", pc, "192.168.1.2"), "192.168.1.2", "192.168.1.1", false, events, now, out devices);
            Check("when it answers again the row clears and it is logged quietly", !back.IsAlert && back.Value == "2 | 0 unknown" && events.Count == 1 && events[0].Severity == "info" && events[0].Msg == "watched device camera (192.168.1.30) is back online" && !devices.First(d => d.Mac == cam).Down);

            events.Clear();
            config.WatchMisses = 1;
            Scanner.EvaluateLan(config, Seen(pc, "192.168.1.2", "DA-A1-19-00-00-09", "192.168.1.77", "00-0C-29-00-00-09", "192.168.1.78"), "192.168.1.2", "192.168.1.1", false, events, now, out devices);
            Check("the number of misses allowed is a setting", events.Any(e => e.Type == "device-watch" && e.Severity == "high"));
            Check("a new device alert says who made it", events.Any(e => e.Msg == "new device 192.168.1.78 00-0C-29-00-00-09, made by VMware") && events.Any(e => e.Msg == "new device 192.168.1.77 DA-A1-19-00-00-09, private address (often a phone or tablet)"));

            var reloaded = Store.Load<List<DeviceRecord>>(Store.DevicesPath);
            Check("watch flags are saved with the device list", reloaded.First(d => d.Mac == cam).Watched && reloaded.First(d => d.Mac == cam).Down && !reloaded.First(d => d.Mac == tv).Watched);
            var older = Store.FromJson<List<DeviceRecord>>("[{\"mac\":\"AA-BB-CC-00-00-01\",\"ip\":\"192.168.1.20\",\"name\":\"tv\",\"approved\":true}]");
            Check("a device list from an older version loads with nothing watched", older.Count == 1 && !older[0].Watched && older[0].Missed == 0 && !older[0].Down);
        }
        finally
        {
            Scanner.NameResolver = realResolver;
        }
    }

    static void RestoreDenied()
    {
        if (Directory.Exists(Store.QuarantineDir)) Directory.Delete(Store.QuarantineDir, true);
        Check("with nothing denied the list is empty", Autoruns.LoadRemoved().Count == 0);

        string startupFile = Path.Combine(Store.Dir, "chat-helper.lnk");
        File.WriteAllText(startupFile, "shortcut");
        string message;
        Autoruns.Remove(new AutorunItem { Kind = "startup", Name = "chat-helper.lnk", Command = startupFile }, out message);
        List<RemovedRecord> removed = Autoruns.LoadRemoved();
        Check("a denied item is recorded with where its copy was kept", removed.Count == 1 && removed[0].Kind == "startup" && removed[0].Command == startupFile && File.Exists(removed[0].Backup) && !removed[0].Restored);

        File.WriteAllText(startupFile, "something else took its place");
        bool refused = !Autoruns.Restore(removed[0], out message);
        Check("restore never overwrites a file that is already there", refused && message.Contains("already") && File.ReadAllText(startupFile).StartsWith("something else") && File.Exists(removed[0].Backup));
        File.Delete(startupFile);

        bool restored = Autoruns.Restore(removed[0], out message);
        Check("restore puts the startup file back where it was", restored && File.ReadAllText(startupFile) == "shortcut" && !File.Exists(removed[0].Backup) && message == "moved the startup file back");
        Check("a restored item is marked and its baseline key is known", Autoruns.LoadRemoved()[0].Restored && Autoruns.KeyAfterRestore(removed[0]) == "startup|chat-helper.lnk");
        Check("restoring twice fails cleanly", !Autoruns.Restore(removed[0], out message) && message.Contains("no longer"));
        File.Delete(startupFile);

        Check("a Run entry's key matches what the scanner will read back",
            Autoruns.KeyAfterRestore(new RemovedRecord { Kind = "run", Name = "HKCU\\Chat", Command = "C:\\chat.exe --tray", ValueKind = "String" }) == "run|HKCU\\Chat|C:\\chat.exe --tray"
            && Autoruns.KeyAfterRestore(new RemovedRecord { Kind = "task", Name = "\\Updater" }) == "task|\\Updater" && Autoruns.KeyAfterRestore(null) == "");
        Check("services and unknown kinds cannot be restored from here", !Autoruns.Restore(new RemovedRecord { Kind = "service", Name = "X" }, out message) && !Autoruns.Restore(null, out message)
            && !Autoruns.Restore(new RemovedRecord { Kind = "run", Name = "Nonsense", Command = "x" }, out message)
            && !Autoruns.Restore(new RemovedRecord { Kind = "task", Name = "\\Bad\"Name", Backup = startupFile }, out message));

        // Items denied by version 0.7 only exist as lines in removed.log.
        RemovedRecord fromLog = Autoruns.ParseLogLine("2026-11-18T05:20:11\tstartup\tevil.lnk\tC:\\Users\\x\\Startup\\evil.lnk\tfile moved to C:\\data\\removed-autoruns\\20261118-052011-evil.lnk");
        RemovedRecord runLine = Autoruns.ParseLogLine("2026-11-18T05:21:00\trun\tHKCU\\SecHUD-LiveTest\tnotepad.exe\tregistry value deleted");
        Check("items denied by the previous version are read from its log", fromLog != null && fromLog.Kind == "startup" && fromLog.Backup.EndsWith("20261118-052011-evil.lnk") && runLine != null && runLine.Name == "HKCU\\SecHUD-LiveTest" && runLine.Command == "notepad.exe" && runLine.Backup == ""
            && Autoruns.ParseLogLine("garbage") == null && Autoruns.ParseLogLine(null) == null && Autoruns.ParseLogLine("2026-11-18T05:21:00\trun\tHKCU\\X\tx\trestored") == null);

        if (Path.DirectorySeparatorChar == '\\')
        {
            const string scratch = "Software\\SecHUD-Tests";
            using (var key = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(scratch)) key.SetValue("Expanding", "%WINDIR%\\notepad.exe", Microsoft.Win32.RegistryValueKind.ExpandString);
            string raw, kind;
            bool read = Autoruns.ReadRegistryValue(Microsoft.Win32.RegistryHive.CurrentUser, Microsoft.Win32.RegistryView.Default, scratch, "Expanding", out raw, out kind);
            bool missing = Autoruns.ReadRegistryValue(Microsoft.Win32.RegistryHive.CurrentUser, Microsoft.Win32.RegistryView.Default, scratch, "NotThere", out raw, out kind);
            Autoruns.ReadRegistryValue(Microsoft.Win32.RegistryHive.CurrentUser, Microsoft.Win32.RegistryView.Default, scratch, "Expanding", out raw, out kind);
            Microsoft.Win32.Registry.CurrentUser.DeleteSubKeyTree(scratch, false);
            Check("a registry value is recorded exactly as written, variables included", read && !missing && raw == "%WINDIR%\\notepad.exe" && kind == "ExpandString");
        }

        var vm = new MainViewModel();
        File.WriteAllText(startupFile, "shortcut");
        Autoruns.Remove(new AutorunItem { Kind = "startup", Name = "chat-helper.lnk", Command = startupFile }, out message);
        vm.RefreshRemoved();
        bool listed = vm.HasRemoved && vm.Removed.Count == 1 && vm.Removed[0].Kind == "STARTUP" && vm.Removed[0].Name == "chat-helper.lnk";
        vm.Confirm = question => false;
        vm.RestoreAutorun(vm.Removed[0]);
        Check("the window lists what can be put back, and does nothing unless you answer yes", listed && !File.Exists(startupFile) && vm.Removed.Count == 1);
    }

    static void LiveWatchHelpers()
    {
        Check("the port check ignores short-lived high ports and the order they arrive in",
            LiveWatch.PortSignature(new[] { 445, 135, 50123, 445 }, 49151) == "135,445" && LiveWatch.PortSignature(new[] { 135, 445, 61000 }, 49151) == LiveWatch.PortSignature(new[] { 445, 135 }, 49151)
            && LiveWatch.PortSignature(new[] { 135, 445, 4444 }, 49151) != LiveWatch.PortSignature(new[] { 135, 445 }, 49151) && LiveWatch.PortSignature(null, 49151) == "");
        Check("the account check notices an added account whatever the order or case",
            LiveWatch.Signature(new[] { "user|Ty", "admin|PC\\Ty" }) == LiveWatch.Signature(new[] { "admin|pc\\ty", "user|ty", "user|ty" })
            && LiveWatch.Signature(new[] { "user|ty" }) != LiveWatch.Signature(new[] { "user|ty", "user|backdoor" }));
        Check("the event log is asked for exactly the events the rules use", LiveWatch.BuildQuery(new[] { 4732, 4720, 1102 }) == "*[System[(EventID=1102 or EventID=4720 or EventID=4732)]]");

        var watch = new LiveWatch();
        bool offAtFirst = !watch.IsRunning && watch.Summary == "off";
        watch.Stop(); // stopping something that never started is harmless
        Check("the live watch is off until it is started", offAtFirst && !watch.IsRunning);
    }

    static void LiveAndQuietInTheWindow()
    {
        DateTime now = DateTime.Now;
        var vm = new MainViewModel();
        var apply = typeof(MainViewModel).GetMethod("Apply", BindingFlags.NonPublic | BindingFlags.Instance);
        var posted = new List<string>();
        vm.DiscordPoster = (hook, text) => posted.Add(text);
        string tray = null; vm.AlertRaised += x => tray = x;

        ScanResult full = SampleResult();
        full.Sequence = 10;
        full.Devices[0].Mac = "B8-27-EB-00-00-01"; full.Devices[0].Watched = true;
        full.Devices[1].Watched = true; full.Devices[1].Down = true;
        full.Config.DiscordWebhookProtected = Secrets.Protect("https://discord.com/api/webhooks/1/abc");
        full.Config.QuietHours = true;
        full.Config.QuietStart = Quiet.FormatTime(((now.Hour + 23) % 24) * 60);
        full.Config.QuietEnd = Quiet.FormatTime(((now.Hour + 2) % 24) * 60);
        full.NewEvents.Add(new EventEntry { Ts = now.ToString("s"), Type = "new-device", Severity = "high", Msg = "new device 192.168.1.47" });
        apply.Invoke(vm, new object[] { full });

        Check("the device list shows who made each device", vm.Devices.Count(d => d.Maker.StartsWith("RASPBERRY PI")) == 1 && vm.Devices.Count(d => d.Maker == "PRIVATE ADDRESS") == 2);
        Check("a watched device reads WATCHING, and DOWN once it has gone", vm.Devices.First(d => d.Ip == "192.168.1.20").WatchLabel == "WATCHING" && vm.Devices.First(d => d.Ip == "192.168.1.3").Status == "DOWN" && vm.Devices.First(d => d.Ip == "192.168.1.47").WatchLabel == "WATCH");
        Check("the Windows notification names the latest alert and counts the rest", tray != null && tray.Contains("new device 192.168.1.47") && tray.Contains("(+1 more)"));
        Check("in quiet hours an urgent alert is sent and an ordinary one is held", posted.Count == 1 && posted[0].Contains("new local user account created: backdoor [T1136.001]") && !posted[0].Contains("new device") && vm.HeldAlertCount == 1);

        vm.FlushHeldAlerts(now);
        bool stillHeld = posted.Count == 1 && vm.HeldAlertCount == 1;
        full.Config.QuietHours = false;
        vm.FlushHeldAlerts(now);
        Check("when quiet hours end the held alerts arrive as one summary", stillHeld && posted.Count == 2 && posted[1].Contains("1 alert was held during quiet hours") && posted[1].Contains("new device 192.168.1.47") && vm.HeldAlertCount == 0);

        Check("tabs for features that are not in use are hidden", !vm.ShowProxmoxTab && !vm.ShowLogsTab && vm.ShowRouterTab);
        ScanResult withProxmox = SampleResult();
        withProxmox.Sequence = 11; withProxmox.NewEvents.Clear();
        withProxmox.Config.ProxmoxHost = "192.168.1.5"; withProxmox.Config.SyslogEnabled = true; withProxmox.Config.WatchRouter = false;
        withProxmox.Config.DiscordWebhookProtected = full.Config.DiscordWebhookProtected;
        apply.Invoke(vm, new object[] { withProxmox });
        Check("and they appear once the feature is set up", vm.ShowProxmoxTab && vm.ShowLogsTab && !vm.ShowRouterTab);

        // A live check: this PC only. The device list and the scan time belong to the last full scan.
        string scanTime = vm.LastScan;
        int deviceCount = vm.Devices.Count;
        var quick = new ScanResult { Time = now.AddSeconds(5), Config = withProxmox.Config, Level = "ELEVATED", Elevated = true, Ticker = "live", IsQuick = true, Sequence = 12 };
        quick.PcRows.Add(new CheckRow("AUTORUNS", "212 | 1 new", true, false));
        quick.NetRows.Add(new CheckRow("LAN DEVICES", "3 | 1 unknown", true, false));
        quick.Autoruns.Add(new AutorunItem { Kind = "run", Name = "HKCU\\Evil", Command = "evil.exe", IsNew = true });
        quick.NewEvents.Add(new EventEntry { Ts = now.ToString("s"), Type = "new-autorun", Severity = "high", Msg = "new run autorun: HKCU\\Evil", Technique = "T1547.001" });
        tray = null;
        apply.Invoke(vm, new object[] { quick });
        Check("a live check updates this PC's rows and raises its alert straight away", vm.PcRows.Count == 1 && vm.PcRows[0].Value == "212 | 1 NEW" && vm.Autoruns.Count == 1 && tray != null && tray.Contains("[T1547.001]") && posted.Last().Contains("new run autorun: HKCU\\Evil"));
        Check("a live check leaves the device list and the scan time alone", vm.Devices.Count == deviceCount && vm.LastScan == scanTime);

        ScanResult late = SampleResult();
        late.Sequence = 9; late.Level = "NOMINAL"; late.NewEvents.Clear();
        apply.Invoke(vm, new object[] { late });
        Check("a result that arrives late never overwrites a newer one", vm.Level == "ELEVATED" && vm.PcRows[0].Label == "AUTORUNS");

        var config = AppConfig.CreateDefault();
        bool brandNew = MainViewModel.NeedsWelcome(config, false);
        bool upgraded = MainViewModel.NeedsWelcome(config, true);
        config.Welcomed = true;
        Check("the welcome is shown on a first run only, never to someone upgrading", brandNew && !upgraded && !MainViewModel.NeedsWelcome(config, false) && !MainViewModel.NeedsWelcome(null, false));
        var saved = Store.FromJson<AppConfig>(Store.ToJson(AppConfig.CreateDefault()));
        Check("the new settings start with sensible defaults", saved.LiveWatch && saved.WatchMisses == 2 && !saved.QuietHours && saved.QuietStart == "23:00" && !saved.Welcomed);

        // First run: the welcome is shown and nothing is scanned until it is answered.
        File.Delete(Store.DevicesPath);
        File.Delete(Store.ConfigPath);
        var fresh = new MainViewModel();
        fresh.Start();
        Check("on a first run nothing is scanned until the welcome is answered", fresh.ShowWelcome && !fresh.IsScanning && fresh.Level == "WELCOME" && fresh.PcRows.Count == 0);
        fresh.SetDiscordWebhook = "https://example.com/not-discord";
        fresh.FinishWelcomeCommand.Execute(null);
        Check("a bad webhook on the welcome screen is explained, and it stays open", fresh.ShowWelcome && fresh.WelcomeStatus.Contains("NOT A DISCORD WEBHOOK") && !fresh.IsScanning);
        fresh.Shutdown();
    }
}

static partial class Tests
{
    static byte[] FakeProgram(string marker)
    {
        var bytes = new byte[4096];
        bytes[0] = (byte)'M'; bytes[1] = (byte)'Z';
        Encoding.ASCII.GetBytes(marker).CopyTo(bytes, 64);
        return bytes;
    }

    static string MakeZip(string path, params object[] nameThenBytes)
    {
        if (File.Exists(path)) File.Delete(path);
        using (var stream = new FileStream(path, FileMode.CreateNew))
        using (var zip = new ZipArchive(stream, ZipArchiveMode.Create))
        {
            for (int i = 0; i + 1 < nameThenBytes.Length; i += 2)
            {
                ZipArchiveEntry entry = zip.CreateEntry((string)nameThenBytes[i]);
                byte[] content = (byte[])nameThenBytes[i + 1];
                using (Stream output = entry.Open()) output.Write(content, 0, content.Length);
            }
        }
        return path;
    }

    static void UpdateInstall()
    {
        const string baseUrl = "https://github.com/sivadyt/SecHUD/releases/download/v0.9.0/";
        string digest = new string('a', 64);
        string json = "{\"tag_name\":\"v0.9.0\",\"html_url\":\"https://github.com/sivadyt/SecHUD/releases/tag/v0.9.0\",\"body\":\"New things.\",\"draft\":false,\"prerelease\":false,\"assets\":["
            + "{\"name\":\"SecHUD-v0.9.0.sha256.txt\",\"size\":85,\"digest\":\"sha256:" + new string('b', 64) + "\",\"browser_download_url\":\"" + baseUrl + "SecHUD-v0.9.0.sha256.txt\"},"
            + "{\"name\":\"SecHUD-v0.9.0.zip\",\"size\":430666,\"digest\":\"sha256:" + digest + "\",\"browser_download_url\":\"" + baseUrl + "SecHUD-v0.9.0.zip\"}]}";
        UpdateInfo info = Updater.ParseRelease(json, new Version(0, 8, 0));
        Check("a release's zip and checksum are found by their exact names", info != null && info.CanInstall && info.ZipUrl == baseUrl + "SecHUD-v0.9.0.zip" && info.HashUrl == baseUrl + "SecHUD-v0.9.0.sha256.txt" && info.Digest == digest);

        UpdateInfo elsewhere = Updater.ParseRelease(json.Replace("https://github.com/sivadyt/SecHUD/releases/download/", "https://evil.example/sivadyt/SecHUD/releases/download/"), new Version(0, 8, 0));
        UpdateInfo noZip = Updater.ParseRelease(json.Replace("SecHUD-v0.9.0.zip\",\"size", "Something-else.zip\",\"size"), new Version(0, 8, 0));
        UpdateInfo noChecksum = Updater.ParseRelease("{\"tag_name\":\"v0.9.0\",\"draft\":false,\"prerelease\":false,\"assets\":[{\"name\":\"SecHUD-v0.9.0.zip\",\"browser_download_url\":\"" + baseUrl + "SecHUD-v0.9.0.zip\"}]}", new Version(0, 8, 0));
        Check("a download from anywhere but this project's releases is never installed", elsewhere != null && !elsewhere.CanInstall && elsewhere.ZipUrl == "" && noZip != null && !noZip.CanInstall);
        Check("a release with no checksum is not installed by itself", noChecksum != null && noChecksum.ZipUrl.Length > 0 && !noChecksum.CanInstall);
        Check("download addresses are held to this project's release files",
            Updater.SafeDownloadUrl(baseUrl + "SecHUD-v0.9.0.zip") == baseUrl + "SecHUD-v0.9.0.zip"
            && Updater.SafeDownloadUrl("http://github.com/sivadyt/SecHUD/releases/download/v0.9.0/x.zip") == ""
            && Updater.SafeDownloadUrl("https://github.com/someone-else/SecHUD/releases/download/v0.9.0/x.zip") == ""
            && Updater.SafeDownloadUrl("https://github.com.evil.example/sivadyt/SecHUD/releases/download/v0.9.0/x.zip") == ""
            && Updater.SafeDownloadUrl("https://github.com/sivadyt/SecHUD/archive/main.zip") == ""
            && Updater.SafeDownloadUrl("https://user@github.com/sivadyt/SecHUD/releases/download/v0.9.0/x.zip") == ""
            && Updater.SafeDownloadUrl("https://github.com/sivadyt/SecHUD/releases/download/v0.9.0/x.zip?to=elsewhere") == ""
            && Updater.SafeDownloadUrl("https://github.com:8443/sivadyt/SecHUD/releases/download/v0.9.0/x.zip") == ""
            && Updater.SafeDownloadUrl(null) == "" && Updater.SafeDownloadUrl("") == "");

        string upper = new string('A', 60) + "0f9E";
        Check("a checksum file is read whatever its layout", Updater.ParseHash(upper + "  SecHUD-v0.9.0.zip\r\n") == upper.ToLowerInvariant() && Updater.ParseHash(" " + upper + " *file") == upper.ToLowerInvariant()
            && Updater.ParseHash("not a hash") == "" && Updater.ParseHash(new string('a', 63)) == "" && Updater.ParseHash(new string('g', 64)) == "" && Updater.ParseHash(null) == "");

        string scratch = Path.Combine(Store.Dir, "update-test");
        if (Directory.Exists(scratch)) Directory.Delete(scratch, true);
        Directory.CreateDirectory(scratch);
        string abc = Path.Combine(scratch, "abc.txt");
        File.WriteAllText(abc, "abc");
        Check("SHA-256 is computed correctly", Updater.Sha256File(abc) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

        // A release zip with the real files plus things that have no business being there.
        byte[] newExe = FakeProgram("new program");
        string zip = MakeZip(Path.Combine(scratch, "release.zip"),
            "SecHUD.exe", newExe, "README.md", Encoding.UTF8.GetBytes("new readme"),
            "../escape.txt", Encoding.UTF8.GetBytes("x"), "..\\escape2.txt", Encoding.UTF8.GetBytes("x"),
            "sub/SecHUD.exe", FakeProgram("wrong one"), "extra.dll", new byte[10], "sechud.EXE", FakeProgram("duplicate"));
        string unpacked = Path.Combine(scratch, "unpacked");
        string error;
        bool unpackedOk = Updater.Unpack(zip, unpacked, out error);
        Check("only the program's own files are taken out of the zip", unpackedOk && Directory.GetFiles(unpacked).Select(Path.GetFileName).OrderBy(n => n).SequenceEqual(new[] { "README.md", "SecHUD.exe" })
            && File.ReadAllBytes(Path.Combine(unpacked, "SecHUD.exe")).SequenceEqual(newExe) && Directory.GetDirectories(unpacked).Length == 0
            && !File.Exists(Path.Combine(scratch, "escape.txt")) && !File.Exists(Path.Combine(scratch, "escape2.txt")));
        string noExe = MakeZip(Path.Combine(scratch, "no-exe.zip"), "README.md", Encoding.UTF8.GetBytes("x"));
        Check("a zip without the program, or a file that is not a zip, is refused", !Updater.Unpack(noExe, Path.Combine(scratch, "u2"), out error) && error.Contains("does not contain")
            && !Updater.Unpack(abc, Path.Combine(scratch, "u3"), out error) && error.Contains("could not be unpacked"));

        Func<string, string> realReader = Updater.VersionReader;
        Func<string, string, long, Action<int>, string> realDownloader = Updater.Downloader;
        try
        {
            Updater.VersionReader = path => "0.9.0.0";
            string exe = Path.Combine(unpacked, "SecHUD.exe");
            bool rightVersion = Updater.VerifyExe(exe, "0.9.0", out error);
            bool wrongVersion = !Updater.VerifyExe(exe, "0.9.1", out error);
            Updater.VersionReader = path => null;
            bool noVersion = !Updater.VerifyExe(exe, "0.9.0", out error);
            Updater.VersionReader = path => "0.9.0.0";
            Check("the new program must be exactly the version the release says", rightVersion && wrongVersion && noVersion && !Updater.VerifyExe(abc, "0.9.0", out error) && error.Contains("not a Windows program"));

            // "Downloads" are served from local files, so nothing here touches the network.
            string served = zip;
            string servedHash = Updater.Sha256File(zip) + "  SecHUD-v0.9.0.zip";
            var asked = new List<string>();
            Updater.Downloader = (url, path, max, progress) =>
            {
                asked.Add(url);
                if (url.EndsWith(".zip")) { File.Copy(served, path, true); if (progress != null) progress(100); }
                else File.WriteAllText(path, servedHash);
                return "";
            };
            var good = new UpdateInfo { Version = "0.9.0", ZipUrl = baseUrl + "SecHUD-v0.9.0.zip", HashUrl = baseUrl + "SecHUD-v0.9.0.sha256.txt", Digest = Updater.Sha256File(zip) };
            var steps = new List<string>();
            string staged;
            bool prepared = Updater.Prepare(good, steps.Add, out staged, out error);
            Check("a release that matches its checksum is downloaded and unpacked", prepared && File.Exists(Path.Combine(staged, "SecHUD.exe")) && asked.Count == 2 && steps.Contains("DOWNLOADING UPDATE 100%") && steps.Contains("CHECKING THE DOWNLOAD..."));

            servedHash = new string('0', 64) + "  SecHUD-v0.9.0.zip";
            bool badFile = !Updater.Prepare(good, null, out staged, out error);
            string badFileError = error;
            servedHash = Updater.Sha256File(zip) + "  SecHUD-v0.9.0.zip";
            var badDigest = new UpdateInfo { Version = "0.9.0", ZipUrl = good.ZipUrl, HashUrl = good.HashUrl, Digest = new string('1', 64) };
            bool badApi = !Updater.Prepare(badDigest, null, out staged, out error);
            Check("a download that does not match either checksum is thrown away", badFile && badFileError.Contains("does not match") && badApi && error.Contains("does not match") && staged == "");

            var wrongPlace = new UpdateInfo { Version = "0.9.0", ZipUrl = "https://evil.example/SecHUD-v0.9.0.zip", Digest = good.Digest };
            int before = asked.Count;
            Check("nothing is fetched for a release from the wrong place, or with no checksum", !Updater.Prepare(wrongPlace, null, out staged, out error) && !Updater.Prepare(new UpdateInfo { Version = "0.9.0", ZipUrl = good.ZipUrl }, null, out staged, out error) && !Updater.Prepare(null, null, out staged, out error) && asked.Count == before);
            Updater.Downloader = (url, path, max, progress) => "could not reach GitHub";
            Check("a failed download is reported, not installed", !Updater.Prepare(good, null, out staged, out error) && error == "could not reach GitHub");

            // The swap: the running program cannot be overwritten, so it is set aside and replaced.
            string app = Path.Combine(scratch, "app");
            Directory.CreateDirectory(app);
            File.WriteAllBytes(Path.Combine(app, "SecHUD.exe"), FakeProgram("old program"));
            File.WriteAllText(Path.Combine(app, "README.md"), "old readme");
            File.WriteAllText(Path.Combine(app, "notes-of-mine.txt"), "mine");
            bool installed = Updater.Install(unpacked, app, out error);
            Check("the new files take the place of the old ones, which are set aside", installed && File.ReadAllBytes(Path.Combine(app, "SecHUD.exe")).SequenceEqual(newExe) && File.ReadAllText(Path.Combine(app, "README.md")) == "new readme"
                && File.ReadAllBytes(Path.Combine(app, "SecHUD.exe.old")).SequenceEqual(FakeProgram("old program")) && File.ReadAllText(Path.Combine(app, "notes-of-mine.txt")) == "mine");
            Check("installing a second time replaces the files set aside earlier", Updater.Install(unpacked, app, out error) && File.ReadAllBytes(Path.Combine(app, "SecHUD.exe.old")).SequenceEqual(newExe));
            Directory.CreateDirectory(Updater.WorkDir);
            Updater.CleanupAfterUpdate(app);
            Check("the next start clears away what the update left behind", !File.Exists(Path.Combine(app, "SecHUD.exe.old")) && !File.Exists(Path.Combine(app, "README.md.old")) && !Directory.Exists(Updater.WorkDir) && File.Exists(Path.Combine(app, "SecHUD.exe")) && File.Exists(Path.Combine(app, "notes-of-mine.txt")));

            // A swap that fails half way puts everything back.
            string app2 = Path.Combine(scratch, "app2");
            Directory.CreateDirectory(app2);
            File.WriteAllBytes(Path.Combine(app2, "SecHUD.exe"), FakeProgram("old program"));
            File.WriteAllText(Path.Combine(app2, "README.md"), "old readme");
            Directory.CreateDirectory(Path.Combine(app2, "LICENSE")); // something in the way
            string staged2 = Path.Combine(scratch, "staged2");
            Directory.CreateDirectory(staged2);
            File.WriteAllBytes(Path.Combine(staged2, "SecHUD.exe"), newExe);
            File.WriteAllText(Path.Combine(staged2, "README.md"), "new readme");
            File.WriteAllText(Path.Combine(staged2, "LICENSE"), "new licence");
            bool failed = !Updater.Install(staged2, app2, out error);
            Check("if the swap fails part way, every file is put back as it was", failed && error.Length > 0 && File.ReadAllText(Path.Combine(app2, "README.md")) == "old readme" && File.ReadAllBytes(Path.Combine(app2, "SecHUD.exe")).SequenceEqual(FakeProgram("old program")) && !File.Exists(Path.Combine(app2, "README.md.old")));
            Check("an update with no program in it is never installed", !Updater.Install(Path.Combine(scratch, "u2"), app2, out error));

            // The button, start to finish.
            Updater.AppDirOverride = app;
            File.WriteAllBytes(Path.Combine(app, "SecHUD.exe"), FakeProgram("old program"));
            servedHash = Updater.Sha256File(zip) + "  SecHUD-v0.9.0.zip";
            Updater.Downloader = (url, path, max, progress) =>
            {
                if (url.EndsWith(".zip")) File.Copy(served, path, true); else File.WriteAllText(path, servedHash);
                return "";
            };

            var vm = new MainViewModel();
            string opened = null, restartPath = null, shown = null, askedQuestion = null;
            vm.PageOpener = url => opened = url;
            vm.ShowMessage = text => shown = text;
            good.Url = "https://github.com/sivadyt/SecHUD/releases/tag/v0.9.0"; good.Notes = "New things.";
            vm.ApplyUpdate(good);
            Check("the button says it will update by itself", vm.UpdateLabel == "UPDATE AVAILABLE: V0.9.0" && vm.UpdateNotes.Contains("closes, updates and opens again by itself"));

            vm.OpenUpdateCommand.Execute(null);
            Check("with no window attached the button opens the download page, as before", opened == good.Url && restartPath == null);

            vm.RestartRequested += path => restartPath = path;
            vm.Ask = question => { askedQuestion = question; return false; };
            opened = null;
            vm.OpenUpdateCommand.Execute(null);
            Check("answering no leaves everything alone", askedQuestion != null && askedQuestion.Contains("version 0.9.0") && !vm.UpdateBusy && restartPath == null && opened == null && File.ReadAllBytes(Path.Combine(app, "SecHUD.exe")).SequenceEqual(FakeProgram("old program")));

            vm.Ask = question => true;
            vm.OpenUpdateCommand.Execute(null);
            for (int i = 0; i < 100 && restartPath == null; i++) Thread.Sleep(50);
            Check("answering yes downloads, installs and asks for the restart", restartPath == Path.Combine(app, "SecHUD.exe") && vm.UpdateLabel == "RESTARTING..." && vm.UpdateBusy && shown == null && File.ReadAllBytes(Path.Combine(app, "SecHUD.exe")).SequenceEqual(newExe));
            vm.OpenUpdateCommand.Execute(null);
            vm.ApplyUpdate(null);
            Check("the button cannot be pressed twice while it is working", vm.UpdateAvailable && vm.UpdateLabel == "RESTARTING...");

            // And when the download is bad: nothing changes, the reason is shown, the page opens.
            File.WriteAllBytes(Path.Combine(app, "SecHUD.exe"), FakeProgram("old program"));
            servedHash = new string('0', 64);
            var vm2 = new MainViewModel();
            string restart2 = null, shown2 = null, opened2 = null;
            vm2.PageOpener = url => opened2 = url;
            vm2.ShowMessage = text => shown2 = text;
            vm2.RestartRequested += path => restart2 = path;
            vm2.Ask = question => true;
            vm2.ApplyUpdate(good);
            vm2.OpenUpdateCommand.Execute(null);
            for (int i = 0; i < 100 && opened2 == null; i++) Thread.Sleep(50);
            Check("a bad download changes nothing, says why, and opens the page instead", restart2 == null && opened2 == good.Url && shown2 != null && shown2.Contains("does not match") && shown2.Contains("Nothing was changed") && !vm2.UpdateBusy
                && vm2.UpdateLabel == "UPDATE AVAILABLE: V0.9.0" && File.ReadAllBytes(Path.Combine(app, "SecHUD.exe")).SequenceEqual(FakeProgram("old program")));
        }
        finally
        {
            Updater.VersionReader = realReader;
            Updater.Downloader = realDownloader;
            Updater.AppDirOverride = null;
        }
    }
}

static partial class Tests
{
    static void TrustNotes()
    {
        string rest;
        Check("the program is picked out of a command line, quoted or not",
            Trust.ExtractPath("\"C:\\Program Files\\Chat\\chat.exe\" --tray", out rest) == "C:\\Program Files\\Chat\\chat.exe" && rest == "--tray"
            && Trust.ExtractPath("C:\\Program Files\\Chat\\chat.exe /min", out rest) == "C:\\Program Files\\Chat\\chat.exe" && rest == "/min"
            && Trust.ExtractPath("rundll32.exe shell32.dll,Control_RunDLL", out rest) == "rundll32.exe" && rest == "shell32.dll,Control_RunDLL"
            && Trust.ExtractPath("notepad", out rest) == "notepad" && rest == ""
            && Trust.ExtractPath("", out rest) == "" && Trust.ExtractPath(null, out rest) == "");
        Check("the path styles Windows services use are understood",
            Trust.ExtractPath("\\??\\C:\\Drivers\\thing.sys", out rest) == "C:\\Drivers\\thing.sys"
            && Trust.ExtractPath("\\SystemRoot\\System32\\drivers\\x.sys", out rest).EndsWith("\\System32\\drivers\\x.sys") && !Trust.ExtractPath("\\SystemRoot\\System32\\drivers\\x.sys", out rest).StartsWith("\\SystemRoot")
            && Trust.ExtractPath("System32\\svchost.exe -k netsvcs", out rest).EndsWith("\\System32\\svchost.exe") && rest == "-k netsvcs");
        Check("unusual places for a startup program are named",
            Trust.LocationWarning("C:\\Users\\ty\\AppData\\Local\\Temp\\x.exe") == "a temp folder" && Trust.LocationWarning("C:\\Users\\ty\\Downloads\\x.exe") == "the Downloads folder"
            && Trust.LocationWarning("C:\\Users\\Public\\x.exe") == "the Public folder" && Trust.LocationWarning("C:\\Users\\ty\\Desktop\\x.exe") == "the Desktop"
            && Trust.LocationWarning("C:\\Program Files\\Chat\\chat.exe") == "" && Trust.LocationWarning("C:\\Windows\\System32\\notepad.exe") == "" && Trust.LocationWarning(null) == "");

        Func<string, SignatureInfo> realReader = Trust.SignatureReader;
        Func<string, bool> realExists = Trust.FileExists;
        Func<string, string> realShortcut = Trust.ShortcutResolver, realDll = Trust.ServiceDllReader, realTask = Trust.TaskActionReader;
        try
        {
            // A made-up PC: which files exist and what their signatures are.
            var signatures = new Dictionary<string, SignatureInfo>(StringComparer.OrdinalIgnoreCase)
            {
                { "C:\\Program Files\\Chat\\chat.exe", new SignatureInfo { State = SignatureInfo.Trusted, Signer = "Chat Company Inc." } },
                { "C:\\Users\\ty\\AppData\\Local\\Temp\\updater.exe", new SignatureInfo { State = SignatureInfo.None } },
                { "C:\\Tools\\hobby.exe", new SignatureInfo { State = SignatureInfo.None } },
                { "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", new SignatureInfo { State = SignatureInfo.Trusted, Signer = "Microsoft Windows" } },
                { "C:\\Program Files\\Patched\\app.exe", new SignatureInfo { State = SignatureInfo.Broken, Signer = "Real Vendor" } },
                { "C:\\Program Files\\Odd\\odd.exe", new SignatureInfo { State = SignatureInfo.Untrusted, Signer = "Self Made" } },
                { "C:\\Users\\ty\\Downloads\\signed.exe", new SignatureInfo { State = SignatureInfo.Trusted, Signer = "Chat Company Inc." } },
                { "C:\\Windows\\System32\\svchost.exe", new SignatureInfo { State = SignatureInfo.Trusted, Signer = "Microsoft Windows" } },
                { "C:\\Windows\\System32\\good.dll", new SignatureInfo { State = SignatureInfo.Trusted, Signer = "Microsoft Windows" } },
                { "C:\\Users\\ty\\AppData\\Local\\Temp\\run.vbs", new SignatureInfo() },
                { "C:\\Scripts\\backup.bat", new SignatureInfo() }
            };
            Trust.FileExists = path => signatures.ContainsKey(path);
            Trust.SignatureReader = path => signatures[path];
            Trust.ShortcutResolver = link => link.EndsWith("chat.lnk") ? "\"C:\\Program Files\\Chat\\chat.exe\" --tray" : "";
            Trust.ServiceDllReader = name => name == "GoodSvc" ? "C:\\Windows\\System32\\good.dll" : "";
            Trust.TaskActionReader = name => name == "\\Updater" ? "\"C:\\Users\\ty\\AppData\\Local\\Temp\\updater.exe\" /silent" : "";
            Trust.ClearCache();

            TrustNote signed = Trust.DescribeCommand("\"C:\\Program Files\\Chat\\chat.exe\" --tray");
            Check("a signed program in a normal place reads as fine, with who signed it", signed.Level == TrustNote.Ok && signed.Text == "Signed by Chat Company Inc., and Windows trusts the signature." && signed.Short == "signed by Chat Company Inc.");

            TrustNote temp = Trust.DescribeCommand("C:\\Users\\ty\\AppData\\Local\\Temp\\updater.exe /silent");
            Check("not signed and in a temp folder is a warning", temp.Level == TrustNote.Warn && temp.Text.StartsWith("Not signed, and it runs from a temp folder.") && temp.Short == "not signed, in a temp folder");

            TrustNote hobby = Trust.DescribeCommand("C:\\Tools\\hobby.exe");
            Check("not signed in an ordinary place is only a caution, and says why", hobby.Level == TrustNote.Caution && hobby.Text.Contains("Many small programs are not") && hobby.Short == "not signed");

            TrustNote shell = Trust.DescribeCommand("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -enc SQBFAFgA");
            Check("PowerShell is never passed off as simply signed by Microsoft", shell.Level == TrustNote.Caution && shell.Text.Contains("runs whatever the rest of the command tells it to") && shell.Text.Contains("Read the command itself") && !shell.Text.StartsWith("Signed by") && shell.Short == "runs a command through powershell.exe");

            TrustNote broken = Trust.DescribeCommand("\"C:\\Program Files\\Patched\\app.exe\"");
            TrustNote untrusted = Trust.DescribeCommand("\"C:\\Program Files\\Odd\\odd.exe\"");
            Check("a broken or untrusted signature is a warning", broken.Level == TrustNote.Warn && broken.Text.Contains("changed after Real Vendor signed it") && untrusted.Level == TrustNote.Warn && untrusted.Text.Contains("Windows does not trust"));

            TrustNote odd = Trust.DescribeCommand("C:\\Users\\ty\\Downloads\\signed.exe");
            Check("signed but running from Downloads is worth a second look", odd.Level == TrustNote.Caution && odd.Text.Contains("the Downloads folder") && odd.Short == "signed by Chat Company Inc., in the Downloads folder");

            TrustNote missing = Trust.DescribeCommand("\"C:\\Gone\\gone.exe\"");
            Check("an entry whose file is gone says so", missing.Level == TrustNote.Caution && missing.Text.Contains("is not there") && missing.Short == "its file is missing" && Trust.DescribeCommand("") == null && Trust.DescribeCommand(null) == null);

            TrustNote script = Trust.DescribeCommand("C:\\Scripts\\backup.bat");
            TrustNote tempScript = Trust.DescribeCommand("\"C:\\Users\\ty\\AppData\\Local\\Temp\\run.vbs\"");
            Check("a script is called a script, and one in a temp folder is a warning", script.Level == TrustNote.Caution && script.Text.StartsWith("A script, not a program") && tempScript.Level == TrustNote.Warn && tempScript.Short == "a script in a temp folder");

            TrustNote viaShortcut = Trust.Describe(new AutorunItem { Kind = "startup", Name = "chat.lnk", Command = "C:\\Users\\ty\\Startup\\chat.lnk" });
            TrustNote deadShortcut = Trust.Describe(new AutorunItem { Kind = "startup", Name = "dead.lnk", Command = "C:\\Users\\ty\\Startup\\dead.lnk" });
            Check("a startup shortcut is judged by the program it points to", viaShortcut.Level == TrustNote.Ok && viaShortcut.Short == "signed by Chat Company Inc." && deadShortcut.Level == TrustNote.Caution);

            TrustNote hosted = Trust.Describe(new AutorunItem { Kind = "service", Name = "GoodSvc", Command = "C:\\Windows\\System32\\svchost.exe -k netsvcs" });
            TrustNote hostedUnknown = Trust.Describe(new AutorunItem { Kind = "service", Name = "MysterySvc", Command = "C:\\Windows\\System32\\svchost.exe -k netsvcs" });
            Check("a service inside the Windows service host is judged by its own file", hosted.Level == TrustNote.Ok && hosted.Text == "Runs inside the Windows service host. Its own file: signed by Microsoft Windows, and Windows trusts the signature." && hostedUnknown.Level == TrustNote.Caution);

            TrustNote task = Trust.Describe(new AutorunItem { Kind = "task", Name = "\\Updater", Command = "" });
            Check("a scheduled task is judged by the program it runs", task.Level == TrustNote.Warn && task.Short == "not signed, in a temp folder" && Trust.Describe(new AutorunItem { Kind = "task", Name = "\\Unknown", Command = "" }) == null && Trust.Describe(null) == null);

            int reads = 0;
            Trust.SignatureReader = path => { reads++; return signatures[path]; };
            Trust.ClearCache();
            var item = new AutorunItem { Kind = "run", Name = "HKCU\\Hobby", Command = "C:\\Tools\\hobby.exe" };
            Trust.Describe(item); Trust.Describe(item); Trust.Describe(item);
            Check("a note is worked out once and then remembered", reads == 1);

            Trust.SignatureReader = path => { throw new InvalidOperationException("boom"); };
            Trust.ClearCache();
            Check("if Windows cannot answer, there is simply no note", Trust.Describe(new AutorunItem { Kind = "run", Name = "HKCU\\X", Command = "C:\\Tools\\hobby.exe" }) == null);
        }
        finally
        {
            Trust.SignatureReader = realReader;
            Trust.FileExists = realExists;
            Trust.ShortcutResolver = realShortcut;
            Trust.ServiceDllReader = realDll;
            Trust.TaskActionReader = realTask;
            Trust.ClearCache();
        }

        if (Path.DirectorySeparatorChar == '\\')
        {
            // The real thing, on real Windows files.
            string notepad = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "notepad.exe");
            SignatureInfo windowsFile = Trust.SignatureReader(notepad);
            Console.WriteLine("        notepad.exe: " + windowsFile.State + " / " + windowsFile.Signer);
            Check("a file that is part of Windows is recognised as signed by Microsoft", windowsFile.State == SignatureInfo.Trusted && windowsFile.Signer.Contains("Microsoft"));

            string self = System.Reflection.Assembly.GetExecutingAssembly().Location;
            SignatureInfo unsignedFile = Trust.SignatureReader(self);
            Check("this test program, which nobody signed, reads as not signed", unsignedFile.State == SignatureInfo.None && unsignedFile.Signer == "");

            TrustNote live = Trust.DescribeCommand("notepad.exe");
            Console.WriteLine("        note for 'notepad.exe': " + (live == null ? "none" : live.Level + " / " + live.Text));
            Check("a bare program name is found and described", live != null && live.Level == TrustNote.Ok && live.Text.StartsWith("Signed by Microsoft"));

            string dotnet = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet", "dotnet.exe");
            if (File.Exists(dotnet))
            {
                SignatureInfo embedded = Trust.SignatureReader(dotnet);
                string tampered = Path.Combine(Store.Dir, "tampered-copy.exe");
                byte[] bytes = File.ReadAllBytes(dotnet);
                bytes[bytes.Length / 2] ^= 0xFF;
                File.WriteAllBytes(tampered, bytes);
                SignatureInfo changed = Trust.SignatureReader(tampered);
                File.Delete(tampered);
                Console.WriteLine("        dotnet.exe: " + embedded.State + " / " + embedded.Signer + "   changed copy: " + changed.State);
                Check("a program with its own signature names its signer", embedded.State == SignatureInfo.Trusted && embedded.Signer.Length > 0);
                Check("changing one byte of a signed program breaks its signature", changed.State == SignatureInfo.Broken || changed.State == SignatureInfo.Untrusted);
            }
        }
    }

    static void GuestDevices()
    {
        const string pc = "B8-27-EB-00-00-03", phone = "DA-A1-19-00-00-07", laptop = "00-0C-29-00-00-08", oldPhone = "DE-00-00-00-00-01";
        Func<string, string> realResolver = Scanner.NameResolver;
        Scanner.NameResolver = ip => "";
        try
        {
            File.Delete(Store.DevicesPath);
            DateTime now = DateTime.Now;
            var config = AppConfig.CreateDefault();
            var events = new List<EventEntry>();
            List<DeviceRecord> devices;
            Scanner.EvaluateLan(config, Seen(pc, "192.168.1.2"), "192.168.1.2", "192.168.1.1", false, events, now, out devices);

            events.Clear();
            CheckRow strict = Scanner.EvaluateLan(config, Seen(pc, "192.168.1.2", phone, "192.168.1.60"), "192.168.1.2", "192.168.1.1", false, events, now, out devices);
            Check("by default a phone with a private address is flagged like any new device", strict.IsAlert && strict.Value == "2 | 1 unknown" && events.Count(e => e.Type == "new-device" && e.Severity == "high") == 1 && !devices.Any(d => d.Guest));

            // Same network, with guest handling switched on.
            File.Delete(Store.DevicesPath);
            config.GuestPrivate = true;
            Scanner.EvaluateLan(config, Seen(pc, "192.168.1.2"), "192.168.1.2", "192.168.1.1", false, events, now, out devices);
            events.Clear();
            CheckRow relaxed = Scanner.EvaluateLan(config, Seen(pc, "192.168.1.2", phone, "192.168.1.60", laptop, "192.168.1.61"), "192.168.1.2", "192.168.1.1", false, events, now, out devices);
            Check("with guests on, the phone is listed quietly and the laptop still alerts", relaxed.IsAlert && relaxed.Value == "3 | 1 unknown | 1 guest"
                && events.Count(e => e.Severity == "high") == 1 && events.Any(e => e.Severity == "high" && e.Msg.Contains("192.168.1.61"))
                && events.Any(e => e.Type == "guest-device" && e.Severity == "info" && e.Msg == "guest device joined: 192.168.1.60 " + phone + " (private address)")
                && devices.First(d => d.Mac == phone).Guest && !devices.First(d => d.Mac == laptop).Guest && !devices.First(d => d.Mac == phone).Approved);

            events.Clear();
            CheckRow approveAll = Scanner.EvaluateLan(config, Seen(pc, "192.168.1.2", phone, "192.168.1.60", laptop, "192.168.1.61"), "192.168.1.2", "192.168.1.1", true, events, now, out devices);
            Check("Approve all accepts what was flagged and leaves guests as guests", !approveAll.IsAlert && approveAll.Value == "3 | 0 unknown | 1 guest" && devices.First(d => d.Mac == laptop).Approved && !devices.First(d => d.Mac == phone).Approved);

            // A guest from two weeks ago that never came back, and one the owner approved.
            devices.Add(new DeviceRecord { Mac = oldPhone, Ip = "192.168.1.90", Name = "", Approved = false, FirstSeen = now.AddDays(-20).ToString("s"), LastSeen = now.AddDays(-14).ToString("s") });
            devices.First(d => d.Mac == phone).Approved = true;
            Store.Save(Store.DevicesPath, devices);
            CheckRow pruned = Scanner.EvaluateLan(config, Seen(pc, "192.168.1.2"), "192.168.1.2", "192.168.1.1", false, events, now, out devices);
            Check("a guest that has not been back for a week drops off the list", !devices.Any(d => d.Mac == oldPhone) && pruned.Value == "1 | 0 unknown");
            Check("an approved phone is a known device, not a guest, and is kept", devices.Any(d => d.Mac == phone && d.Approved && !d.Guest));

            devices.Add(new DeviceRecord { Mac = oldPhone, Ip = "192.168.1.90", Name = "", Approved = false, LastSeen = now.AddDays(-14).ToString("s") });
            Store.Save(Store.DevicesPath, devices);
            Scanner.EvaluateLan(config, null, null, null, false, events, now, out devices);
            Check("nothing is dropped while this PC is off the network", devices.Any(d => d.Mac == oldPhone));
            config.GuestPrivate = false;
            CheckRow strictAgain = Scanner.EvaluateLan(config, Seen(pc, "192.168.1.2"), "192.168.1.2", "192.168.1.1", false, events, now, out devices);
            Check("switching guests off flags them again and keeps them listed", strictAgain.IsAlert && strictAgain.Value == "1 | 1 unknown" && devices.Any(d => d.Mac == oldPhone && !d.Guest));

            var vm = new MainViewModel();
            var apply = typeof(MainViewModel).GetMethod("Apply", BindingFlags.NonPublic | BindingFlags.Instance);
            ScanResult result = SampleResult();
            result.NewEvents.Clear();
            result.Devices.First(d => !d.Approved).Guest = true;
            result.Autoruns[0].Note = new TrustNote { Level = TrustNote.Warn, Text = "Not signed, and it runs from a temp folder.", Short = "not signed, in a temp folder" };
            apply.Invoke(vm, new object[] { result });
            Check("the window shows GUEST and does not count it as unknown", vm.Devices[0].Status == "GUEST" && vm.DeviceSummary == "DEVICES (3)");
            Check("a new startup item shows its note, and an approved one does not", vm.Autoruns[0].HasNote && vm.Autoruns[0].Note == "NOT SIGNED, AND IT RUNS FROM A TEMP FOLDER." && vm.Autoruns[0].NoteLevel == "warn" && !vm.Autoruns[1].HasNote);

            ScanResult later = SampleResult();
            later.NewEvents.Clear();
            later.Devices.RemoveAll(d => !d.Approved);
            apply.Invoke(vm, new object[] { later });
            Check("a device dropped from the list leaves the window too", vm.Devices.Count == 2 && vm.DeviceSummary == "DEVICES (2)");
        }
        finally
        {
            Scanner.NameResolver = realResolver;
        }
    }

    static void WeeklySummary()
    {
        var now = new DateTime(2026, 11, 18, 18, 0, 0);
        Func<int, string, string, string, EventEntry> ev = (daysAgo, type, severity, msg) => new EventEntry { Ts = now.AddDays(-daysAgo).ToString("s"), Type = type, Severity = severity, Msg = msg };
        var events = new List<EventEntry>
        {
            ev(1, "new-device", "high", "new device 192.168.1.47"), ev(2, "new-device", "high", "new device 192.168.1.48"),
            ev(3, "new-autorun", "high", "new run autorun: HKCU\\X"), ev(4, "detection", "high", "new local user account: x"),
            ev(5, "mystery", "high", "something else"), ev(1, "approve", "info", "approved device"), ev(1, "level", "info", "status changed"),
            ev(9, "new-device", "high", "too old to count"), new EventEntry { Ts = "not a date", Type = "new-device", Severity = "high" }, null
        };
        var devices = new List<DeviceRecord>
        {
            new DeviceRecord { Mac = "B8-27-EB-00-00-01", Approved = true, LastSeen = now.AddDays(-1).ToString("s") },
            new DeviceRecord { Mac = "B8-27-EB-00-00-02", Approved = true, LastSeen = now.AddDays(-30).ToString("s") },
            new DeviceRecord { Mac = "B8-27-EB-00-00-03", Approved = false, LastSeen = now.ToString("s") },
            new DeviceRecord { Mac = "DA-00-00-00-00-04", Approved = false, Guest = true, LastSeen = now.ToString("s") }
        };
        string busy = Summary.Build(events, devices, "ELEVATED", 1, now, "TYSPC", "0.8.3");
        Check("the weekly summary counts the week's alerts by kind", busy.StartsWith("SecHUD weekly summary for TYSPC (Nov 11 to Nov 18)") && busy.Contains("Status now: ELEVATED")
            && busy.Contains("Alerts this week: 5 (2 new devices, 1 new startup item, 1 detection, 1 other)"));
        Check("it says what is still waiting, and how many devices were around", busy.Contains("Waiting for you: 1 open detection, 1 unknown device") && busy.Contains("Devices: 2 known, 3 seen this week") && busy.EndsWith("SecHUD 0.8.3 is running and watching.") && !busy.Contains("quiet week"));

        string quiet = Summary.Build(new List<EventEntry>(), devices.Take(2).ToList(), "NOMINAL", 0, now, "TYSPC", "0.8.3");
        Check("a quiet week says so in plain words", quiet.Contains("Alerts this week: 0") && !quiet.Contains("Alerts this week: 0 (") && quiet.Contains("Waiting for you: nothing") && quiet.Contains("A quiet week. Nothing new showed up.")
            && Summary.Build(null, null, null, 0, now, "PC", "1.0.0").Contains("Status now: unknown"));

        DateTime utc = now.ToUniversalTime();
        Check("the summary is due after seven days, not before", Summary.IsDue(utc.AddDays(-8).ToString("s") + "Z", utc) && Summary.IsDue(utc.AddDays(-7).ToString("s") + "Z", utc) && !Summary.IsDue(utc.AddDays(-6).ToString("s") + "Z", utc)
            && Summary.IsDue("", utc) && Summary.IsDue(null, utc) && Summary.IsDue("garbage", utc));

        // In the window: the first look only starts the clock.
        File.Delete(Store.SummaryPath);
        var vm = new MainViewModel();
        var apply = typeof(MainViewModel).GetMethod("Apply", BindingFlags.NonPublic | BindingFlags.Instance);
        var posted = new List<string>();
        vm.DiscordPoster = (hook, text) => posted.Add(text);
        vm.MaybeSendWeeklySummary(DateTime.Now);
        bool nothingBeforeScan = posted.Count == 0 && !File.Exists(Store.SummaryPath);

        ScanResult result = SampleResult();
        result.NewEvents.Clear();
        result.Config.DiscordWebhookProtected = Secrets.Protect("https://discord.com/api/webhooks/1/abc");
        apply.Invoke(vm, new object[] { result });
        vm.MaybeSendWeeklySummary(DateTime.Now.AddMinutes(11));
        Check("the first week only starts the clock", nothingBeforeScan && posted.Count == 0 && File.Exists(Store.SummaryPath));

        vm.MaybeSendWeeklySummary(DateTime.Now.AddDays(3));
        bool notYet = posted.Count == 0;
        vm.MaybeSendWeeklySummary(DateTime.Now.AddDays(7).AddHours(1));
        Check("a week later it is sent, once", notYet && posted.Count == 1 && posted[0].StartsWith("SecHUD weekly summary for") && posted[0].Contains("Status now: ELEVATED"));
        vm.MaybeSendWeeklySummary(DateTime.Now.AddDays(7).AddHours(2));
        vm.MaybeSendWeeklySummary(DateTime.Now.AddDays(8));
        Check("and not again until another week has passed", posted.Count == 1);

        result.Config.WeeklySummary = false;
        vm.MaybeSendWeeklySummary(DateTime.Now.AddDays(30));
        result.Config.WeeklySummary = true;
        result.Config.QuietHours = true; result.Config.QuietStart = "00:00"; result.Config.QuietEnd = "23:59";
        vm.MaybeSendWeeklySummary(DateTime.Now.Date.AddDays(40).AddHours(12));
        Check("it respects the off switch and quiet hours", posted.Count == 1);

        result.Config.QuietHours = false;
        vm.SendSummaryCommand.Execute(null);
        Check("Send summary now sends it straight away", posted.Count == 2 && vm.SettingsStatus.StartsWith("SUMMARY SENT"));
        var saved = Store.FromJson<AppConfig>(Store.ToJson(AppConfig.CreateDefault()));
        Check("guests are off and the weekly summary is on unless you change them", !saved.GuestPrivate && saved.GuestDays == 7 && saved.WeeklySummary);
    }
}

static partial class Tests
{
    static void IgnoredPrograms()
    {
        const string plex = "C:\\Program Files\\Plex\\Plex Media Server\\Plex Media Server.exe";
        const string fake = "C:\\Users\\ty\\AppData\\Local\\Temp\\Plex Media Server.exe";
        var config = AppConfig.CreateDefault();
        bool emptyByDefault = config.TrustedPrograms.Count == 0 && !Scanner.IsTrustedProgram(config, plex);
        config.TrustedPrograms.Add(plex);
        Check("an ignored program is recognised by its full path, whatever the letter case", emptyByDefault && Scanner.IsTrustedProgram(config, plex) && Scanner.IsTrustedProgram(config, plex.ToUpperInvariant()) && Scanner.IsTrustedProgram(config, "\"" + plex + "\""));
        Check("a program that only borrows the name, from another folder, is not ignored", !Scanner.IsTrustedProgram(config, fake) && !Scanner.IsTrustedProgram(config, "Plex Media Server.exe") && !Scanner.IsTrustedProgram(config, "") && !Scanner.IsTrustedProgram(config, null) && !Scanner.IsTrustedProgram(null, plex));

        config.TrustedPrograms.AddRange(new[] { "  \"" + plex + "\"  ", "", null, plex.ToLowerInvariant(), "C:\\Games\\launcher.exe" });
        config.Normalize();
        var roundTrip = Store.FromJson<AppConfig>(Store.ToJson(config));
        Check("the ignored list is tidied and saved with the settings", config.TrustedPrograms.Count == 2 && roundTrip.TrustedPrograms.Count == 2 && roundTrip.TrustedPrograms.Contains("C:\\Games\\launcher.exe"));
        var older = Store.FromJson<AppConfig>("{\"scanSeconds\":120}");
        older.Normalize();
        Check("settings from an older version load with nothing ignored", older.TrustedPrograms != null && older.TrustedPrograms.Count == 0);

        // In the window.
        Func<string, SignatureInfo> realReader = Trust.SignatureReader;
        Func<string, bool> realExists = Trust.FileExists;
        try
        {
            Trust.FileExists = path => true;
            Trust.SignatureReader = path => new SignatureInfo { State = SignatureInfo.Trusted, Signer = "Plex, Inc." };
            Trust.ClearCache();
            File.Delete(Store.ConfigPath);

            var vm = new MainViewModel();
            var apply = typeof(MainViewModel).GetMethod("Apply", BindingFlags.NonPublic | BindingFlags.Instance);
            ScanResult result = SampleResult();
            result.NewEvents.Clear();
            result.Ports.Clear();
            result.Ports.Add(new PortInfo { Port = 445, Process = "System", Path = "" });
            result.Ports.Add(new PortInfo { Port = 32400, Process = "Plex Media Server", Path = plex });
            result.Ports.Add(new PortInfo { Port = 32401, Process = "Plex Media Server", Path = plex, IsNew = true, Note = new TrustNote { Level = TrustNote.Ok, Text = "Signed by Plex, Inc., and Windows trusts the signature.", Short = "signed by Plex, Inc." } });
            result.Ports.Add(new PortInfo { Port = 8080, Process = "launcher", Path = "C:\\Games\\launcher.exe" });
            apply.Invoke(vm, new object[] { result });

            PortViewModel flagged = vm.Ports.First(p => p.Port == 32401);
            Check("a flagged port says who is behind it and offers to ignore the program", flagged.IsNew && flagged.CanTrustFlagged && !flagged.CanTrustQuiet && flagged.HasNote && flagged.Note.StartsWith("SIGNED BY PLEX") && !vm.Ports.First(p => p.Port == 445).CanTrust);
            Check("every other program Windows can name has a quiet Ignore button too", vm.Ports.First(p => p.Port == 32400).CanTrustQuiet && !vm.Ports.First(p => p.Port == 32400).CanTrustFlagged && vm.Ports.First(p => p.Port == 8080).CanTrustQuiet);
            Check("Settings lists every program with a port open, with its ports", vm.NoIgnoredPrograms && vm.ListeningPrograms.Count == 2 && vm.ListeningPrograms.Any(p => p.Name == "PLEX MEDIA SERVER.EXE" && p.Detail == "PORTS 32400, 32401") && vm.ListeningPrograms.Any(p => p.Name == "LAUNCHER.EXE" && p.Detail == "PORT 8080"));

            string asked = null;
            vm.Confirm = question => { asked = question; return false; };
            vm.ListeningPrograms.First(p => p.Name.StartsWith("PLEX")).ActionCommand.Execute(null);
            Check("pressing Ignore asks first, and shows who signed the program", asked != null && asked.Contains(plex) && asked.Contains("Signed by Plex, Inc.") && asked.Contains("Only this exact file is ignored") && vm.NoIgnoredPrograms && Store.LoadConfig().TrustedPrograms.Count == 0);

            vm.Confirm = question => true;
            vm.ListeningPrograms.First(p => p.Name.StartsWith("PLEX")).ActionCommand.Execute(null);
            for (int i = 0; i < 100 && vm.IgnoredPrograms.Count == 0; i++) Thread.Sleep(50);
            Check("answering yes ignores it: saved, listed, and no longer offered", Store.LoadConfig().TrustedPrograms.SequenceEqual(new[] { plex }) && vm.IgnoredPrograms.Count == 1 && vm.IgnoredPrograms[0].Path == plex && !vm.NoIgnoredPrograms
                && vm.ListeningPrograms.Count == 1 && vm.ListeningPrograms[0].Name == "LAUNCHER.EXE");
            Check("its rows change at once: no flag, no button, marked as ignored", vm.Ports.Where(p => p.Port == 32400 || p.Port == 32401).All(p => !p.IsNew && !p.CanTrust && p.Ignored && p.Process.EndsWith("(IGNORED)")) && vm.PortSummary == "PORTS (4)" && vm.Ports.First(p => p.Port == 8080).CanTrustQuiet);
            Check("the change is logged", vm.Events.Any(e => e.RawMessage == "now ignoring ports opened by " + plex) && vm.FooterNote.StartsWith("IGNORING: "));

            vm.IgnoredPrograms[0].ActionCommand.Execute(null);
            for (int i = 0; i < 100 && vm.IgnoredPrograms.Count > 0; i++) Thread.Sleep(50);
            Check("Stop ignoring takes it off the list and offers it again", Store.LoadConfig().TrustedPrograms.Count == 0 && vm.NoIgnoredPrograms && vm.ListeningPrograms.Count == 2 && vm.Events.Any(e => e.RawMessage == "stopped ignoring ports opened by " + plex));

            // Add a program: browse to one that is not running.
            const string launcher = "C:\\Games\\Other\\other.exe";
            string picked = null;
            vm.PickProgram = () => picked;
            vm.Confirm = question => true;
            vm.AddProgramCommand.Execute(null);
            bool cancelled = Store.LoadConfig().TrustedPrograms.Count == 0;
            picked = launcher;
            vm.AddProgramCommand.Execute(null);
            for (int i = 0; i < 100 && vm.IgnoredPrograms.Count == 0; i++) Thread.Sleep(50);
            Check("Add a program ignores one you browse to, and cancelling does nothing", cancelled && Store.LoadConfig().TrustedPrograms.SequenceEqual(new[] { launcher }) && vm.IgnoredPrograms.Count == 1 && vm.IgnoredPrograms[0].Name == "OTHER.EXE");
            vm.AddProgramCommand.Execute(null);
            Thread.Sleep(200);
            Check("adding the same program twice does not list it twice", Store.LoadConfig().TrustedPrograms.Count == 1 && vm.FooterNote.StartsWith("ALREADY IGNORED"));
            vm.IgnoredPrograms[0].ActionCommand.Execute(null);
            for (int i = 0; i < 100 && vm.IgnoredPrograms.Count > 0; i++) Thread.Sleep(50);

            vm.Confirm = question => true;
            vm.TrustProgram(vm.Ports.First(p => p.Port == 445));
            vm.TrustProgram(null);
            Check("a port whose program Windows will not name cannot be ignored by mistake", Store.LoadConfig().TrustedPrograms.Count == 0);
        }
        finally
        {
            Trust.SignatureReader = realReader;
            Trust.FileExists = realExists;
            Trust.ClearCache();
        }
    }
}

static partial class Tests
{
    static void RouterDenyAndIgnore()
    {
        // What this router really sends: a name, but no device.
        var plex1 = new ForwardInfo { Protocol = "TCP", ExternalPort = 17764, InternalClient = "0.0.0.0", InternalPort = 0, Description = "Plex Media Server" };
        var plex2 = new ForwardInfo { Protocol = "TCP", ExternalPort = 17765, InternalClient = "0.0.0.0", InternalPort = 0, Description = "Plex Media Server" };
        var game = new ForwardInfo { Protocol = "UDP", ExternalPort = 9308, InternalClient = "192.168.1.200", InternalPort = 9308, Description = "Game" };
        var nameless = new ForwardInfo { Protocol = "TCP", ExternalPort = 4444, InternalClient = "192.168.1.77", InternalPort = 4444, Description = "" };
        Check("a forward whose device the router hides says so, not 0.0.0.0", plex1.TargetHidden && plex1.TargetText == "not shown by the router" && plex1.Summary == "TCP 17764 (Plex Media Server), the router does not say which device it goes to"
            && !game.TargetHidden && game.TargetText == "192.168.1.200:9308" && game.Summary == "UDP 9308 -> 192.168.1.200:9308 (Game)");

        var config = AppConfig.CreateDefault();
        bool noneAtFirst = !Scanner.MatchesForwardRule(config, plex1);
        ForwardRule byName = Scanner.RuleFor(plex1);
        ForwardRule byDevice = Scanner.RuleFor(game);
        Check("an ignore rule is tied to the device when the router names one", byName.Description == "Plex Media Server" && byName.Client == "" && byDevice.Description == "Game" && byDevice.Client == "192.168.1.200" && Scanner.RuleFor(nameless) == null && Scanner.RuleFor(null) == null);

        config.IgnoredForwards.Add(byName);
        config.IgnoredForwards.Add(byDevice);
        var gameElsewhere = new ForwardInfo { Protocol = "UDP", ExternalPort = 9999, InternalClient = "192.168.1.66", InternalPort = 9999, Description = "Game" };
        Check("a rule matches by name, on any port", noneAtFirst && Scanner.MatchesForwardRule(config, plex1) && Scanner.MatchesForwardRule(config, plex2) && Scanner.MatchesForwardRule(config, new ForwardInfo { Protocol = "TCP", ExternalPort = 1, Description = " plex media server " }));
        Check("a different name, a different device, or no name is still flagged", !Scanner.MatchesForwardRule(config, new ForwardInfo { Description = "Plex Media Server 2" }) && !Scanner.MatchesForwardRule(config, gameElsewhere) && Scanner.MatchesForwardRule(config, game) && !Scanner.MatchesForwardRule(config, nameless) && !Scanner.MatchesForwardRule(null, plex1));

        config.IgnoredForwards.AddRange(new[] { new ForwardRule { Description = "plex media server", Client = "" }, new ForwardRule { Description = "  ", Client = "" }, null });
        config.Normalize();
        var saved = Store.FromJson<AppConfig>(Store.ToJson(config));
        var older = Store.FromJson<AppConfig>("{\"scanSeconds\":120}"); older.Normalize();
        Check("forward rules are tidied, saved, and absent in older settings", config.IgnoredForwards.Count == 2 && saved.IgnoredForwards.Count == 2 && saved.IgnoredForwards[0].Description == "Plex Media Server" && older.IgnoredForwards.Count == 0);

        // In a scan: the baseline holds one Plex forward, then Plex asks for another port.
        if (File.Exists(Store.ForwardsPath)) File.Delete(Store.ForwardsPath);
        var router = new RouterSnapshot { Found = true };
        router.Forwards.Add(plex1);
        var events = new List<EventEntry>();
        Scanner.EvaluateForwards(router, false, events, DateTime.Now, new List<string>(), AppConfig.CreateDefault());
        router.Forwards.Add(plex2);
        router.Forwards.Add(nameless);
        events.Clear();
        CheckRow strict = Scanner.EvaluateForwards(router, false, events, DateTime.Now, new List<string>(), AppConfig.CreateDefault());
        Check("without a rule, each new port Plex asks for is an alert", strict.IsAlert && strict.Value == "3 | 2 new" && events.Any(e => e.Msg == "new port forward on the router: TCP 17765 (Plex Media Server), the router does not say which device it goes to"));

        foreach (ForwardInfo f in router.Forwards) f.IsNew = false;
        events.Clear();
        CheckRow relaxed = Scanner.EvaluateForwards(router, false, events, DateTime.Now, new List<string>(), config);
        Check("with the rule, Plex is quiet and the nameless forward still alerts", relaxed.IsAlert && relaxed.Value == "3 | 1 new" && plex2.Ignored && !plex2.IsNew && nameless.IsNew && events.Count == 1 && events[0].Msg.Contains("TCP 4444"));

        Check("the router's refusals are put in plain words", Upnp.DescribeFault("<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><s:Fault><detail><UPnPError xmlns=\"urn:schemas-upnp-org:control-1-0\"><errorCode>606</errorCode><errorDescription>Action not authorized</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>").Contains("only lets the device that opened a forward close it")
            && Upnp.DescribeFault("<x><errorCode>714</errorCode><errorDescription>NoSuchEntryInArray</errorDescription></x>") == ""
            && Upnp.DescribeFault("<x><errorCode>501</errorCode><errorDescription>Action Failed</errorDescription></x>") == "the router refused (501: Action Failed)"
            && Upnp.DescribeFault("") == "the router did not answer the request" && Upnp.DescribeFault("not xml") == "the router did not answer the request");
        Check("a request that makes no sense never reaches the router", Upnp.DeleteMapping("ICMP", 80) == "that is not a forward that can be closed" && Upnp.DeleteMapping("TCP", 0) == "that is not a forward that can be closed" && Upnp.DeleteMapping("TCP", 70000).Length > 0 && Upnp.DeleteMapping(null, 80).Length > 0);

        // In the window.
        Func<string, int, string> realDeleter = Upnp.Deleter;
        try
        {
            File.Delete(Store.ConfigPath);
            Store.Save(Store.ForwardsPath, new List<string> { plex1.Key, plex2.Key });
            var asked = new List<string>();
            var closed = new List<string>();
            string routerSays = "";
            Upnp.Deleter = (protocol, port) => { closed.Add(protocol + " " + port); return routerSays; };

            var vm = new MainViewModel();
            var apply = typeof(MainViewModel).GetMethod("Apply", BindingFlags.NonPublic | BindingFlags.Instance);
            string shown = null;
            vm.ShowMessage = text => shown = text;
            ScanResult result = SampleResult();
            result.NewEvents.Clear();
            result.Router = new RouterSnapshot { Found = true, ExternalIp = "203.0.113.7" };
            plex2.IsNew = true; plex2.Ignored = false; nameless.IsNew = false;
            result.Router.Forwards.AddRange(new[] { plex1, plex2, nameless });
            apply.Invoke(vm, new object[] { result });

            ForwardViewModel flagged = vm.Forwards[0];
            Check("the Router tab offers Ignore on named forwards and shows hidden devices plainly", flagged.Port == "TCP 17765" && flagged.IsNew && flagged.CanIgnoreFlagged && flagged.Target == "NOT SHOWN BY THE ROUTER"
                && vm.Forwards.First(f => f.Port == "TCP 17764").CanIgnoreQuiet && !vm.Forwards.First(f => f.Port == "TCP 4444").CanIgnore);

            vm.Confirm = question => { asked.Add(question); return false; };
            flagged.DenyCommand.Execute(null);
            flagged.IgnoreCommand.Execute(null);
            Check("Deny and Ignore both ask first, and Ignore is honest about its limit", asked.Count == 2 && asked[0].Contains("Close this port on the router?") && asked[0].Contains("TCP 17765 (Plex Media Server)") && asked[1].Contains("named \"Plex Media Server\"") && asked[1].Contains("anything on your network that names its forward the same way is ignored too")
                && closed.Count == 0 && vm.Forwards.Count == 3 && Store.LoadConfig().IgnoredForwards.Count == 0);

            vm.Confirm = question => true;
            routerSays = "the router refused (501: Action Failed)";
            flagged.DenyCommand.Execute(null);
            for (int i = 0; i < 100 && shown == null; i++) Thread.Sleep(50);
            Check("if the router refuses, the forward stays listed and you are told why", closed.SequenceEqual(new[] { "TCP 17765" }) && shown != null && shown.Contains("The router refused (501: Action Failed).") && vm.Forwards.Count == 3 && Store.Load<List<string>>(Store.ForwardsPath).Count == 2);

            routerSays = "";
            flagged.DenyCommand.Execute(null);
            for (int i = 0; i < 100 && vm.Forwards.Count == 3; i++) Thread.Sleep(50);
            Check("Deny closes the port on the router and takes it off the list and the baseline", closed.Count == 2 && vm.Forwards.Count == 2 && !vm.Forwards.Any(f => f.Port == "TCP 17765") && !Store.Load<List<string>>(Store.ForwardsPath).Contains(plex2.Key)
                && vm.Events.Any(e => e.RawMessage == "denied router forward TCP 17765 (Plex Media Server): closed on the router") && vm.FooterNote.StartsWith("CLOSED ON THE ROUTER"));

            vm.Forwards.First(f => f.Port == "TCP 17764").IgnoreCommand.Execute(null);
            for (int i = 0; i < 100 && vm.IgnoredForwardRules.Count == 0; i++) Thread.Sleep(50);
            ForwardViewModel ignoredRow = vm.Forwards.First(f => f.Port == "TCP 17764");
            Check("Ignore saves the rule, marks the forward, and lists it in Settings", Store.LoadConfig().IgnoredForwards.Count == 1 && ignoredRow.Ignored && !ignoredRow.CanIgnore && ignoredRow.Description.EndsWith("(IGNORED)") && vm.HasIgnoredForwards
                && vm.IgnoredForwardRules[0].Name == "PLEX MEDIA SERVER" && vm.IgnoredForwardRules[0].Detail.Contains("FROM ANY DEVICE") && vm.Events.Any(e => e.RawMessage == "now ignoring router forwards named Plex Media Server"));

            vm.IgnoredForwardRules[0].ActionCommand.Execute(null);
            for (int i = 0; i < 100 && vm.IgnoredForwardRules.Count > 0; i++) Thread.Sleep(50);
            Check("Stop ignoring removes the rule again", Store.LoadConfig().IgnoredForwards.Count == 0 && !vm.HasIgnoredForwards && vm.Forwards.First(f => f.Port == "TCP 17764").CanIgnore);
        }
        finally
        {
            Upnp.Deleter = realDeleter;
        }
    }
}

static partial class Tests
{
    static void WindowsOwnTasks()
    {
        const string folder = "\\SoftLanding\\S-1-5-21-1111111111-2222222222-3333333333-1001\\";
        const string component = "{0358B920-0AC7-461F-98F4-58E32CD89148}";
        const string windowsTool = "C:\\Windows\\SystemApps\\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\\SoftLandingTask.exe";
        Func<string, SignatureInfo> realReader = Trust.SignatureReader;
        Func<string, bool> realExists = Trust.FileExists;
        Func<string> realWindows = Trust.WindowsFolder;
        Func<string, bool> realOverride = Autoruns.UserComOverride;
        try
        {
            var microsoft = new SignatureInfo { State = SignatureInfo.Trusted, Signer = "Microsoft Windows" };
            var signatures = new Dictionary<string, SignatureInfo>(StringComparer.OrdinalIgnoreCase)
            {
                { windowsTool, microsoft },
                { "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", microsoft },
                { "C:\\Windows\\Temp\\dropped.exe", microsoft },
                { "C:\\Windows\\unsigned.exe", new SignatureInfo { State = SignatureInfo.None } },
                { "C:\\Windows\\thirdparty.exe", new SignatureInfo { State = SignatureInfo.Trusted, Signer = "Some Vendor Ltd" } },
                { "C:\\Windows\\tampered.exe", new SignatureInfo { State = SignatureInfo.Broken, Signer = "Microsoft Windows" } },
                { "C:\\Users\\ty\\AppData\\Roaming\\helper.exe", microsoft },
                { "C:\\WindowsFake\\tool.exe", microsoft }
            };
            Trust.WindowsFolder = () => "C:\\Windows";
            Trust.FileExists = path => signatures.ContainsKey(path);
            Trust.SignatureReader = path => signatures[path];
            var replaced = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            Autoruns.UserComOverride = id => replaced.Contains(id);

            Func<string, TaskAction> component5 = id => new TaskAction { Type = 5, ClassId = id };
            Func<string, string, TaskAction> program = (path, args) => new TaskAction { Type = 0, Path = path, Arguments = args };

            Check("the churning Windows tips tasks are recognised by what they do", Autoruns.IsWindowsOwnTask(folder + "SoftLandingTriggerTask-128000000001615609-Render-{897A91CB-9D70-4070-B251-6EFA349DE229}", new[] { component5(component) })
                && Autoruns.IsWindowsOwnTask("\\softlanding\\S-1-5-21-1\\SoftLandingCreativeManagementTask", new[] { program(windowsTool, "") })
                && Autoruns.IsWindowsOwnTask(folder + "Both", new[] { component5(component), program("\"" + windowsTool + "\"", "/run") }));

            Check("only that one folder gets the pass, not a lookalike or any other", !Autoruns.IsWindowsOwnTask("\\SoftLandingX\\Task", new[] { component5(component) }) && !Autoruns.IsWindowsOwnTask("\\Updater", new[] { component5(component) })
                && !Autoruns.IsWindowsOwnTask("\\Other\\SoftLanding\\Task", new[] { component5(component) }) && !Autoruns.IsWindowsOwnTask(null, new[] { component5(component) }) && !Autoruns.IsWindowsOwnTask("", new[] { component5(component) }));

            Check("a task hiding in that folder that runs someone's program is still flagged",
                !Autoruns.IsWindowsOwnTask(folder + "Evil", new[] { program("C:\\Users\\ty\\AppData\\Roaming\\helper.exe", "") })
                && !Autoruns.IsWindowsOwnTask(folder + "Evil", new[] { program("C:\\WindowsFake\\tool.exe", "") })
                && !Autoruns.IsWindowsOwnTask(folder + "Evil", new[] { program("C:\\Windows\\Temp\\dropped.exe", "") })
                && !Autoruns.IsWindowsOwnTask(folder + "Evil", new[] { program("C:\\Windows\\..\\Users\\ty\\AppData\\Roaming\\helper.exe", "") })
                && !Autoruns.IsWindowsOwnTask(folder + "Evil", new[] { program("C:\\Gone\\missing.exe", "") }));
            Check("so is one that uses PowerShell, or a Windows-folder file Microsoft did not sign",
                !Autoruns.IsWindowsOwnTask(folder + "Evil", new[] { program("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "-enc AAAA") })
                && !Autoruns.IsWindowsOwnTask(folder + "Evil", new[] { program("C:\\Windows\\unsigned.exe", "") })
                && !Autoruns.IsWindowsOwnTask(folder + "Evil", new[] { program("C:\\Windows\\thirdparty.exe", "") })
                && !Autoruns.IsWindowsOwnTask(folder + "Evil", new[] { program("C:\\Windows\\tampered.exe", "") }));
            Check("one bad action spoils the whole task, and a task that cannot be read gets no pass",
                !Autoruns.IsWindowsOwnTask(folder + "Mixed", new[] { component5(component), program("C:\\Users\\ty\\AppData\\Roaming\\helper.exe", "") })
                && !Autoruns.IsWindowsOwnTask(folder + "Empty", new TaskAction[0]) && !Autoruns.IsWindowsOwnTask(folder + "Null", null)
                && !Autoruns.IsWindowsOwnTask(folder + "NullAction", new TaskAction[] { null })
                && !Autoruns.IsWindowsOwnTask(folder + "Mail", new[] { new TaskAction { Type = 6 } }) && !Autoruns.IsWindowsOwnTask(folder + "NoId", new[] { component5("") }));

            replaced.Add(component);
            Check("a Windows component this user has swapped for their own is not trusted", !Autoruns.IsWindowsOwnTask(folder + "Hijacked", new[] { component5(component) }));

            Check("only a Microsoft-signed, non-script program inside the Windows folder counts as part of Windows", Trust.IsWindowsOwnProgram("\"" + windowsTool + "\" /x") && !Trust.IsWindowsOwnProgram("C:\\Windows\\thirdparty.exe") && !Trust.IsWindowsOwnProgram("") && !Trust.IsWindowsOwnProgram(null));
            Trust.SignatureReader = path => { throw new InvalidOperationException("boom"); };
            Check("if Windows cannot answer about a file, it is not vouched for", !Trust.IsWindowsOwnProgram(windowsTool));
        }
        finally
        {
            Trust.SignatureReader = realReader;
            Trust.FileExists = realExists;
            Trust.WindowsFolder = realWindows;
            Autoruns.UserComOverride = realOverride;
        }

        if (Path.DirectorySeparatorChar == '\\')
        {
            string notepad = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "notepad.exe");
            string self = System.Reflection.Assembly.GetExecutingAssembly().Location;
            Check("on this PC: Notepad counts as part of Windows, this test program and PowerShell do not", Trust.IsWindowsOwnProgram(notepad) && !Trust.IsWindowsOwnProgram("\"" + self + "\"") && !Trust.IsWindowsOwnProgram("powershell.exe -c x"));
            Check("on this PC: an unused component id has no per-user replacement", !Autoruns.UserComOverride("{00000000-DEAD-BEEF-0000-000000000001}"));
        }
    }
}

/// <summary>Records what setup would do to Windows, without doing it.</summary>
class FakeSetupSystem : ISetupSystem
{
    public List<string> Calls = new List<string>();
    public string Installed = "";
    public void StopRunningApp() { Calls.Add("stop"); }
    public void MakeShortcut(string linkPath, string targetExe, string workingDir) { Calls.Add("shortcut " + linkPath + " -> " + targetExe); }
    public void RemoveShortcut(string linkPath) { Calls.Add("unshortcut " + linkPath); }
    public void RegisterUninstall(string installDir, string version) { Calls.Add("register " + version + " " + installDir); Installed = installDir; }
    public void UnregisterUninstall() { Calls.Add("unregister"); Installed = ""; }
    public void FixStartupEntry(string exePath) { Calls.Add("startup " + exePath); }
    public void RemoveStartupEntry() { Calls.Add("unstartup"); }
    public bool AdminStartLeft;
    public bool RemoveAdminStart() { Calls.Add("unadmin"); return !AdminStartLeft; }
    public void Launch(string exePath) { Calls.Add("launch " + exePath); }
    public string InstalledDir() { return Installed; }
}

static partial class Tests
{
    static void DoorsInPlainWords()
    {
        DoorInfo rdp = Doors.Lookup(3389);
        Check("a common port has a plain name and a verdict", rdp != null && rdp.Name == "Remote Desktop" && rdp.Verdict == Doors.Optional && Doors.Lookup(135).Verdict == Doors.Leave && Doors.Lookup(23).Verdict == Doors.Off);
        Check("a port that is not in the list is not guessed at", Doors.Lookup(31337) == null && Doors.Plain(31337) == "");
        Check("every port the device check probes has an explanation", PortScanner.CommonPorts.Keys.All(port => Doors.Lookup(port) != null));
        Check("no port is listed twice, and every entry is complete", Doors.Known.SelectMany(d => d.Ports).GroupBy(n => n).All(g => g.Count() == 1)
            && Doors.Known.All(d => d.Name.Length > 0 && d.What.Length > 20 && d.Also.Length > 0 && (d.Verdict == Doors.Leave || !string.IsNullOrEmpty(d.HowTo))));

        // The row from a real device: 135 RPC, 139 NETBIOS, 445 SMB, 3389 RDP, 5357 WSD, 32400 PLEX.
        var hits = new[] { 135, 139, 445, 3389, 5357, 32400 }.Select(port => new PortHit { Port = port, Service = PortScanner.CommonPorts[port] }).ToList();
        var router = new RouterSnapshot { Found = true, ExternalIp = "203.0.113.7" };
        List<DoorRow> rows = Doors.Describe(hits, "192.168.1.30", router);
        Check("ports that belong together become one door", rows.Count == 5 && rows.Any(r => r.Name == "File and printer sharing" && r.PortsText == "Ports 139 and 445, also called NetBIOS and SMB"));
        Check("doors worth a look come first, normal ones last", rows[0].Verdict == Doors.Optional && rows[1].Verdict == Doors.Optional && rows.Skip(2).All(r => r.Verdict == Doors.Leave)
            && rows.First(r => r.Name == "Remote Desktop").VerdictText == "Off, unless you use it" && rows.First(r => r.Name == "Windows housekeeping").VerdictText == "Leave it on");
        Check("a door to turn off says how, a door to leave does not", rows.First(r => r.Name == "Remote Desktop").HowTo.Contains("Remote Desktop") && rows.First(r => r.Name == "Windows housekeeping").HowTo == "");
        Check("with no forward on the router it says so, and does not claim more", rows.All(r => !r.Internet && r.Reach == "SecHUD found no door on your router leading to it."));
        Check("the summary counts doors, not ports", Doors.Summary(rows) == "5 doors open, 2 worth a look." && Doors.Summary(new List<DoorRow>()) == "No common doors are open on this device.");

        // Plex asked the router for a port. This router hides where forwards go, so the name is the clue.
        router.Forwards.Add(new ForwardInfo { ExternalPort = 17765, InternalPort = 0, Protocol = "TCP", InternalClient = "0.0.0.0", Description = "Plex Media Server" });
        rows = Doors.Describe(hits, "192.168.1.30", router);
        DoorRow plex = rows.First(r => r.Name == "Plex Media Server");
        Check("a door the internet can reach is one step more serious", plex.Internet && plex.Verdict == Doors.Optional && plex.VerdictText == "Keep it, but home only" && plex.Reach.StartsWith("Reachable from the internet") && plex.HowTo.Contains("Remote Access"));
        router.Forwards.Add(new ForwardInfo { ExternalPort = 3389, InternalPort = 3389, Protocol = "TCP", InternalClient = "192.168.1.30", Description = "" });
        rows = Doors.Describe(hits, "192.168.1.30", router);
        Check("Remote Desktop open to the internet is the first row, and red", rows[0].Name == "Remote Desktop" && rows[0].Verdict == Doors.Off && rows[0].VerdictText == "Close it to the internet");
        Check("a forward to another device does not count", !Doors.Describe(hits, "192.168.1.99", router).First(r => r.Name == "Remote Desktop").Internet);
        Check("among the doors to think about, one the internet can reach comes first", Doors.Describe(hits, "192.168.1.99", router).Select(r => r.Name).Take(3).SequenceEqual(new[] { "Plex Media Server", "File and printer sharing", "Remote Desktop" }));

        rows = Doors.Describe(hits, "192.168.1.30", new RouterSnapshot { Note = "no upnp" });
        Check("when the router did not answer, it says it could not ask", rows.All(r => r.Reach.StartsWith("SecHUD could not ask your router")));
        rows = Doors.Describe(new List<PortHit> { new PortHit { Port = 31337, Service = "" } }, "192.168.1.30", router);
        Check("an unknown port is shown as unknown", rows.Count == 1 && !rows[0].Known && rows[0].Name == "Port 31337" && rows[0].VerdictText == "Check what it is" && rows[0].What.Contains("no plain description"));
        Check("a port on this PC gets one plain line", Doors.Plain(3389).StartsWith("Remote Desktop. ") && Doors.Plain(3389).EndsWith("Off, unless you use it."));
    }

    static void PlainLanguageCards()
    {
        Check("nothing flagged means no cards", Guide.BuildCards(new CardFacts()).Count == 0 && Guide.BuildCards(null).Count == 0);
        Check("the headline counts in words", Guide.Headline(0, true) == "All clear." && Guide.Headline(1, true) == "One thing needs you." && Guide.Headline(2, true) == "Two things need you."
            && Guide.Headline(14, true) == "14 things need you." && Guide.Headline(3, false) == "Running the first scan.");

        // Seven Plex forwards arrive as one card, not seven.
        var facts = new CardFacts();
        for (int port = 17759; port <= 17765; port++)
            facts.NewForwards.Add(new ForwardInfo { ExternalPort = port, Protocol = "TCP", InternalClient = "0.0.0.0", Description = "Plex Media Server", IsNew = true });
        facts.NewForwards.Add(new ForwardInfo { ExternalPort = 4444, Protocol = "TCP", InternalClient = "192.168.1.9", InternalPort = 4444, Description = "", IsNew = true });
        List<AlertCard> cards = Guide.BuildCards(facts);
        AlertCard plex = cards.First(c => c.Title.StartsWith("Plex"));
        Check("forwards with the same name are grouped into one card", cards.Count == 2 && plex.Title == "Plex Media Server has opened 7 ports on your router" && plex.Keys.Count == 7 && plex.Place == "router"
            && plex.What.Contains("17759") && plex.What.Contains("and 17765"));
        Check("the grouped card can close them all, ignore the program, or keep them", plex.Primary == "close" && plex.PrimaryLabel == "Close all 7" && plex.Secondary == "ignore" && plex.SecondaryLabel == "Ignore Plex Media Server" && plex.Third == "approve");
        AlertCard nameless = cards.First(c => c != plex);
        Check("a forward with no name cannot be ignored by name", nameless.Title == "A program opened a port on your router" && nameless.Secondary == "" && nameless.PrimaryLabel == "Close it" && nameless.LookupQuery == "");

        // Startup programs: what SecHUD suggests follows what it found out about the program.
        facts = new CardFacts();
        facts.NewAutoruns.Add(new AutorunItem { Kind = "run", Name = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater", Command = "C:\\Users\\tyisa\\AppData\\Local\\Temp\\updater.exe", IsNew = true,
            Note = new TrustNote { Level = TrustNote.Warn, Text = "not signed, and it runs from a temp folder", Path = "C:\\Users\\tyisa\\AppData\\Local\\Temp\\updater.exe" } });
        facts.NewAutoruns.Add(new AutorunItem { Kind = "service", Name = "PlexUpdateService", Command = "C:\\Program Files\\Plex\\update.exe", IsNew = true,
            Note = new TrustNote { Level = TrustNote.Ok, Text = "Signed by Plex, Inc., and Windows trusts the signature.", Path = "C:\\Program Files\\Plex\\update.exe" } });
        cards = Guide.BuildCards(facts);
        Check("a suspicious startup item is red, comes first, and suggests removing it", cards.Count == 2 && cards[0].Level == "act" && cards[0].Primary == "remove" && cards[0].Secondary == "approve"
            && cards[0].What.StartsWith("\"Updater\" was added") && cards[0].Why == "Not signed, and it runs from a temp folder." && cards[0].Tag == "Act now, on this PC");
        Check("a signed one is yellow and suggests keeping it", cards[1].Level == "caution" && cards[1].Primary == "approve" && cards[1].PrimaryLabel == "It's mine, keep it" && cards[1].What.Contains("a Windows service"));
        Check("the web search uses the program's file name and nothing else", cards[0].LookupQuery == "updater.exe startup" && Guide.LookupUrl(cards[0].LookupQuery) == "https://www.google.com/search?q=updater.exe%20startup" && Guide.LookupUrl("  ") == "");

        string copied = Guide.CopyText(cards[0], "tyisa", "SIVADYT");
        Check("the copied text reads as a question anyone can answer", copied.StartsWith("SecHUD alert: A new program now starts with Windows") && copied.Contains("What happened: ") && copied.Contains("Why it matters: ") && copied.EndsWith("what should I do?"));
        Check("the copied text leaves out the user name", !copied.Contains("tyisa") && copied.Contains("C:\\Users\\(you)\\AppData"));
        Check("addresses, device IDs and the PC name are taken out too", Guide.Scrub("SIVADYT saw 192.168.1.47 (AA-BB-CC-00-00-02) and aa:bb:cc:dd:ee:ff", "tyisa", "SIVADYT") == "(this PC) saw (address hidden) ((device ID hidden)) and (device ID hidden)"
            && Guide.Scrub("ty is typing", "ty", "") == "ty is typing");

        // Many of one kind never flood the screen.
        facts = new CardFacts();
        for (int i = 0; i < 6; i++) facts.NewAutoruns.Add(new AutorunItem { Kind = "task", Name = "\\Vendor\\Task " + i, IsNew = true });
        for (int i = 0; i < 5; i++) facts.UnknownDevices.Add(new DeviceRecord { Mac = "AA-BB-CC-00-01-0" + i, Ip = "192.168.1.5" + i });
        cards = Guide.BuildCards(facts);
        Check("more than three of a kind become one card that opens the list", cards.Count == 2 && cards[0].Kind == "autoruns" && cards[0].Title == "6 new programs now start with Windows" && cards[0].Primary == "show" && cards[0].Show == "autoruns"
            && cards[1].Kind == "devices" && cards[1].Title == "5 new devices joined your network" && cards[1].Show == "devices");

        // Devices, ports, detections and failing checks.
        facts = new CardFacts { Maker = mac => mac.EndsWith("02") ? "APPLE, INC." : "PRIVATE ADDRESS" };
        facts.UnknownDevices.Add(new DeviceRecord { Mac = "AA-BB-CC-00-00-02", Ip = "192.168.1.47", Name = "" });
        facts.UnknownDevices.Add(new DeviceRecord { Mac = "DA-BB-CC-00-00-09", Ip = "192.168.1.48", Name = "Guest phone" });
        facts.NewPorts.Add(new PortInfo { Port = 3389, Process = "svchost", Path = "C:\\Windows\\System32\\svchost.exe", IsNew = true });
        facts.OpenDetections.Add(new EventEntry { Ts = "2026-12-09T03:34:00", Severity = "high", Msg = "new local user account created: backdoor", Technique = "T1136.001" });
        facts.PcRows.Add(new CheckRow("ANTIVIRUS", "Defender | real-time OFF", true, false));
        facts.PcRows.Add(new CheckRow("LISTENING PORTS", "31 | 1 new", true, false));
        facts.NetRows.Add(new CheckRow("LAN DEVICES", "9 | 2 unknown", true, false));
        facts.NetRows.Add(new CheckRow("GATEWAY", "MAC CHANGED", true, false));
        facts.NetRows.Add(new CheckRow("nas", "DOWN", true, false));
        cards = Guide.BuildCards(facts);
        Check("each kind of finding gets a card in plain words", cards.Count == 7
            && cards.Any(c => c.Kind == "device" && c.What == "A device made by Apple, inc. is connected.")
            && cards.Any(c => c.Kind == "device" && c.What.StartsWith("\"Guest phone\" is connected. It uses a made-up hardware address"))
            && cards.Any(c => c.Kind == "port" && c.Title == "svchost opened a new door on this PC" && c.What.Contains("port 3389.") && c.What.Contains("normally Remote Desktop") && c.Secondary == "ignore")
            && cards.Any(c => c.Kind == "detection" && c.What == "New local user account created: backdoor." && c.Why.Contains("ATT&CK T1136.001") && c.Primary == "dismiss"));
        Check("rows that already have their own cards are not repeated", !cards.Any(c => c.Kind == "check" && (c.Keys.Contains("LISTENING PORTS") || c.Keys.Contains("LAN DEVICES"))));
        Check("a failing check with no list behind it still gets a card", cards.Any(c => c.Title == "No antivirus is protecting this PC" && c.Level == "act" && c.Primary == "security")
            && cards.Any(c => c.Title == "Your router looks like a different device" && c.Place == "router" && c.Primary == "approve-all")
            && cards.Any(c => c.Title == "Nas is not answering" && c.Place == "network"));
        Check("red cards come before yellow ones", cards.TakeWhile(c => c.Level == "act").Count() == cards.Count(c => c.Level == "act") && cards[0].Level == "act");
        Check("a device card's details never reach the clipboard as an address", !Guide.CopyText(cards.First(c => c.Kind == "device"), "tyisa", "SIVADYT").Contains("192.168."));

        facts = new CardFacts { Elevated = true };
        facts.NetRows.Add(new CheckRow("LAN DEVICES", "9 | 0 unknown | 1 down", true, false));
        cards = Guide.BuildCards(facts);
        Check("a watched device that went offline gets its own card", cards.Count == 1 && cards[0].Title == "A device you are watching went offline" && cards[0].Show == "devices");
        facts = new CardFacts { Elevated = true };
        Check("flagged with nothing to show still never reads all clear", Guide.BuildCards(facts).Count == 1 && Guide.BuildCards(facts)[0].Title == "Something is flagged");

        // The way in.
        cards = Guide.BuildCards(new CardFacts());
        List<StationInfo> stations = Guide.Stations(cards, true, 11, 1, true, true, 3);
        Check("the way in has four stops, in order", stations.Select(s => s.Name).SequenceEqual(new[] { "Internet", "Router", "Your network", "This PC" }) && stations[0].Level == "idle");
        Check("a calm scan reads clear at every stop", stations.Skip(1).All(s => s.Level == "ok") && stations[1].State == "3 ports open to the internet" && stations[2].State == "11 devices, 1 guest" && stations[3].State == "Watched");
        facts = new CardFacts();
        facts.NewForwards.Add(new ForwardInfo { ExternalPort = 17765, Protocol = "TCP", Description = "Plex Media Server", IsNew = true });
        facts.PcRows.Add(new CheckRow("FIREWALL", "2/3 profiles", true, false));
        stations = Guide.Stations(Guide.BuildCards(facts), true, 11, 0, true, true, 1);
        Check("each stop takes the colour of the worst thing found there", stations[1].Level == "caution" && stations[1].State == "1 port open to the internet. 1 thing needs you" && stations[2].Level == "ok" && stations[3].Level == "act");
        Check("before the first scan nothing is claimed", Guide.Stations(null, false, 0, 0, true, false, 0).Skip(1).All(s => s.Level == "idle" && s.State == "Waiting for the first scan"));
        Check("a router that is not asked, or does not answer, says so", Guide.Stations(null, true, 4, 0, false, false, 0)[1].State == "Not checked, turned off in Settings" && Guide.Stations(null, true, 4, 0, true, false, 0)[1].State == "Did not answer when asked about open ports");
        Check("the line under the headline points at the first card", Guide.Subline(Guide.BuildCards(facts), true, "3:34 PM") == "Start with the one on this PC. Everything else is clear. Last full scan at 3:34 PM."
            && Guide.Subline(new List<AlertCard>(), true, "") == "Nothing new on this PC, your network or your router.");
    }

    static void RecommendedAndCustom()
    {
        AppConfig fresh = AppConfig.CreateNew();
        Check("a new install starts on Recommended", fresh.Mode == AppConfig.ModeRecommended && fresh.MatchesRecommended() && fresh.QuietHours && fresh.LiveWatch && fresh.RecommendedChanges().Count == 0);

        File.Delete(Store.ConfigPath);
        AppConfig first = Store.LoadConfig();
        Check("the first run writes Recommended to disk", first.Mode == AppConfig.ModeRecommended && File.ReadAllText(Store.ConfigPath).Contains("\"mode\": \"recommended\""));

        // A settings file from 0.8 has no mode. Nothing in it may change.
        var old = Store.FromJson<AppConfig>("{\"scanSeconds\": 300, \"liveWatch\": false, \"quietHours\": false, \"guestPrivate\": true}");
        old.Normalize();
        Check("a settings file from an older version is left alone and reads as Custom", old.Mode == AppConfig.ModeCustom && old.ScanSeconds == 300 && !old.LiveWatch && !old.QuietHours && old.GuestPrivate);
        List<string> changes = old.RecommendedChanges();
        Check("switching to Recommended says exactly what would change", changes.Count == 4 && changes.Contains("Turn on live watch for this PC") && changes.Contains("Check the network every 2 minutes (now every 300 seconds)")
            && changes.Any(c => c.StartsWith("Hold small phone alerts overnight")) && changes.Any(c => c.StartsWith("Tell you about every new device")));

        old.TrustedPrograms.Add("C:\\Plex\\plex.exe");
        old.HomeWifiName = "home";
        old.DiscordWebhookProtected = "secret";
        old.ApplyRecommended();
        Check("Recommended turns the watching on and keeps what only you can know", old.MatchesRecommended() && old.LiveWatch && old.ScanSeconds == 120 && old.QuietHours && !old.GuestPrivate
            && old.TrustedPrograms.Count == 1 && old.HomeWifiName == "home" && old.DiscordWebhookProtected == "secret");

        var hand = Store.FromJson<AppConfig>("{\"mode\": \"something else\"}");
        hand.Normalize();
        Check("a mode typed by hand that makes no sense is worked out again", hand.Mode == AppConfig.ModeCustom);

        // In the window.
        File.Delete(Store.ConfigPath);
        AppConfig saved = AppConfig.CreateDefault();
        saved.Welcomed = true; saved.Mode = AppConfig.ModeCustom; saved.LiveWatch = false; saved.ScanSeconds = 600;
        Store.Save(Store.ConfigPath, saved);
        var vm = new MainViewModel();
        typeof(MainViewModel).GetField("config", BindingFlags.NonPublic | BindingFlags.Instance).SetValue(vm, Store.LoadConfig());
        typeof(MainViewModel).GetMethod("LoadSettingsForm", BindingFlags.NonPublic | BindingFlags.Instance).Invoke(vm, null);
        Check("the window shows Custom for hand-set settings, with the real state of each row", vm.IsCustom && !vm.IsRecommended && vm.CustomNote == "This is what you have now" && vm.ModeNote == "Switch to Recommended"
            && vm.PresetRows.First(r => r.Title == "Watch this PC all the time").StateText == "Off" && vm.PresetRows.Any(r => r.Title == "Check the home network every 10 minutes")
            && vm.PresetRows.Last().StateText == "Not set up yet");

        string asked = null;
        vm.Ask = question => { asked = question; return false; };
        vm.UseRecommendedCommand.Execute(null);
        Check("Recommended asks first and lists the changes", asked != null && asked.Contains("- Turn on live watch for this PC") && asked.Contains("stay as they are") && vm.IsCustom && !Store.LoadConfig().LiveWatch);
        vm.Ask = question => true;
        vm.UseRecommendedCommand.Execute(null);
        AppConfig now = Store.LoadConfig();
        Check("answering yes switches, saves and redraws the list", vm.IsRecommended && now.Mode == AppConfig.ModeRecommended && now.LiveWatch && now.ScanSeconds == 120 && vm.SetLiveWatch
            && vm.PresetRows.First(r => r.Title == "Watch this PC all the time").IsOn && vm.ModeNote == "This is what you have now" && vm.SettingsStatus == "Recommended settings are on.");

        vm.UseCustomCommand.Execute(null);
        now = Store.LoadConfig();
        Check("Custom changes nothing but who decides", vm.IsCustom && now.Mode == AppConfig.ModeCustom && now.LiveWatch && now.ScanSeconds == 120 && now.QuietHours);

        vm.UseRecommendedCommand.Execute(null);
        vm.SetLiveWatch = false;
        vm.SaveSettingsCommand.Execute(null);
        Check("saving the full form makes it Custom", Store.LoadConfig().Mode == AppConfig.ModeCustom && !Store.LoadConfig().LiveWatch && vm.IsCustom);

        vm.Ask = question => true;
        vm.UseRecommendedCommand.Execute(null);
        vm.SetDiscordWebhook = "https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_abcdef";
        vm.SavePhoneCommand.Execute(null);
        Check("saving phone alerts keeps Recommended and marks the row on", Store.LoadConfig().Mode == AppConfig.ModeRecommended && vm.IsRecommended && vm.PhoneAlertsOn && vm.PresetRows.Last().StateText == "On" && vm.SetDiscordWebhook == "");
        File.Delete(Store.ConfigPath);
    }

    static void HomeScreen()
    {
        Func<string, int, string> realDeleter = Upnp.Deleter;
        try
        {
            File.Delete(Store.ConfigPath);
            var closed = new List<string>();
            Upnp.Deleter = (protocol, port) => { closed.Add(protocol + " " + port); return ""; };

            var vm = new MainViewModel();
            Check("before the first scan Home says so", vm.HomeTitle == "Running the first scan." && vm.NoCards && vm.Stations.Count == 4 && vm.Stations[3].State == "Waiting for the first scan");

            var apply = typeof(MainViewModel).GetMethod("Apply", BindingFlags.NonPublic | BindingFlags.Instance);
            ScanResult result = SampleResult();
            result.Router.Forwards.Clear();
            for (int port = 17759; port <= 17761; port++)
                result.Router.Forwards.Add(new ForwardInfo { ExternalPort = port, Protocol = "TCP", InternalClient = "0.0.0.0", Description = "Plex Media Server", IsNew = true });
            apply.Invoke(vm, new object[] { result });

            // The sample: one unknown device, one new port (nc on 4444), one new startup item, one detection, three Plex forwards.
            Check("Home shows one placard per finding, and groups the forwards", vm.HasCards && vm.Cards.Count == 5 && vm.HomeTitle == "Five things need you."
                && vm.Cards.Count(c => c.Card.Kind == "forward") == 1 && vm.Cards.First(c => c.Card.Kind == "forward").PrimaryLabel == "Close all 3");
            Check("the red one is first and the headline points at it", vm.Cards[0].Level == "act" && vm.Cards[0].Card.Kind == "detection" && vm.HomeSub.StartsWith("Start with the one on this PC."));
            Check("the way in shows where each one is", vm.Stations[1].Level == "caution" && vm.Stations[2].Level == "caution" && vm.Stations[3].Level == "act" && vm.Stations[3].IsFlagged
                && vm.Stations[1].State == "3 ports open to the internet. 1 thing needs you" && vm.Stations[2].State == "3 devices. 1 thing needs you");
            Check("Earlier shows the newest events as sentences", vm.HasRecent && vm.Recent.Count > 0 && vm.Recent[0].Text == "New local user account created: backdoor." && vm.Recent[0].NeedsYou && vm.Recent[0].Tag == "Needs you");

            // Copy and look up.
            string copied = null; string opened = null;
            vm.CopyToClipboard = text => copied = text;
            vm.PageOpener = address => opened = address;
            CardViewModel port4444 = vm.Cards.First(c => c.Card.Kind == "port");
            port4444.CopyCommand.Execute(null);
            port4444.LookupCommand.Execute(null);
            Check("Copy puts the plain version on the clipboard and says what was left out", copied != null && copied.StartsWith("SecHUD alert: nc opened a new door on this PC") && vm.FooterNote.StartsWith("Copied, with your name, addresses and device IDs left out."));
            Check("Look it up searches for the program and the port, nothing else", opened == "https://www.google.com/search?q=nc%20port%204444" && port4444.HasLookup && !vm.Cards.First(c => c.Card.Kind == "device").HasLookup);

            // More details opens the right list.
            string went = null;
            vm.Navigate = where => went = where;
            vm.Cards.First(c => c.Card.Kind == "autorun").ShowCommand.Execute(null);
            Check("More details opens the matching list", went == "autoruns" && vm.Cards.First(c => c.Card.Kind == "autorun").HasShow);
            vm.GoCommand.Execute("events");
            Check("Open the timeline goes to the timeline", went == "events");

            // Approving from a placard.
            port4444.PrimaryCommand.Execute(null);
            Check("approving from a placard clears it at once", !vm.Ports.First(p => p.Port == 4444).IsNew && vm.Cards.Count == 4 && !vm.Cards.Any(c => c.Card.Kind == "port") && vm.HomeTitle == "Four things need you.");
            vm.Cards.First(c => c.Card.Kind == "detection").PrimaryCommand.Execute(null);
            Check("dismissing a detection from its placard clears it", vm.Cards.Count == 3 && !vm.Cards.Any(c => c.Card.Kind == "detection") && vm.Stations[3].Level == "caution");
            vm.Cards.First(c => c.Card.Kind == "device").PrimaryCommand.Execute(null);
            Check("approving a device from its placard clears it", vm.Cards.Count == 2 && vm.Devices.All(d => d.IsApproved) && vm.Stations[2].Level == "ok");

            // Close all: one question, every port.
            var questions = new List<string>();
            vm.Confirm = question => { questions.Add(question); return false; };
            CardViewModel plex = vm.Cards.First(c => c.Card.Kind == "forward");
            plex.PrimaryCommand.Execute(null);
            Check("Close all asks once, naming every port", questions.Count == 1 && questions[0].StartsWith("Close these 3 ports on the router?") && questions[0].Contains("TCP 17759, TCP 17760, TCP 17761") && closed.Count == 0 && vm.Forwards.Count == 3);
            vm.Confirm = question => true;
            plex.PrimaryCommand.Execute(null);
            // The list empties a moment before the placard, the note and the timeline entry follow, so wait for all of them.
            for (int i = 0; i < 100 && (vm.Forwards.Count > 0 || vm.Cards.Any(c => c.Card.Kind == "forward") || !vm.FooterNote.StartsWith("Closed")
                || !vm.Events.Any(e => (e.RawMessage ?? "").StartsWith("denied 3 router forwards"))); i++) Thread.Sleep(50);
            Check("answering yes closes every one on the router and clears the placard", closed.SequenceEqual(new[] { "TCP 17759", "TCP 17760", "TCP 17761" }) && vm.Forwards.Count == 0
                && !vm.Cards.Any(c => c.Card.Kind == "forward") && vm.FooterNote == "Closed 3 of 3 ports on the router." && vm.Events.Any(e => e.RawMessage.StartsWith("denied 3 router forwards (Plex Media Server)")));

            // The last one: removing a startup item asks first (the removal itself is covered elsewhere).
            string asked = null;
            vm.Confirm = question => { asked = question; return false; };
            CardViewModel startup = vm.Cards.First(c => c.Card.Kind == "autorun");
            Check("with no verdict on the program, keeping is the first button and removing the second", startup.PrimaryLabel == "It's mine, keep it" && startup.SecondaryLabel == "Remove it" && startup.HasSecondary && !startup.HasThird);
            startup.SecondaryCommand.Execute(null);
            Check("Remove it asks before touching Windows", asked != null && asked.StartsWith("Remove this startup item from Windows?") && vm.Cards.Count == 1);
            startup.PrimaryCommand.Execute(null);
            Check("when the last placard goes, Home reads all clear", vm.NoCards && vm.Cards.Count == 0 && vm.HomeTitle == "All clear." && vm.Stations.Skip(1).All(s => s.Level == "ok"));

            // Approve everything asks first.
            string everything = null;
            vm.Ask = question => { everything = question; return false; };
            vm.ApproveEverythingCommand.Execute(null);
            Check("Approve everything asks first", everything != null && everything.StartsWith("Approve everything that is flagged right now?"));

            // Door explanations under a device, and the plain line on this PC's ports.
            string help = null;
            vm.ShowMessage = text => help = text;
            var door = new DoorViewModel(vm, Doors.Describe(new List<PortHit> { new PortHit { Port = 3389, Service = "RDP" } }, "192.168.1.20", result.Router)[0]);
            vm.Devices[0].ShowDoors(new[] { door });
            door.HowToCommand.Execute(null);
            Check("a door under a device explains how to turn it off, and that SecHUD cannot do it there", vm.Devices[0].HasDoors && door.HasHowTo && help != null && help.StartsWith("Remote Desktop (Port 3389, also called RDP)") && help.Contains("cannot change another device"));
            Check("a known port on this PC carries its plain line", vm.Ports.First(p => p.Port == 445).HasPlain && vm.Ports.First(p => p.Port == 445).Plain.StartsWith("File and printer sharing.") && !vm.Ports.First(p => p.Port == 4444).HasPlain);

            Check("times read the way people say them", MainViewModel.FriendlyTime("2026-12-09T15:34:00", new DateTime(2026, 12, 9, 18, 0, 0)) == "3:34 PM"
                && MainViewModel.FriendlyTime("2026-12-08T15:34:00", new DateTime(2026, 12, 9, 18, 0, 0)) == "Yesterday"
                && MainViewModel.FriendlyTime("2026-12-01T15:34:00", new DateTime(2026, 12, 9, 18, 0, 0)) == "Dec 1" && MainViewModel.FriendlyTime("", DateTime.Now) == "");
            Check("the top bar and the footer speak in sentences", vm.LiveShort == "Live watch starts after the first scan" && vm.WatchingText.StartsWith("Watching ") && vm.BuiltText.EndsWith(", built by sivadyt"));
            var liveStatus = typeof(MainViewModel).GetProperty("LiveStatus");
            Func<string, string> shortFor = status => { liveStatus.SetValue(vm, status, null); return vm.LiveShort; };
            Check("the top bar reads the live watch state right, also after a live check has run", shortFor("LIVE WATCH ON") == "Live watch on"
                && shortFor("LIVE WATCH ON | CHECKED 13:50:12 (PORTS)") == "Live watch on"
                && shortFor("LIVE WATCH IS OFF. CHANGES ARE FOUND ON THE NEXT SCAN.") == "Live watch off"
                && shortFor("LIVE WATCH COULD NOT START. CHANGES ARE FOUND ON THE NEXT SCAN.") == "Live watch could not start"
                && shortFor("LIVE WATCH STARTS AFTER THE FIRST SCAN") == "Live watch starts after the first scan");

            // The demo: made-up findings for screenshots, and for the build's check that every screen opens.
            File.Delete(Store.ConfigPath);
            var demo = new MainViewModel();
            demo.LoadDemo();
            Check("the demo shows made-up findings: two placards, the red one first", demo.IsDemo && demo.Cards.Count == 2 && demo.HomeTitle == "Two things need you."
                && demo.Cards[0].Level == "act" && demo.Cards[0].Title == "A new program now starts with Windows" && demo.Cards[0].PrimaryLabel == "Remove it"
                && demo.Cards[1].PrimaryLabel == "Close all 7" && demo.FooterNote.StartsWith("Demo:") && demo.IsRecommended && demo.LiveShort == "Live watch on");
            demo.ScanCommand.Execute(null);
            demo.ApproveAllCommand.Execute(null);
            Check("the demo never scans this PC or the network", demo.Cards.Count == 2 && !demo.IsScanning && demo.Devices.Count == 7);
            demo.DemoShowDoors();
            DeviceViewModel office = demo.Devices.First(d => d.Name == "Office PC");
            Check("the demo's door check is made up too, and shows Plex reachable from the internet", office.HasDoors && office.Doors.Count == 5 && office.OpenPorts == "5 doors open, 3 worth a look."
                && office.Doors.Any(d => d.Name == "Plex Media Server" && d.Internet && d.VerdictText == "Keep it, but home only"));
            demo.Confirm = question => true;
            demo.Cards[0].PrimaryCommand.Execute(null);
            Check("removing in the demo touches nothing in Windows", demo.Cards.Count == 1 && demo.Removed.Count == 0);
            demo.Cards[0].PrimaryCommand.Execute(null);
            for (int i = 0; i < 100 && demo.Forwards.Count(f => f.IsNew) > 0; i++) Thread.Sleep(50);
            Check("closing ports in the demo never reaches a router", closed.Count == 3 && demo.NoCards && demo.HomeTitle == "All clear.");
        }
        finally
        {
            Upnp.Deleter = realDeleter;
            File.Delete(Store.ConfigPath);
        }
    }

    static ToolRun Ran(int exitCode, string output)
    {
        return new ToolRun { Started = true, ExitCode = exitCode, Output = output, Error = "" };
    }

    static void DefenderScans()
    {
        Check("each kind of scan gets the right arguments", Defender.Arguments("quick", null) == "-Scan -ScanType 1" && Defender.Arguments("full", "") == "-Scan -ScanType 2"
            && Defender.Arguments("file", "C:\\Users\\ty\\Downloads\\a b.exe") == "-Scan -ScanType 3 -File \"C:\\Users\\ty\\Downloads\\a b.exe\"" && Defender.Arguments("cancel", null) == "-Scan -Cancel");
        Check("the newest scanner folder wins, by version and not by spelling", Defender.VersionOf("4.18.24090.11-0") > Defender.VersionOf("4.18.2401.7-0") && Defender.VersionOf("junk") == new Version(0, 0));

        // What the scanner prints for a file scan.
        const string clean = "Scan starting...\r\nScan finished.\r\nScanning C:\\Temp\\setup.exe found no threats.\r\n";
        const string dirty = "Scan starting...\r\nScan finished.\r\nScanning C:\\Temp\\bad.exe found 1 threats.\r\n\r\n<===========================LIST OF DETECTED THREATS==========================>\r\n"
            + "----------------------------- Threat information ------------------------------\r\nThreat                  : Virus:DOS/EICAR_Test_File\r\nResources               : 1 total\r\n    file                : C:\\Temp\\bad.exe\r\n";
        VirusScanResult result = Defender.Read("file", "C:\\Temp\\setup.exe", Ran(0, clean));
        Check("a clean file scan says so, and says what clean does not prove", result.Outcome == Defender.Clean && result.Summary == "Defender scanned \"setup.exe\" and found no threats." && result.Advice.Contains("not proof"));
        result = Defender.Read("file", "C:\\Temp\\bad.exe", Ran(2, dirty));
        Check("a threat is named, with where to check what was done about it", result.Outcome == Defender.Found && result.Threats.SequenceEqual(new[] { "Virus:DOS/EICAR_Test_File" })
            && result.Summary == "Defender found a threat in \"bad.exe\": Virus:DOS/EICAR_Test_File." && result.Advice.Contains("Protection history"));
        result = Defender.Read("file", "C:\\Temp\\bad.exe", Ran(0, dirty));
        Check("a threat in the output counts even when the exit code is 0 (found and removed)", result.Outcome == Defender.Found);

        // Seen on a real Windows machine: an excluded file is not scanned at all, and the exit code is still 0.
        const string skipped = "Scan starting...\r\nScan finished.\r\nScanning C:\\Temp\\setup.exe was skipped.\r\n";
        result = Defender.Read("file", "C:\\Temp\\setup.exe", Ran(0, skipped));
        Check("a skipped file is never called clean", result.Outcome == Defender.Skipped && !result.Verified && result.Summary == "Defender skipped \"setup.exe\" and did not check it." && result.Advice.Contains("exclusion list"));

        // Quick and full scans print no verdict, so only the exit code speaks, and it is not over-read.
        result = Defender.Read("quick", "", Ran(0, "Scan starting...\r\nScan finished.\r\n"));
        Check("exit code 0 is reported as nothing left to deal with, not as nothing found", result.Outcome == Defender.Clean && result.Summary == "The quick scan finished. Defender reports nothing that still needs dealing with.");
        result = Defender.Read("full", "", Ran(2, "Scan starting...\r\n"));
        Check("exit code 2 is reported as needs attention, without guessing which kind", result.Outcome == Defender.Unsure && result.Summary.StartsWith("The full scan ended, and Defender says something needs attention") && result.Advice.Contains("Protection history"));

        result = Defender.Read("quick", "", Ran(2, "CmdTool: Failed with hr = 0x80070005. Check C:\\Users\\ty\\AppData\\Local\\Temp\\MpCmdRun.log for more information\r\n"));
        Check("access denied becomes a request for permission", result.Outcome == Defender.Permission);
        result = Defender.Read("quick", "", Ran(2, "CmdTool: Failed with hr = 0x800106BA. Check the log\r\n"));
        Check("a switched-off Defender service is reported as that", result.Outcome == Defender.Unavailable && result.Summary.Contains("switched off"));
        result = Defender.Read("quick", "", Ran(2, "CmdTool: Failed with hr = 0x8050111C.\r\n"));
        Check("any other error keeps its code", result.Outcome == Defender.Failed && result.Summary == "Defender could not finish the scan (error 8050111C).");
        Check("a scanner that never started, or that the user refused, is not a scan result", Defender.Read("quick", "", null).Outcome == Defender.Failed
            && Defender.Read("quick", "", new ToolRun { Started = false, Error = "The operation was canceled by the user." }).Summary == "The scan was not started, because Windows was not given permission."
            && Defender.Read("full", "", new ToolRun { Started = true, TimedOut = true }).Outcome == Defender.Unsure && Defender.Read("quick", "", Ran(5, "")).Outcome == Defender.Failed);

        Func<string> realFinder = Defender.ToolFinder;
        Func<string, string, int, bool, ToolRun> realRunner = Defender.Runner;
        Func<List<AvProduct>> realProducts = Defender.Products;
        try
        {
            var calls = new List<string>();
            Defender.ToolFinder = () => "C:\\Defender\\MpCmdRun.exe";
            Defender.Runner = (exe, arguments, seconds, elevated) => { calls.Add(exe + " " + arguments + (elevated ? " (elevated)" : "")); return Ran(0, clean); };
            Defender.Products = () => new List<AvProduct> { new AvProduct { Name = "Microsoft Defender Antivirus", Enabled = true, UpToDate = true } };
            result = Defender.Scan("file", "C:\\Temp\\setup.exe", false);
            Check("a scan runs the scanner that was found, with the file in quotes", result.Outcome == Defender.Clean && calls.SequenceEqual(new[] { "C:\\Defender\\MpCmdRun.exe -Scan -ScanType 3 -File \"C:\\Temp\\setup.exe\"" }));
            Check("stopping a scan asks Defender to cancel", Defender.Cancel(false) && calls.Last() == "C:\\Defender\\MpCmdRun.exe -Scan -Cancel");

            // An excluded file: checked anyway, without removal, and the exclusion is pointed out.
            calls.Clear();
            Defender.Runner = (exe, arguments, seconds, elevated) => { calls.Add(arguments); return Ran(0, arguments.Contains("-DisableRemediation") ? clean : skipped); };
            result = Defender.Scan("file", "C:\\Temp\\setup.exe", false);
            Check("a file Defender is set to skip is checked anyway", calls.Count == 2 && calls[1].EndsWith(" -DisableRemediation") && result.Outcome == Defender.Clean
                && result.Summary == "Defender is set to skip \"setup.exe\", so SecHUD had it checked anyway: no threats found." && result.Advice.Contains("exclusion list"));
            Defender.Runner = (exe, arguments, seconds, elevated) => Ran(arguments.Contains("-DisableRemediation") ? 2 : 0, arguments.Contains("-DisableRemediation") ? dirty : skipped);
            result = Defender.Scan("file", "C:\\Temp\\bad.exe", false);
            Check("a threat hiding behind an exclusion is found, and the user is told it was not removed", result.Outcome == Defender.Found
                && result.Summary == "Defender is set to skip \"bad.exe\". Checked anyway, it matches Virus:DOS/EICAR_Test_File." && result.Advice.Contains("has not removed it"));
            Defender.Runner = (exe, arguments, seconds, elevated) => Ran(0, skipped);
            Check("if it is skipped even then, that is what is reported", Defender.Scan("file", "C:\\Temp\\setup.exe", false).Outcome == Defender.Skipped);
            Defender.Runner = (exe, arguments, seconds, elevated) => { calls.Add(exe + " " + arguments + (elevated ? " (elevated)" : "")); return Ran(0, clean); };

            calls.Clear();
            Defender.Products = () => new List<AvProduct> { new AvProduct { Name = "Windows Defender", Enabled = false }, new AvProduct { Name = "Norton 360", Enabled = true, UpToDate = true } };
            result = Defender.Scan("quick", "", false);
            Check("with another antivirus in charge, no scan is tried and the user is pointed to it", result.Outcome == Defender.Unavailable && calls.Count == 0
                && result.Summary == "Norton 360 is the antivirus protecting this PC, so Windows has switched Defender's scanner off. Start the scan from Norton 360 instead.");
            Defender.Products = () => { throw new InvalidOperationException("security center is not answering"); };
            Check("Security Center not answering is no reason to refuse", Defender.WhyNot() == "");
            Defender.ToolFinder = () => "";
            Check("no scanner on the PC is said plainly", Defender.WhyNot() == "Microsoft Defender's scanner was not found on this PC.");
        }
        finally
        {
            Defender.ToolFinder = realFinder; Defender.Runner = realRunner; Defender.Products = realProducts;
        }

        // Defender's own reports as placards.
        var facts = new CardFacts();
        facts.OpenDetections.Add(new EventEntry { Ts = "2026-12-09T13:00:00", Severity = "high", Msg = "Defender detected malware: Trojan:Win32/Wacatac.B!ml" });
        facts.OpenDetections.Add(new EventEntry { Ts = "2026-12-09T13:01:00", Severity = "high", Msg = "Defender real-time protection was disabled", Technique = "T1562.001" });
        List<AlertCard> cards = Guide.BuildCards(facts);
        Check("a Defender detection is a red placard that names the threat and sends you to check it", cards.Count == 2 && cards[0].Title == "Windows Defender found a threat" && cards[0].Level == "act"
            && cards[0].What == "Defender detected Trojan:Win32/Wacatac.B!ml on this PC." && cards[0].Primary == "security" && cards[0].Secondary == "dismiss" && cards[0].LookupQuery == "Trojan:Win32/Wacatac.B!ml");
        Check("protection being switched off gets its own words", cards[1].Title == "Defender's live protection was turned off" && cards[1].Primary == "security" && cards[1].SecondaryLabel == "I did this, dismiss");

        // The file behind a finding, for Scan this file and Check the file online.
        facts = new CardFacts();
        facts.NewAutoruns.Add(new AutorunItem { Kind = "run", Name = "HKCU\\Run\\Updater", Command = "updater.exe", IsNew = true, Note = new TrustNote { Level = TrustNote.Warn, Text = "not signed", Path = "C:\\Users\\ty\\AppData\\Local\\Temp\\updater.exe" } });
        facts.NewAutoruns.Add(new AutorunItem { Kind = "task", Name = "\\Vendor\\Task", IsNew = true, Note = new TrustNote { Level = TrustNote.Caution, Text = "runs a script", Path = "powershell" } });
        facts.NewPorts.Add(new PortInfo { Port = 4444, Process = "nc", Path = "C:\\Temp\\nc.exe", IsNew = true });
        facts.NewPorts.Add(new PortInfo { Port = 445, Process = "System", Path = "", IsNew = true });
        cards = Guide.BuildCards(facts);
        Check("a finding carries its program file only when there is a real path", cards.First(c => c.Title.StartsWith("A new program") && c.Level == "act").FilePath == "C:\\Users\\ty\\AppData\\Local\\Temp\\updater.exe"
            && cards.First(c => c.Kind == "autorun" && c.Level == "caution").FilePath == "" && cards.First(c => c.Title.StartsWith("nc ")).FilePath == "C:\\Temp\\nc.exe"
            && cards.First(c => c.Title.StartsWith("System ")).FilePath == "");
        string print = new string('a', 60) + "0f9E";
        Check("the VirusTotal link is built from a fingerprint and nothing else", Guide.VirusTotalUrl(print) == "https://www.virustotal.com/gui/file/" + print.ToLowerInvariant()
            && Guide.VirusTotalUrl("abc") == "" && Guide.VirusTotalUrl(new string('z', 64)) == "" && Guide.VirusTotalUrl(null) == "");

        // On Windows, ask the real scanner about a harmless file. It needs Defender to be present and willing.
        if (Path.DirectorySeparatorChar == '\\')
        {
            string tool = Defender.FindTool();
            string harmless = Path.Combine(Path.GetTempPath(), "sechud-test-" + Guid.NewGuid().ToString("N") + ".txt");
            File.WriteAllText(harmless, "nothing to see here");
            try
            {
                if (tool.Length == 0) Console.WriteLine("SKIP  no Defender scanner on this PC");
                else
                {
                    Func<string, string> oneLine = text => (text ?? "").Replace("\r", "").Replace("\n", " // ");
                    VirusScanResult real = Defender.Scan("file", harmless, false);
                    Console.WriteLine("INFO  real Defender scan of a harmless file: " + real.Outcome + (real.Verified ? " (said by the scanner)" : "") + " | " + real.Summary);
                    Check("a harmless file is never reported as a threat by the real scanner", real.Outcome != Defender.Found && real.Summary.Length > 0);

                    // On the build machine only: the industry's standard harmless test file, which every antivirus
                    // reports as a threat on purpose. It checks the wording for a real detection. Never written on a user's PC.
                    if (Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true")
                    {
                        string testFile = Path.Combine(Path.GetTempPath(), "sechud-eicar-" + Guid.NewGuid().ToString("N") + ".com");
                        try
                        {
                            File.WriteAllText(testFile, "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-" + "ANTIVIRUS-TEST-FILE!$H+H*", System.Text.Encoding.ASCII);
                            ToolRun plain = Defender.RunTool(tool, Defender.Arguments("file", testFile) + " -DisableRemediation", 300, false);
                            Console.WriteLine("INFO  scanner output for the test file: exit " + plain.ExitCode + " [" + oneLine(plain.Output) + "]");
                            VirusScanResult caught = Defender.Read("file", testFile, plain);
                            Console.WriteLine("INFO  read as: " + caught.Outcome + " | " + caught.Summary);
                            if (caught.Outcome == Defender.Found) Check("a real detection is read with the threat's name", caught.Threats.Count > 0 && caught.Summary.Contains(caught.Threats[0]));
                            else Console.WriteLine("SKIP  the build machine's Defender did not flag the test file, so the detection wording was not checked against the real scanner");
                        }
                        catch (Exception ex)
                        {
                            Console.WriteLine("SKIP  the test file could not be written or scanned: " + ex.Message);
                        }
                        finally
                        {
                            try { File.Delete(testFile); } catch { }
                        }
                    }
                }
            }
            finally
            {
                try { File.Delete(harmless); } catch { }
            }
        }
    }

    static void FirstRunReview()
    {
        Check("a new install has not been reviewed, and an older settings file counts as reviewed", !AppConfig.CreateNew().Reviewed && AppConfig.CreateDefault().Reviewed && Store.FromJson<AppConfig>("{\"scanSeconds\": 300}").Reviewed);
        Check("nothing to review gives nothing", Guide.Review(null).Lines.Count == 0);

        var facts = new ReviewFacts
        {
            Devices = new List<DeviceRecord> { new DeviceRecord { Mac = "00-1A-2B-00-00-01", Name = "Router" }, new DeviceRecord { Mac = "00-1A-2B-00-00-02", Name = "" } },
            Ports = new List<PortInfo> { new PortInfo { Port = 135 }, new PortInfo { Port = 139 }, new PortInfo { Port = 445 }, new PortInfo { Port = 3389 }, new PortInfo { Port = 27036, Process = "steam" } },
            Autoruns = new List<AutorunItem>
            {
                new AutorunItem { Kind = "run", Name = "HKCU\\Run\\OneDrive", Note = new TrustNote { Level = TrustNote.Ok, Text = "Signed by Microsoft." } },
                new AutorunItem { Kind = "run", Name = "HKCU\\Run\\Updater", Note = new TrustNote { Level = TrustNote.Warn, Text = "not signed, and it runs from a temp folder" } },
                new AutorunItem { Kind = "task", Name = "\\Vendor\\Helper" }
            },
            Router = new RouterSnapshot { Found = true },
            PcRows = new List<CheckRow> { new CheckRow("FIREWALL", "2/3 profiles", true, false), new CheckRow("ANTIVIRUS", "Defender | on", false, true) }
        };
        for (int port = 17759; port <= 17765; port++) facts.Router.Forwards.Add(new ForwardInfo { ExternalPort = port, Protocol = "TCP", Description = "Plex Media Server" });
        facts.Router.Forwards.Add(new ForwardInfo { ExternalPort = 3074, Protocol = "UDP", Description = "" });

        ReviewSummary review = Guide.Review(facts);
        Check("the review gives the totals in sentences", review.Lines.SequenceEqual(new[]
        {
            "2 devices on your network, 1 without a name.",
            "3 programs and services start with Windows by themselves.",
            "5 ports are open on this PC.",
            "8 ports on your router are open from the internet."
        }));
        Check("a startup item Windows cannot vouch for is listed, a signed one is not", review.Items.Count(i => i.Show == "autoruns") == 1
            && review.Items.Any(i => i.Text == "\"Updater\" starts with Windows. Not signed, and it runs from a temp folder."));
        Check("doors a home PC would normally keep shut are listed once each", review.Items.Count(i => i.Show == "ports") == 2
            && review.Items.Any(i => i.Text == "File and printer sharing is on, on this PC (port 139). Off, unless you use it.")
            && review.Items.Any(i => i.Text == "Remote Desktop is on, on this PC (port 3389). Off, unless you use it."));
        Check("every program with a door from the internet is listed, grouped", review.Items.Count(i => i.Show == "router") == 2
            && review.Items.Any(i => i.Text == "Plex Media Server has 7 ports open from the internet. Keep them only if you use it away from home.")
            && review.Items.Any(i => i.Text == "A program has port 3074 open from the internet. Keep it only if you use it away from home."));
        Check("protection that is off is listed first to fix", review.Items.Any(i => i.Show == "checks" && i.Text.StartsWith("The Windows firewall is partly off (2/3 profiles).")) && !review.Items.Any(i => i.Text.Contains("antivirus")));

        facts.Router = new RouterSnapshot { Note = "no upnp" };
        facts.Autoruns = Enumerable.Range(0, 9).Select(i => new AutorunItem { Kind = "run", Name = "Item " + i, Note = new TrustNote { Level = TrustNote.Warn, Text = "not signed" } }).ToList();
        review = Guide.Review(facts);
        Check("a silent router is said, not counted as zero", review.Lines[3] == "The router did not answer, so SecHUD does not know which ports it has open.");
        Check("a long list is cut short with a count", review.Items.Count(i => i.Show == "autoruns") == Guide.ReviewNamed + 1 && review.Items.Any(i => i.Text == "And 3 more startup items that are worth a look."));
    }

    static void VirusScansInTheWindow()
    {
        Func<string> realFinder = Defender.ToolFinder;
        Func<string, string, int, bool, ToolRun> realRunner = Defender.Runner;
        Func<List<AvProduct>> realProducts = Defender.Products;
        string scratch = Path.Combine(Path.GetTempPath(), "sechud-virus-" + Guid.NewGuid().ToString("N") + ".bin");
        try
        {
            File.Delete(Store.ConfigPath);
            File.Delete(Store.VirusPath);
            File.WriteAllBytes(scratch, new byte[] { 1, 2, 3 });
            var calls = new List<string>();
            Func<bool, ToolRun> answer = elevated => Ran(0, "Scan starting...\r\nScan finished.\r\n");
            Defender.ToolFinder = () => "C:\\Defender\\MpCmdRun.exe";
            Defender.Products = () => new List<AvProduct>();
            Defender.Runner = (exe, arguments, seconds, elevated) => { calls.Add(arguments + (elevated ? " (elevated)" : "")); return answer(elevated); };

            var vm = new MainViewModel();
            var messages = new List<string>();
            vm.ShowMessage = text => messages.Add(text);
            Check("before any scan the virus line says what it uses", vm.CanVirusScan && !vm.VirusBusy && vm.VirusStatus.StartsWith("Uses Microsoft Defender"));

            Action wait = () => { for (int i = 0; i < 200 && vm.VirusBusy; i++) Thread.Sleep(25); };
            vm.QuickVirusScanCommand.Execute(null);
            Check("while a scan runs the buttons are off and the line says so", vm.VirusBusy || vm.VirusStatus.StartsWith("Last scan"));
            wait();
            Check("a quick scan with nothing to report ends quietly", calls.SequenceEqual(new[] { "-Scan -ScanType 1" }) && !vm.VirusBusy && vm.CanVirusScan && messages.Count == 0
                && vm.VirusStatus.StartsWith("Last scan today at ") && vm.VirusStatus.EndsWith("Defender reports nothing that still needs dealing with.") && vm.FooterNote.StartsWith("The quick scan finished."));
            Check("the scan is in the timeline and remembered for next time", vm.Events.Any(e => e.RawMessage.StartsWith("virus scan (quick): The quick scan finished.")) && Store.Load<VirusState>(Store.VirusPath).Outcome == Defender.Clean
                && new MainViewModel().VirusStatus.StartsWith("Last scan today at "));

            // Windows asks for permission on this PC: the user is asked once, then the scan runs with Windows' own prompt.
            calls.Clear();
            answer = elevated => elevated ? Ran(2, "") : Ran(2, "CmdTool: Failed with hr = 0x80070005.\r\n");
            var asked = new List<string>();
            vm.Ask = question => { asked.Add(question); return false; };
            vm.FullVirusScanCommand.Execute(null);
            wait();
            Check("saying no to the permission question starts nothing more", asked.Count == 1 && asked[0].StartsWith("Windows needs your permission to start this scan.") && calls.SequenceEqual(new[] { "-Scan -ScanType 2" })
                && vm.VirusStatus.EndsWith("The scan was not started.") && messages.Last() == "The scan was not started.");
            calls.Clear(); messages.Clear();
            vm.Ask = question => true;
            vm.FullVirusScanCommand.Execute(null);
            wait();
            Check("saying yes runs it again with permission, and a worrying result is shown, not buried", calls.SequenceEqual(new[] { "-Scan -ScanType 2", "-Scan -ScanType 2 (elevated)" })
                && messages.Count == 1 && messages[0].StartsWith("The full scan ended, and Defender says something needs attention") && messages[0].Contains("Protection history")
                && vm.Events.Any(e => e.IsHigh && e.RawMessage.StartsWith("virus scan (full):")));

            // Scan this file, from a placard.
            calls.Clear(); messages.Clear();
            answer = elevated => Ran(0, "Scanning " + scratch + " found no threats.\r\n");
            var card = new AlertCard { Kind = "autorun", FilePath = scratch, Title = "A new program now starts with Windows" };
            var placard = new CardViewModel(vm, card);
            Check("a placard about a program offers the file actions, one without a file does not", placard.HasFile && !new CardViewModel(vm, new AlertCard { Kind = "device" }).HasFile);
            placard.ScanFileCommand.Execute(null);
            wait();
            Check("Scan this file scans that file and always shows the answer", calls.SequenceEqual(new[] { "-Scan -ScanType 3 -File \"" + scratch + "\"" }) && messages.Count == 1
                && messages[0].StartsWith("Defender scanned \"" + Path.GetFileName(scratch) + "\" and found no threats.") && messages[0].Contains("not proof"));

            calls.Clear(); messages.Clear();
            new CardViewModel(vm, new AlertCard { Kind = "autorun", FilePath = scratch + ".gone" }).ScanFileCommand.Execute(null);
            wait();
            Check("a file that is gone is said, and no scan is tried", calls.Count == 0 && messages.Count == 1 && messages[0].StartsWith("That file is not there any more:"));

            // Check the file online: the fingerprint of the bytes 1 2 3, and nothing else.
            string opened = null;
            vm.PageOpener = address => opened = address;
            placard.CheckOnlineCommand.Execute(null);
            for (int i = 0; i < 200 && opened == null; i++) Thread.Sleep(25);
            Check("Check the file online opens VirusTotal with the file's fingerprint only", opened == "https://www.virustotal.com/gui/file/039058c6f2c0cb492c533b0a4d14ef77cc0f78abccced5287d84a1a2011cfb81"
                && vm.FooterNote.StartsWith("Opened VirusTotal for this file's fingerprint. Only the fingerprint was sent"));

            // Another antivirus is in charge.
            calls.Clear(); messages.Clear();
            Defender.Products = () => new List<AvProduct> { new AvProduct { Name = "Norton 360", Enabled = true, UpToDate = true } };
            vm.QuickVirusScanCommand.Execute(null);
            wait();
            Check("with another antivirus in charge the user is told to scan there", calls.Count == 0 && messages.Count == 1 && messages[0].StartsWith("Norton 360 is the antivirus protecting this PC"));

            // The first-run review: shown once after the first full scan of a new install.
            File.Delete(Store.ConfigPath);
            AppConfig fresh = Store.LoadConfig(); // a new install: Recommended, not yet reviewed
            var first = new MainViewModel();
            first.ReviewTrust = item => item.Name == "Spooler" ? new TrustNote { Level = TrustNote.Ok, Text = "Signed." } : new TrustNote { Level = TrustNote.Warn, Text = "not signed" };
            var apply = typeof(MainViewModel).GetMethod("Apply", BindingFlags.NonPublic | BindingFlags.Instance);
            ScanResult scan = SampleResult();
            scan.Config = fresh;
            foreach (AutorunItem item in scan.Autoruns) item.Note = null;
            Check("no review before the first scan", !first.ShowReview);
            apply.Invoke(first, new object[] { scan });
            for (int i = 0; i < 200 && first.ReviewNote.StartsWith("Looking"); i++) Thread.Sleep(25);
            Check("after the first scan of a new install the review opens with the totals", first.ShowReview && first.ReviewLines.Count == 4 && first.ReviewLines[0].StartsWith("3 devices on your network"));
            Check("startup items are looked over in the background and the doubtful ones listed", first.ReviewNote == "Worth a look before you accept:" && first.ReviewItems.Count(i => i.Text.EndsWith("starts with Windows. Not signed.")) == 1);
            string went = null;
            first.Navigate = where => went = where;
            first.ReviewItems.First(i => i.Text.Contains("starts with Windows")).ShowCommand.Execute(null);
            Check("Show me opens the list the line is about", went == "autoruns");
            first.ConfirmReviewCommand.Execute(null);
            Check("accepting closes the review and is remembered", !first.ShowReview && Store.LoadConfig().Reviewed && first.FooterNote.StartsWith("Accepted."));
            scan.Config = Store.LoadConfig();
            apply.Invoke(first, new object[] { scan });
            Check("the review does not come back on the next scan", !first.ShowReview);
            first.OpenReviewCommand.Execute(null);
            Check("it can be opened again on request, and goes to Home", first.ShowReview && went == "home");

            var upgraded = new MainViewModel();
            ScanResult later = SampleResult(); // an older settings file: Reviewed is true
            apply.Invoke(upgraded, new object[] { later });
            Check("an existing install is not asked to review", !upgraded.ShowReview);
        }
        finally
        {
            Defender.ToolFinder = realFinder; Defender.Runner = realRunner; Defender.Products = realProducts;
            try { File.Delete(scratch); } catch { }
            File.Delete(Store.ConfigPath);
            File.Delete(Store.VirusPath);
        }
    }

    static void PcCareArea()
    {
        var now = new DateTime(2026, 12, 9, 15, 0, 0);

        // Crashed programs.
        var crashes = new List<CrashEvent>
        {
            new CrashEvent { Program = "Plex Media Server.exe", When = now.AddHours(-1).AddMinutes(-50) },
            new CrashEvent { Program = "plex media server.exe", When = now.AddDays(-2) },
            new CrashEvent { Program = "Plex Media Server.exe", When = now.AddDays(-3) },
            new CrashEvent { Program = "Plex Media Server.exe", When = now.AddDays(-4), Hang = true },
            new CrashEvent { Program = "spotify.exe", When = now.AddDays(-1).AddHours(-2), Hang = true },
            new CrashEvent { Program = "  ", When = now },
            null
        };
        List<CrashRow> rows = PcCare.SummarizeCrashes(crashes, now);
        Check("crashes are counted per program, the worst first", rows.Count == 2 && rows[0].Program == "Plex Media Server" && rows[0].Count == 4 && rows[0].Repeating && rows[0].Verdict == "Keeps crashing"
            && rows[0].Sentence == "Crashed or stopped responding 4 times. Last time today at 1:10 PM.");
        Check("a single hang is a one-off, in plain words", rows[1].Program == "Spotify" && !rows[1].Repeating && rows[1].Verdict == "One-off"
            && rows[1].Sentence == "Stopped responding once. Last time yesterday at 1:00 PM." && rows[1].Advice.StartsWith("One crash is normally nothing"));
        Check("no crashes gives no rows", PcCare.SummarizeCrashes(null, now).Count == 0 && PcCare.SummarizeCrashes(new List<CrashEvent>(), now).Count == 0);

        // Look it up.
        Check("the search words are the program's name in quotes, what it did, and which Windows", PcCare.LookupQuery("League of Legends", false, "Windows 11") == "\"League of Legends\" keeps crashing Windows 11"
            && PcCare.LookupQuery("Riot Client", true, "Windows 10") == "\"Riot Client\" not responding Windows 10" && PcCare.LookupQuery(" ESDDiscord ", false, "") == "\"ESDDiscord\" keeps crashing");
        Check("a program that only ever stopped responding is searched as not responding", PcCare.SummarizeCrashes(new[] { new CrashEvent { Program = "a.exe", When = now, Hang = true } }, now)[0].OnlyHangs
            && !PcCare.SummarizeCrashes(new[] { new CrashEvent { Program = "a.exe", When = now, Hang = true }, new CrashEvent { Program = "a.exe", When = now } }, now)[0].OnlyHangs);
        string odd = PcCare.LookupUrl("Safe_x64 \"inj\"&q=x#<y>\r\n, é", false, "Windows 11");
        Check("the search address is made safe whatever the program is called", odd == "https://www.google.com/search?q=%22Safe_x64%20inj%26q%3Dx%23%3Cy%3E%2C%20%C3%A9%22%20keeps%20crashing%20Windows%2011"
            && Elevation.IsShellTarget(odd) && odd.IndexOf('"') < 0 && odd.IndexOf(' ') < 0);
        Check("no name means no search, and a very long name is cut", PcCare.LookupUrl("", false, "Windows 11") == "" && PcCare.LookupUrl(null, true, null) == "" && PcCare.LookupQuery("\"\"", false, "") == ""
            && PcCare.LookupQuery(new string('a', 300), false, "").Length == 80 + 2 + " keeps crashing".Length);
        Check("an older crash is dated, and two crashes say twice", PcCare.WhenText(now.AddDays(-5), now) == "on Dec 4"
            && PcCare.SummarizeCrashes(new[] { new CrashEvent { Program = "a.exe", When = now }, new CrashEvent { Program = "A.EXE", When = now } }, now)[0].Sentence.StartsWith("Crashed twice."));

        // Only Windows' own crash records count. Other programs write their own notes under the same number.
        Check("only Windows' two crash records are crashes, whatever else uses the same number", PcCare.IsCrashRecord("Application Error", 1000) && PcCare.IsCrashRecord("Application Hang", 1002)
            && !PcCare.IsCrashRecord("stunnel", 1000) && !PcCare.IsCrashRecord("Some Service", 1002) && !PcCare.IsCrashRecord("Application Error", 1002)
            && !PcCare.IsCrashRecord("Application Hang", 1000) && !PcCare.IsCrashRecord(null, 1000) && !PcCare.IsCrashRecord("", 1002)
            && PcCare.CrashQuery.Contains("@Name='Application Error'") && PcCare.CrashQuery.Contains("@Name='Application Hang'"));
        Check("a crash record must name a program file, not a line of a program's own notes", PcCare.IsProgramName("Plex Media Server.exe") && PcCare.IsProgramName("spotify.exe") && PcCare.IsProgramName("game")
            && !PcCare.IsProgramName("LIB/SSL: curves list prime256v1:secp384r1") && !PcCare.IsProgramName("lib/ssl: Server usage") && !PcCare.IsProgramName("LOCALE windows-1252 -> NULL User=")
            && !PcCare.IsProgramName("C:\\Temp\\a.exe") && !PcCare.IsProgramName("") && !PcCare.IsProgramName(null) && !PcCare.IsProgramName(new string('a', 81)));

        // Sizes.
        Check("sizes are rounded the way people say them", PcCare.SizeText(0) == "0 MB" && PcCare.SizeText(500) == "under 1 MB" && PcCare.SizeText(5 * 1048576L) == "5 MB"
            && PcCare.SizeText(1717986918) == "1.6 GB" && PcCare.SizeText(51539607552) == "48 GB" && PcCare.SizeText(-5) == "0 MB");

        // The program list.
        Func<Dictionary<string, object>, Func<string, object>> from = values => name => values.ContainsKey(name) ? values[name] : null;
        InstalledProgram plain = PcCare.FromValues("Plex", from(new Dictionary<string, object> { { "DisplayName", " Plex Media Server " }, { "Publisher", "Plex, Inc." }, { "UninstallString", "\"C:\\Plex\\uninstall.exe\" /S" },
            { "EstimatedSize", 491520 }, { "InstallDate", "20260310" }, { "InstallLocation", "\"C:\\Plex\"" } }));
        Check("a program is read from Windows' list with its size, date and folder", plain != null && plain.Name == "Plex Media Server" && plain.Publisher == "Plex, Inc." && plain.Bytes == 491520L * 1024
            && plain.Installed == new DateTime(2026, 3, 10) && plain.Folder == "C:\\Plex" && plain.UninstallString == "\"C:\\Plex\\uninstall.exe\" /S");
        Check("parts of Windows, patches and entries that cannot be uninstalled are left out",
            PcCare.FromValues("a", from(new Dictionary<string, object> { { "DisplayName", "Part" }, { "UninstallString", "x" }, { "SystemComponent", 1 } })) == null
            && PcCare.FromValues("b", from(new Dictionary<string, object> { { "DisplayName", "Patch" }, { "UninstallString", "x" }, { "ParentKeyName", "Office" } })) == null
            && PcCare.FromValues("c", from(new Dictionary<string, object> { { "DisplayName", "No way out" } })) == null
            && PcCare.FromValues("d", from(new Dictionary<string, object> { { "UninstallString", "x" } })) == null);
        InstalledProgram msi = PcCare.FromValues("{1234-ABCD}", from(new Dictionary<string, object> { { "DisplayName", "Tool" }, { "UninstallString", "MsiExec.exe /I{1234-ABCD}" }, { "WindowsInstaller", 1 }, { "InstallDate", "not a date" } }));
        Check("a Windows Installer program is removed by its ID, not changed", msi.UninstallString == "MsiExec.exe /X{1234-ABCD}" && msi.Installed == null && msi.Bytes == 0);

        var list = new List<InstalledProgram>
        {
            new InstalledProgram { Name = "Small new", Publisher = "Acme", Installed = now.AddDays(-3), Bytes = 10 * 1048576L },
            new InstalledProgram { Name = "Huge game", Publisher = "Games Co", Installed = now.AddMonths(-9), Bytes = 60L * 1073741824 },
            new InstalledProgram { Name = "Middle", Publisher = "Acme", Installed = now.AddDays(-40), Bytes = 2L * 1073741824 },
            new InstalledProgram { Name = "No facts", Publisher = "" },
            null
        };
        Check("newest first is the default order", PcCare.Sort(list, "newest", "").Select(p => p.Name).SequenceEqual(new[] { "Small new", "Middle", "Huge game", "No facts" })
            && PcCare.Sort(list, null, null).First().Name == "Small new");
        Check("biggest first puts what takes the most room at the top", PcCare.Sort(list, "biggest", "").Select(p => p.Name).SequenceEqual(new[] { "Huge game", "Middle", "Small new", "No facts" }));
        Check("the search looks at the name and the maker", PcCare.Sort(list, "biggest", "acme").Select(p => p.Name).SequenceEqual(new[] { "Middle", "Small new" })
            && PcCare.Sort(list, "newest", "GAME").Count == 1 && PcCare.Sort(list, "newest", "zzz").Count == 0);
        Check("a program's line says when it arrived and how big it is", PcCare.ProgramDetail(list[0], now) == "Installed 3 days ago. 10 MB."
            && PcCare.ProgramDetail(list[1], now) == "Installed in March. 60 GB." && PcCare.ProgramDetail(list[3], now) == "Size not known."
            && PcCare.ProgramDetail(new InstalledProgram { Installed = now.AddYears(-2), Bytes = 1073741824, Measured = true }, now) == "Installed in December 2024. 1.0 GB on disk."
            && PcCare.ProgramDetail(new InstalledProgram { Installed = now, Bytes = 3L * 1073741824, Measured = true, Partial = true }, now) == "Installed today. At least 3.0 GB on disk.");
        Check("only a program's own folder is measured, never a shared one", PcCare.IsOwnFolder("C:\\Games\\Space Colony") && PcCare.IsOwnFolder("D:\\Steam\\steamapps\\common\\Game\\")
            && !PcCare.IsOwnFolder("C:\\") && !PcCare.IsOwnFolder("C:\\Program Files") && !PcCare.IsOwnFolder("C:\\Program Files (x86)\\") && !PcCare.IsOwnFolder("C:\\Windows\\System32")
            && !PcCare.IsOwnFolder("C:\\Users\\ty\\AppData\\Local") && !PcCare.IsOwnFolder("") && !PcCare.IsOwnFolder(null) && !PcCare.IsOwnFolder("Plex"));

        // Junk files, in a scratch folder that stands in for the temp folder.
        Func<List<CrashEvent>> realCrashes = PcCare.CrashReader;
        Func<string> realTemp = PcCare.TempFolder;
        Func<JunkInfo> realBin = PcCare.BinReader;
        Func<string> realEmptier = PcCare.BinEmptier;
        Func<List<InstalledProgram>> realPrograms = PcCare.ProgramReader;
        Func<string, string> realStarter = PcCare.Starter;
        string scratch = Path.Combine(Path.GetTempPath(), "sechud-care-" + Guid.NewGuid().ToString("N"));
        string junk = Path.Combine(scratch, "temp");
        string outside = Path.Combine(scratch, "keep.txt");
        try
        {
            Directory.CreateDirectory(Path.Combine(junk, "old-install", "deeper"));
            Directory.CreateDirectory(Path.Combine(junk, "busy"));
            Action<string, int, int> write = (path, bytes, daysOld) => { File.WriteAllBytes(path, new byte[bytes]); File.SetLastWriteTime(path, DateTime.Now.AddDays(-daysOld)); };
            write(Path.Combine(junk, "a.tmp"), 1000, 3);
            write(Path.Combine(junk, "old-install", "b.log"), 2000, 30);
            write(Path.Combine(junk, "old-install", "deeper", "c.bin"), 3000, 5);
            write(Path.Combine(junk, "busy", "old.tmp"), 500, 2);
            write(Path.Combine(junk, "busy", "fresh.tmp"), 7000, 0);
            write(Path.Combine(junk, "today.tmp"), 9000, 0);
            write(outside, 4000, 10);
            PcCare.TempFolder = () => junk;

            JunkInfo measured = PcCare.MeasureTemp(DateTime.Now);
            Check("only temp files older than a day count as junk", measured.Count == 4 && measured.Bytes == 6500 && measured.Files.All(f => !f.EndsWith("fresh.tmp") && !f.EndsWith("today.tmp")));
            measured.Files.Add(outside);
            measured.Files.Add(Path.Combine(junk, "..", "keep.txt"));
            JunkInfo freed = PcCare.CleanTemp(measured);
            Check("cleaning removes exactly those files and says how much it freed", freed.Count == 4 && freed.Bytes == 6500 && !File.Exists(Path.Combine(junk, "a.tmp")) && !File.Exists(Path.Combine(junk, "busy", "old.tmp")));
            Check("newer files are left alone", File.Exists(Path.Combine(junk, "today.tmp")) && File.Exists(Path.Combine(junk, "busy", "fresh.tmp")));
            Check("a file outside the temp folder is never deleted, even if it is on the list", File.Exists(outside));
            Check("a folder left empty goes too, one that still holds something stays", !Directory.Exists(Path.Combine(junk, "old-install")) && Directory.Exists(Path.Combine(junk, "busy")) && Directory.Exists(junk));
            Check("cleaning nothing is fine", PcCare.CleanTemp(null).Count == 0 && PcCare.CleanTemp(new JunkInfo()).Bytes == 0);
            PcCare.TempFolder = () => Path.Combine(scratch, "not there");
            Check("a missing temp folder measures as empty", PcCare.MeasureTemp(DateTime.Now).Count == 0);

            bool complete;
            Check("a folder's size is everything inside it", PcCare.FolderBytes(junk, 5000, out complete) == 16000 && complete && PcCare.FolderBytes(Path.Combine(scratch, "nope"), 5000) == 0);
            Check("measuring that runs out of time says it did not finish", PcCare.FolderBytes(junk, -1, out complete) == 0 && !complete);

            // The PC care area in the window.
            write(Path.Combine(junk, "left.tmp"), 3 * 1048576, 4);
            string game = Path.Combine(scratch, "Space Colony");
            Directory.CreateDirectory(game);
            write(Path.Combine(game, "data.pak"), 5 * 1048576, 100);
            int emptied = 0;
            var started = new List<string>();
            JunkInfo bin = new JunkInfo { Bytes = 200 * 1048576L, Count = 12 };
            PcCare.TempFolder = () => junk;
            PcCare.CrashReader = () => crashes.Where(c => c != null).ToList();
            PcCare.BinReader = () => bin;
            PcCare.BinEmptier = () => { emptied++; bin = new JunkInfo(); return ""; };
            PcCare.Starter = line => { started.Add(line); return ""; };
            PcCare.ProgramReader = () => new List<InstalledProgram>
            {
                new InstalledProgram { Name = "Small new", Publisher = "Acme", Installed = DateTime.Now.AddDays(-3), Bytes = 10 * 1048576L, UninstallString = "small.exe /u" },
                new InstalledProgram { Name = "Huge game", Publisher = "Games Co", Installed = DateTime.Now.AddMonths(-9), Bytes = 60L * 1073741824, UninstallString = "huge.exe /u" },
                new InstalledProgram { Name = "Space Colony", Publisher = "Games Co", Installed = DateTime.Now.AddDays(-40), Folder = game, UninstallString = "colony.exe /u" },
                new InstalledProgram { Name = "No facts", Publisher = "", UninstallString = "nofacts.exe" }
            };

            File.Delete(Store.ConfigPath);
            var vm = new MainViewModel();
            var asked = new List<string>();
            var messages = new List<string>();
            bool answer = false;
            vm.Confirm = question => { asked.Add(question); return answer; };
            vm.ShowMessage = text => messages.Add(text);
            Check("PC care reads nothing until it is opened", vm.Crashes.Count == 0 && vm.Programs.Count == 0 && vm.CareTitle == "Looking at this PC...");
            vm.LoadCare();
            for (int i = 0; i < 400 && !vm.ProgramsNote.StartsWith("Together"); i++) Thread.Sleep(25);

            Check("the headline counts the programs that keep crashing and the leftovers", vm.CareTitle == "One program keeps crashing." && vm.CareSub.StartsWith("203 MB of leftovers can go."));
            Check("the crash rows are shown with their verdicts", vm.Crashes.Count == 2 && vm.Crashes[0].Program == "Plex Media Server" && vm.Crashes[0].Repeating && vm.Crashes[1].Verdict == "One-off" && !vm.HasCrashNote);
            vm.Crashes[0].AdviceCommand.Execute(null);
            Check("What to try gives advice for that program", messages.Count == 1 && messages[0].StartsWith("Plex Media Server") && messages[0].Contains("Update it first"));
            var opened = new List<string>();
            Action<string> realOpener = vm.PageOpener;
            Func<string> realWindows = PcCare.WindowsName;
            vm.PageOpener = address => opened.Add(address);
            PcCare.WindowsName = () => "Windows 11";
            Check("nothing is searched until Look it up is pressed", opened.Count == 0);
            vm.Crashes[0].LookUpCommand.Execute(null);
            Check("Look it up opens a web search for that program crashing", opened.Count == 1 && opened[0] == "https://www.google.com/search?q=%22Plex%20Media%20Server%22%20keeps%20crashing%20Windows%2011"
                && vm.FooterNote == "Opened a web search in your browser.");
            PcCare.WindowsName = () => { throw new InvalidOperationException(); };
            vm.Crashes[1].LookUpCommand.Execute(null);
            Check("when Windows will not say its version the search just leaves it out", opened.Count == 2 && opened[1].StartsWith("https://www.google.com/search?q=%22") && !opened[1].Contains("Windows"));
            vm.PageOpener = realOpener; PcCare.WindowsName = realWindows;
            Check("the junk rows say what there is", vm.TempText == "3 MB" && vm.TempDetail.StartsWith("1 scratch file ") && vm.BinText == "200 MB" && vm.BinDetail.StartsWith("12 files you already deleted")
                && vm.CanClean && vm.CleanLabel == "Clean up 203 MB");
            vm.CleanBin = false;
            Check("unticking a row takes it out of the total", vm.CleanLabel == "Clean up 3 MB" && vm.CanClean);
            vm.CleanTemp = false;
            Check("with nothing ticked there is nothing to clean", vm.CleanLabel == "Nothing to clean up" && !vm.CanClean);
            vm.CleanJunkCommand.Execute(null);
            Check("and the button does nothing", asked.Count == 0);
            vm.CleanTemp = true; vm.CleanBin = true;

            vm.CleanJunkCommand.Execute(null);
            Check("cleaning shows what will go and asks first", asked.Count == 1 && asked[0].StartsWith("Clean up 203 MB?") && asked[0].Contains("left.tmp") && asked[0].Contains("Everything in the Recycle Bin: 12 files")
                && asked[0].Contains("cannot be brought back"));
            Check("saying no deletes nothing", File.Exists(Path.Combine(junk, "left.tmp")) && emptied == 0);
            answer = true;
            vm.CleanJunkCommand.Execute(null);
            for (int i = 0; i < 400 && !vm.FooterNote.StartsWith("Freed"); i++) Thread.Sleep(25);
            Check("saying yes removes the old temp files and empties the bin", !File.Exists(Path.Combine(junk, "left.tmp")) && emptied == 1 && File.Exists(Path.Combine(junk, "today.tmp")) && File.Exists(outside));
            Check("it says how much was freed and updates the rows", vm.FooterNote == "Freed 203 MB." && vm.TempText == "0 MB" && vm.BinText == "0 MB" && vm.BinDetail == "Empty." && !vm.CanClean
                && vm.CareSub.StartsWith("There is very little to clean up."));
            Check("the clean-up is in the timeline", vm.Events.Any(e => (e.RawMessage ?? e.Message ?? "").Contains("cleaned up 203 MB of junk files")));

            Check("programs open newest first, with no bars", vm.Programs.Select(p => p.Name).SequenceEqual(new[] { "Small new", "Space Colony", "Huge game", "No facts" }) && !vm.BiggestFirst && vm.Programs.All(p => p.Bar == 0)
                && vm.ProgramsTitle == "Programs, 4 installed");
            ProgramRowViewModel colony = vm.Programs.First(p => p.Name == "Space Colony");
            Check("a program that reports no size has its folder measured", colony.Size == "5 MB" && colony.Detail.EndsWith("5 MB on disk."));
            Check("the note adds the sizes up and admits what it could not measure", vm.ProgramsNote == "Together they take 60 GB. 1 program gives no size and could not be measured.");
            vm.SortBiggestCommand.Execute(null);
            Check("biggest first shows what takes the most room at the top", vm.BiggestFirst && vm.Programs.Select(p => p.Name).SequenceEqual(new[] { "Huge game", "Small new", "Space Colony", "No facts" }));
            Check("each bar is as long as the program is big next to the biggest", vm.Programs[0].Bar == 110 && vm.Programs[1].Bar >= 2 && vm.Programs[1].Bar < 5 && vm.Programs[3].Bar == 0 && vm.Programs[3].Size == "");
            vm.ProgramFilter = "games";
            Check("typing narrows the list and says how many are shown", vm.Programs.Select(p => p.Name).SequenceEqual(new[] { "Huge game", "Space Colony" }) && vm.ProgramsTitle == "Programs, 4 installed, 2 shown");
            vm.ProgramFilter = "";
            vm.SortNewestCommand.Execute(null);
            Check("and back to newest first", !vm.BiggestFirst && vm.Programs[0].Name == "Small new" && vm.Programs.Count == 4);
            vm.BiggestFirst = true;
            bool switched = vm.BiggestFirst && !vm.NewestFirst && vm.Programs[0].Name == "Huge game";
            vm.BiggestFirst = false;   // the other button being switched off must not change the order
            switched = switched && vm.BiggestFirst;
            vm.NewestFirst = true;
            Check("the two sort buttons always agree with the order on screen", switched && vm.NewestFirst && !vm.BiggestFirst && vm.Programs[0].Name == "Small new");

            asked.Clear(); answer = false;
            vm.Programs[0].UninstallCommand.Execute(null);
            Check("uninstalling asks first and explains what will happen", asked.Count == 1 && asked[0].StartsWith("Uninstall Small new?") && asked[0].Contains("own uninstaller") && started.Count == 0);
            answer = true;
            vm.Programs[0].UninstallCommand.Execute(null);
            Check("a yes starts that program's own uninstaller and nothing else", started.SequenceEqual(new[] { "small.exe /u" }) && vm.FooterNote.StartsWith("The uninstaller for Small new has started.")
                && vm.Events.Any(e => (e.RawMessage ?? e.Message ?? "").Contains("started the uninstaller for Small new")));
            PcCare.Starter = line => "Access is denied.";
            messages.Clear();
            vm.Programs[1].UninstallCommand.Execute(null);
            Check("an uninstaller that will not start is reported", messages.Count == 1 && messages[0].Contains("could not be started") && messages[0].Contains("Access is denied."));

            // Records Windows will not give.
            PcCare.CrashReader = () => { throw new UnauthorizedAccessException(); };
            PcCare.ProgramReader = () => new List<InstalledProgram>();
            vm.RefreshCareCommand.Execute(null);
            for (int i = 0; i < 400 && !vm.HasCrashNote; i++) Thread.Sleep(25);
            for (int i = 0; i < 400 && vm.Programs.Count > 0; i++) Thread.Sleep(25);
            Check("crash records that cannot be read are said so, not shown as no crashes", vm.CrashNote == "Windows would not let SecHUD read its crash records." && vm.Crashes.Count == 0);
            PcCare.CrashReader = () => new List<CrashEvent>();
            for (int i = 0; i < 100 && vm.CareTitle.StartsWith("Looking"); i++) Thread.Sleep(25);
            Thread.Sleep(100);
            vm.RefreshCareCommand.Execute(null);
            for (int i = 0; i < 400 && vm.CrashNote != "No program crashed in the last 7 days."; i++) Thread.Sleep(25);
            Check("a clean week says so and the headline is calm", vm.CrashNote == "No program crashed in the last 7 days." && vm.CareTitle == "This PC is in good shape.");

            // The demo never deletes or uninstalls anything.
            PcCare.Starter = line => { started.Add("demo:" + line); return ""; };
            PcCare.CrashReader = () => { started.Add("read"); return new List<CrashEvent>(); };
            emptied = 0;
            File.Delete(Store.ConfigPath);
            var demo = new MainViewModel();
            demo.LoadDemo();
            demo.Confirm = question => true;
            demo.LoadCare();
            for (int i = 0; i < 400 && demo.Programs.Count == 0; i++) Thread.Sleep(25);
            Check("the demo's PC care is made up: a crashing program, leftovers and a few programs", demo.CareTitle == "One program keeps crashing." && demo.Crashes.Count == 2 && demo.Programs.Count == 5
                && demo.CleanLabel == "Clean up 2.4 GB" && demo.Programs[0].Name == "Free PDF Converter" && demo.Programs[0].StartsWithWindows && !started.Contains("read"));
            demo.SortBiggestCommand.Execute(null);
            Check("its biggest program is the game", demo.Programs[0].Name == "Space Colony (a game)" && demo.Programs[0].Size == "48 GB" && demo.Programs[0].Bar == 110);
            demo.Programs[0].UninstallCommand.Execute(null);
            demo.CleanJunkCommand.Execute(null);
            for (int i = 0; i < 400 && !demo.FooterNote.StartsWith("Freed"); i++) Thread.Sleep(25);
            Check("in the demo nothing is uninstalled, deleted or emptied", !started.Any(s => s.StartsWith("demo:")) && emptied == 0 && File.Exists(Path.Combine(junk, "today.tmp")) && demo.FooterNote == "Freed 2.4 GB.");
        }
        finally
        {
            PcCare.CrashReader = realCrashes; PcCare.TempFolder = realTemp; PcCare.BinReader = realBin; PcCare.BinEmptier = realEmptier; PcCare.ProgramReader = realPrograms; PcCare.Starter = realStarter;
            try { Directory.Delete(scratch, true); } catch { }
        }

        // On Windows, read the real records. Nothing is cleaned and nothing is uninstalled.
        if (Path.DirectorySeparatorChar == '\\')
        {
            List<InstalledProgram> programs = PcCare.ProgramReader();
            Console.WriteLine("INFO  real program list: " + programs.Count + " programs, " + programs.Count(p => p.Bytes > 0) + " report a size, biggest "
                + (programs.Count == 0 ? "none" : PcCare.Sort(programs, "biggest", "")[0].Name + " " + PcCare.SizeText(PcCare.Sort(programs, "biggest", "")[0].Bytes)));
            Check("Windows' own list of installed programs can be read", programs.Count > 0 && programs.All(p => p.Name.Length > 0 && p.UninstallString.Length > 0));
            string crashInfo;
            try
            {
                List<CrashEvent> real = PcCare.CrashReader();
                crashInfo = real.Count + " in the last 7 days" + (real.Count == 0 ? "" : ": " + string.Join(", ", real.Select(c => c.Program).Distinct().Take(8)));
                Check("every real crash record names a program file", real.All(c => PcCare.IsProgramName(c.Program)));
            }
            catch (Exception ex) { crashInfo = "could not be read: " + ex.GetType().Name; }
            Console.WriteLine("INFO  real crash records: " + crashInfo);
            JunkInfo realBinInfo = PcCare.BinReader();
            JunkInfo realTempInfo = PcCare.MeasureTemp(DateTime.Now);
            Console.WriteLine("INFO  real leftovers: Recycle Bin " + realBinInfo.Count + " files " + PcCare.SizeText(realBinInfo.Bytes) + ", temp " + realTempInfo.Count + " files " + PcCare.SizeText(realTempInfo.Bytes));
            Check("the Recycle Bin and the temp folder can be measured", realBinInfo.Bytes >= 0 && realBinInfo.Count >= 0 && realTempInfo.Bytes >= 0);
        }
    }

    static void AdministratorMode()
    {
        // When to ask Windows for administrator rights at start.
        Check("SecHUD asks for administrator rights only when the switch is on and the account can have them",
            Elevation.ShouldRelaunch(true, Elevation.Able, false)
            && !Elevation.ShouldRelaunch(false, Elevation.Able, false)        // switch off: never
            && !Elevation.ShouldRelaunch(true, Elevation.Elevated, false)     // already has them
            && !Elevation.ShouldRelaunch(true, Elevation.Unable, false)       // a standard account: never asks for someone else's password
            && !Elevation.ShouldRelaunch(true, Elevation.Able, true)          // already asked once: no loop
            && !Elevation.ShouldRelaunch(true, null, false) && !Elevation.ShouldRelaunch(true, "something else", false));
        Check("a copy started again carries its arguments and the flag exactly once", Elevation.Arguments(new[] { "--tray" }) == "--tray --elevated"
            && Elevation.Arguments(new[] { "--after-update", "--elevated", "--ELEVATED" }) == "--after-update --elevated" && Elevation.Arguments(null) == "--elevated"
            && Elevation.Arguments(new[] { "C:\\My Files\\x", "", " " }) == "\"C:\\My Files\\x\" --elevated"
            && Elevation.HasFlag(new[] { "--tray", "--Elevated" }) && !Elevation.HasFlag(new[] { "--tray" }) && !Elevation.HasFlag(null));

        // With administrator rights, pages and files are handed to the desktop so the browser does not get those rights.
        Check("with administrator rights a web page is opened through the desktop, not by SecHUD itself",
            Elevation.OpenCommand("https://www.google.com/search?q=plex+port", "", true).SequenceEqual(new[] { "explorer.exe", "\"https://www.google.com/search?q=plex+port\"" })
            && Elevation.OpenCommand("ms-settings:storagesense", "", true)[0] == "explorer.exe" && Elevation.OpenCommand("windowsdefender:", "", true)[0] == "explorer.exe"
            && Elevation.OpenCommand("C:\\Users\\ty\\AppData\\Local\\SecHUD\\report.html", "", true).SequenceEqual(new[] { "explorer.exe", "\"C:\\Users\\ty\\AppData\\Local\\SecHUD\\report.html\"" }));
        Check("without them nothing changes, and programs are always started as before",
            Elevation.OpenCommand("https://example.com/", "", false).SequenceEqual(new[] { "https://example.com/", "" })
            && Elevation.OpenCommand("notepad.exe", "\"C:\\x\\config.json\"", true).SequenceEqual(new[] { "notepad.exe", "\"C:\\x\\config.json\"" })
            && Elevation.OpenCommand("notepad.exe", "", true)[0] == "notepad.exe" && Elevation.OpenCommand("C:\\Tools\\run.exe", "", true)[0] == "C:\\Tools\\run.exe"
            && Elevation.OpenCommand("https://bad\" & calc", "", true)[0] == "https://bad\" & calc" && Elevation.OpenCommand(null, null, true).SequenceEqual(new[] { "", "" }));
        Check("an address or a full path goes to the desktop, a bare word does not", Elevation.IsShellTarget("https://github.com/sivadyt/SecHUD") && Elevation.IsShellTarget("D:/reports/a.html")
            && !Elevation.IsShellTarget("explorer") && !Elevation.IsShellTarget("C:") && !Elevation.IsShellTarget("1x:foo") && !Elevation.IsShellTarget("") && !Elevation.IsShellTarget(null)
            && !Elevation.IsShellTarget("C:\\a\\b.cmd") && !Elevation.IsShellTarget("C:\\a\\b.bat"));

        Func<string> realState = Elevation.StateReader;
        Func<string, string, string> realStarter = Elevation.Starter;
        try
        {
            var starts = new List<string>();
            Elevation.Starter = (exe, arguments) => { starts.Add(exe + " | " + arguments); return ""; };
            Check("starting again goes through Windows' prompt with the right command", Elevation.Relaunch("C:\\Apps\\SecHUD.exe", new[] { "--tray" }) == ""
                && starts.SequenceEqual(new[] { "C:\\Apps\\SecHUD.exe | --tray --elevated" }) && Elevation.Relaunch("", null).Length > 0 && starts.Count == 1);
            Elevation.Starter = (exe, arguments) => { throw new InvalidOperationException("no shell"); };
            Check("a start that fails is reported, not thrown", Elevation.Relaunch("C:\\Apps\\SecHUD.exe", null) == "no shell");
            Elevation.StateReader = () => { throw new PlatformNotSupportedException(); };
            Check("an account that cannot be read counts as one that cannot have the rights", Elevation.State() == Elevation.Unable && !Elevation.IsElevated);

            // The protected copy and its tasks, with a stand-in for Windows' task tool.
            string root = Path.Combine(Path.GetTempPath(), "sechud-admin-" + Guid.NewGuid().ToString("N"));
            string launcherDir = Path.Combine(root, "launcher");
            string protectedDir = Path.Combine(root, "Program Files", "SecHUD");
            Directory.CreateDirectory(launcherDir);
            File.WriteAllText(Path.Combine(launcherDir, Updater.ExeName), "the program");
            File.WriteAllText(Path.Combine(launcherDir, "LICENSE"), "MIT");
            File.WriteAllText(Path.Combine(launcherDir, "notes.txt"), "not part of the program");
            var tasks = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var toolCalls = new List<string>();
            var taskXml = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            var locked = new List<string>();
            bool toolWorks = true;
            Func<string, string> named = arguments => { int a = arguments.IndexOf("/tn \"") + 5; return arguments.Substring(a, arguments.IndexOf('"', a) - a); };
            Func<string, int> realTool = AdminStart.TaskTool;
            Action<string> realProtector = AdminStart.Protector;
            AdminStart.ProtectedDirOverride = protectedDir;
            AdminStart.Protector = dir => locked.Add(dir);
            Updater.AppDirOverride = launcherDir;
            AdminStart.TaskTool = arguments =>
            {
                toolCalls.Add(arguments);
                if (!toolWorks) return 1;
                string name = named(arguments);
                if (arguments.StartsWith("/query")) return tasks.Contains(name) ? 0 : 1;
                if (arguments.StartsWith("/run")) return tasks.Contains(name) ? 0 : 1;
                if (arguments.StartsWith("/delete")) return tasks.Remove(name) ? 0 : 1;
                if (arguments.StartsWith("/create"))
                {
                    int f = arguments.IndexOf("/xml \"") + 6;
                    taskXml[name] = File.ReadAllText(arguments.Substring(f, arguments.IndexOf('"', f) - f));
                    tasks.Add(name);
                    return 0;
                }
                return 1;
            };
            try
            {
                string xml = AdminStart.TaskXml("C:\\Program Files\\SecHUD\\SecHUD.exe", "--tray", "S-1-5-21-1-2-3-1001", true, "Starts SecHUD & more");
                Check("the sign-in task runs as this user with the highest rights, on battery too, with no time limit",
                    xml.Contains("<LogonTrigger><Enabled>true</Enabled><UserId>S-1-5-21-1-2-3-1001</UserId></LogonTrigger>") && xml.Contains("<RunLevel>HighestAvailable</RunLevel>")
                    && xml.Contains("<LogonType>InteractiveToken</LogonType>") && xml.Contains("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>")
                    && xml.Contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>") && xml.Contains("<Command>C:\\Program Files\\SecHUD\\SecHUD.exe</Command><Arguments>--tray</Arguments>")
                    && xml.Contains("<WorkingDirectory>C:\\Program Files\\SecHUD</WorkingDirectory>") && xml.Contains("Starts SecHUD &amp; more"));
                string open = AdminStart.TaskXml("C:\\Program Files\\SecHUD\\SecHUD.exe", "", "S-1-5-21-1-2-3-1001", false, "Opens it");
                Check("the task that opens SecHUD has no trigger and no arguments", !open.Contains("LogonTrigger") && !open.Contains("<Arguments>") && open.Contains("<AllowStartOnDemand>true</AllowStartOnDemand>"));
                Check("the task file is well-formed", System.Xml.Linq.XDocument.Parse(xml.Substring(xml.IndexOf("<Task"))).Root.Name.LocalName == "Task"
                    && System.Xml.Linq.XDocument.Parse(open.Substring(open.IndexOf("<Task"))).Root.Name.LocalName == "Task");

                Check("nothing is ready before it is set up", !AdminStart.Ready() && !AdminStart.IsProtectedCopy && !AdminStart.Exists(AdminStart.OpenTask));
                string problem = AdminStart.Setup(launcherDir, "S-1-5-21-1-2-3-1001", true);
                Check("setting up makes the protected copy, locks its folder and adds both tasks", problem == "" && File.ReadAllText(AdminStart.ProtectedExe) == "the program"
                    && File.Exists(Path.Combine(protectedDir, "LICENSE")) && !File.Exists(Path.Combine(protectedDir, "notes.txt")) && locked.SequenceEqual(new[] { protectedDir })
                    && tasks.SetEquals(new[] { AdminStart.OpenTask, AdminStart.SignInTask }) && AdminStart.Ready());
                Check("both tasks start the protected copy, never the one in the user's own folder", taskXml[AdminStart.OpenTask].Contains("<Command>" + AdminStart.ProtectedExe + "</Command>")
                    && taskXml[AdminStart.SignInTask].Contains("<Command>" + AdminStart.ProtectedExe + "</Command>") && !taskXml[AdminStart.OpenTask].Contains(launcherDir)
                    && taskXml[AdminStart.SignInTask].Contains("<Arguments>--tray</Arguments>") && !taskXml[AdminStart.OpenTask].Contains("LogonTrigger"));
                Check("SecHUD's own two tasks are known to its startup watch", AdminStart.AutorunKeys.SequenceEqual(new[] { "task|\\SecHUD Open", "task|\\SecHUD Sign-in" }));
                Check("a task can be started by name", AdminStart.Run(AdminStart.OpenTask) && toolCalls.Last() == "/run /tn \"\\SecHUD Open\"" && !AdminStart.Run("\\Not there"));

                AdminStart.SetSignIn(false, "S-1-5-21-1-2-3-1001");
                Check("start with Windows off removes only the sign-in task", tasks.SetEquals(new[] { AdminStart.OpenTask }) && AdminStart.Ready());
                Check("without start with Windows, setting up adds only the task that opens it", AdminStart.Setup(launcherDir, "S-1-5-21-1-2-3-1001", false) == "" && tasks.SetEquals(new[] { AdminStart.OpenTask }));

                toolWorks = false;
                Check("a task Windows will not add is reported", AdminStart.Setup(launcherDir, "S-1-5-21-1-2-3-1001", true) == "Windows would not add the task that opens SecHUD.");
                toolWorks = true;
                Check("a folder with no program in it is reported", AdminStart.Setup(Path.Combine(root, "empty"), "S-1-5-21-1-2-3-1001", false) == "SecHUD could not find its own program file.");

                // When the protected copy is out of date.
                var v1 = new Version(0, 9, 4, 0); var v2 = new Version(0, 9, 5, 0);
                DateTime early = new DateTime(2026, 12, 1), late = new DateTime(2026, 12, 9);
                Check("a newer copy replaces the protected one, an older one never does", AdminStart.IsStale(v2, v1, false, early, late) && !AdminStart.IsStale(v1, v2, false, late, early)
                    && !AdminStart.IsStale(v1, v1, true, late, early) && AdminStart.IsStale(v1, v1, false, late, early) && !AdminStart.IsStale(v1, v1, false, early, late)
                    && !AdminStart.IsStale(null, v1, false, late, early) && !AdminStart.IsStale(v1, null, false, late, early));

                string cleanup = AdminStart.CleanupCommand(false);
                Check("the clean-up removes both tasks and only the SecHUD folder", cleanup.Contains("schtasks /delete /tn \"\\SecHUD Open\" /f") && cleanup.Contains("schtasks /delete /tn \"\\SecHUD Sign-in\" /f")
                    && cleanup.EndsWith("rd /s /q \"" + protectedDir + "\"\"") && !cleanup.Contains("ping") && AdminStart.CleanupCommand(true).Contains("ping -n 4 127.0.0.1 >nul & schtasks"));
                AdminStart.ProtectedDirOverride = Path.Combine(root, "Program Files");
                Check("it never deletes a folder that is not called SecHUD", !AdminStart.CleanupCommand(false).Contains("rd /s"));
                AdminStart.RemoveCopy();
                Check("and neither does the direct removal", Directory.Exists(Path.Combine(root, "Program Files")));
                AdminStart.ProtectedDirOverride = protectedDir;

                // The switch in Settings.
                AdminStart.RemoveTasks();
                AdminStart.RemoveCopy();
                Check("removing takes the tasks and the copy away", tasks.Count == 0 && !Directory.Exists(protectedDir) && !AdminStart.Ready());
                File.Delete(Store.ConfigPath);
                Elevation.StateReader = () => Elevation.Unable;
                var vm = new MainViewModel();
                var asked = new List<string>();
                var messages = new List<string>();
                var restarts = new List<string>();
                bool answer = false;
                string restartResult = "";
                vm.Confirm = question => { asked.Add(question); return answer; };
                vm.ShowMessage = text => messages.Add(text);
                vm.RestartAsAdmin = () => { restarts.Add("restart"); return restartResult; };
                Check("administrator mode is off on a new install, and Recommended does not turn it on", !vm.AdminMode && vm.AdminButton == "Turn on" && vm.AdminStatus == "Off. SecHUD runs like any other program."
                    && !AppConfig.CreateNew().RunAsAdmin && !Store.LoadConfig().RunAsAdmin && vm.IsRecommended);

                vm.ToggleAdminCommand.Execute(null);
                Check("a standard account is told why it cannot be used, and nothing is changed", messages.Count == 1 && messages[0].StartsWith("This Windows account is not an administrator")
                    && asked.Count == 0 && !vm.AdminMode && !Store.LoadConfig().RunAsAdmin && restarts.Count == 0);

                Elevation.StateReader = () => Elevation.Able;
                vm.ToggleAdminCommand.Execute(null);
                Check("turning it on says what it does to the PC and asks first", asked.Count == 1 && asked[0].StartsWith("Turn on administrator mode?") && asked[0].Contains("Windows asks for permission once")
                    && asked[0].Contains("protected copy of itself in Program Files") && asked[0].Contains("two tasks") && asked[0].EndsWith("SecHUD restarts now.")
                    && !vm.AdminMode && !Store.LoadConfig().RunAsAdmin && restarts.Count == 0);

                answer = true;
                vm.ToggleAdminCommand.Execute(null);
                Check("a yes saves the switch and restarts through Windows' prompt", vm.AdminMode && vm.AdminButton == "Turn off" && Store.LoadConfig().RunAsAdmin && restarts.Count == 1
                    && vm.Events.Any(e => (e.RawMessage ?? e.Message ?? "").Contains("administrator mode turned on")));
                Check("Recommended still counts as Recommended with the switch on", vm.IsRecommended && Store.LoadConfig().MatchesRecommended());

                // Saving the other settings must not lose the switch.
                vm.SaveSettingsCommand.Execute(null);
                vm.UseCustomCommand.Execute(null);
                vm.UseRecommendedCommand.Execute(null);
                Check("saving settings and switching between Recommended and Custom keep the switch", Store.LoadConfig().RunAsAdmin && vm.AdminMode);

                asked.Clear();
                vm.ToggleAdminCommand.Execute(null);
                Check("with nothing set up yet, turning it off needs no question", !vm.AdminMode && !Store.LoadConfig().RunAsAdmin && asked.Count == 0 && vm.SettingsStatus == "Administrator mode is off.");

                restartResult = Elevation.Declined;
                vm.ToggleAdminCommand.Execute(null);
                Check("a no at Windows' prompt keeps the switch on and says it will ask again", vm.AdminMode && Store.LoadConfig().RunAsAdmin && restarts.Count == 2
                    && vm.SettingsStatus.StartsWith("Administrator mode is on. Windows was not given permission just now") && vm.AdminStatus.StartsWith("On, but Windows was not given permission this time."));

                // Turning it off from a copy without the rights, once the protected copy exists: Windows has to be asked.
                AdminStart.Setup(launcherDir, "S-1-5-21-1-2-3-1001", true);
                var elevatedRuns = new List<string>();
                string cleanupResult = Elevation.Declined;
                Elevation.Starter = (exe, arguments) => { elevatedRuns.Add(exe + " " + arguments); return cleanupResult; };
                asked.Clear();
                vm.ToggleAdminCommand.Execute(null);
                Check("turning it off without the rights explains the one prompt", asked.Count == 1 && asked[0].StartsWith("Turn off administrator mode?") && asked[0].Contains("Windows asks for permission once")
                    && elevatedRuns.Count == 1 && elevatedRuns[0].StartsWith("cmd.exe /c \"schtasks /delete"));
                Check("a no there leaves administrator mode on, and says so", vm.AdminMode && Store.LoadConfig().RunAsAdmin && vm.SettingsStatus == "Not changed: Windows was not given permission, so administrator mode is still on.");
                cleanupResult = "";
                vm.ToggleAdminCommand.Execute(null);
                Check("a yes there turns it off", !vm.AdminMode && !Store.LoadConfig().RunAsAdmin && elevatedRuns.Count == 2);

                // The protected copy itself, with the rights.
                AdminStart.Setup(launcherDir, "S-1-5-21-1-2-3-1001", true);
                Updater.AppDirOverride = protectedDir;
                Elevation.StateReader = () => Elevation.Elevated;
                AppConfig on = Store.LoadConfig();
                on.RunAsAdmin = true;
                on.AdminLauncher = Path.Combine(root, "gone", Updater.ExeName);
                Store.Save(Store.ConfigPath, on);
                File.Delete(Store.DevicesPath); // a first run: the welcome is shown and nothing is scanned
                var admin = new MainViewModel();
                admin.Start();
                admin.Confirm = question => { asked.Add(question); return true; };
                admin.RestartAsAdmin = () => { restarts.Add("restart"); return ""; };
                Check("the protected copy knows what it is", AdminStart.IsProtectedCopy && admin.AdminMode && admin.AdminStatus == "On. SecHUD has administrator rights, and Windows does not ask at each start.");
                admin.ToggleAdminCommand.Execute(null);
                Check("turning it off there removes the tasks at once and leaves the copy until SecHUD closes", !admin.AdminMode && !Store.LoadConfig().RunAsAdmin && tasks.Count == 0 && File.Exists(AdminStart.ProtectedExe)
                    && admin.SettingsStatus.StartsWith("Administrator mode is off. This copy keeps its rights until you close SecHUD.")
                    && admin.SettingsStatus.EndsWith("Start with Windows is off too: switch it on again after reopening SecHUD.") && admin.AdminStatus == "Off. This copy has administrator rights until you close it.");
                int before = restarts.Count;
                asked.Clear();
                admin.ToggleAdminCommand.Execute(null);
                Check("turning it back on there puts the task back without a restart", admin.AdminMode && restarts.Count == before && asked.Count == 1 && !asked[0].Contains("restarts now")
                    && tasks.Contains(AdminStart.OpenTask) && Store.LoadConfig().RunAsAdmin);
                admin.Shutdown();

                // The demo never changes it.
                Updater.AppDirOverride = launcherDir;
                File.Delete(Store.ConfigPath);
                Elevation.StateReader = () => Elevation.Able;
                var demo = new MainViewModel();
                demo.LoadDemo();
                demo.Confirm = question => true;
                demo.RestartAsAdmin = () => { restarts.Add("demo"); return ""; };
                demo.ToggleAdminCommand.Execute(null);
                Check("the demo never switches administrator mode or restarts", !demo.AdminMode && !restarts.Contains("demo") && demo.FooterNote.StartsWith("Demo:"));

                // Uninstalling removes what administrator mode added, and stops if Windows refuses.
                ISetupSystem realSetup = Installer.Windows;
                var refusing = new FakeSetupSystem { AdminStartLeft = true };
                try
                {
                    Installer.Windows = refusing;
                    string uninstallError;
                    bool removed = Installer.Uninstall(new SetupOptions { Dir = Path.Combine(root, "installed") }, null, out uninstallError);
                    Check("an uninstall that may not remove the protected copy removes nothing and says how to finish", !removed && uninstallError.StartsWith("Windows was not given permission")
                        && uninstallError.Contains("Nothing was removed") && refusing.Calls.SequenceEqual(new[] { "unadmin" }));
                }
                finally { Installer.Windows = realSetup; }
            }
            finally
            {
                AdminStart.TaskTool = realTool;
                AdminStart.Protector = realProtector;
                AdminStart.ProtectedDirOverride = null;
                Updater.AppDirOverride = null;
                try { Directory.Delete(root, true); } catch { }
            }
        }
        finally
        {
            Elevation.StateReader = realState;
            Elevation.Starter = realStarter;
            File.Delete(Store.ConfigPath);
        }

        // On the build machine, which has administrator rights: the real Task Scheduler and real folder permissions.
        // The task is a harmless one with a made-up name, and it is removed again straight away.
        if (Path.DirectorySeparatorChar == '\\' && Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true" && Elevation.IsElevated)
        {
            string name = "\\SecHUD build check " + Guid.NewGuid().ToString("N").Substring(0, 8);
            string cmd = Path.Combine(Environment.SystemDirectory, "cmd.exe");
            bool added = AdminStart.Register(name, AdminStart.TaskXml(cmd, "/c exit 0", Elevation.CurrentUserSid(), true, "A check by SecHUD's build. Safe to delete."));
            bool seen = AdminStart.Exists(name);
            bool ran = AdminStart.Run(name);
            bool gone = AdminStart.Delete(name) && !AdminStart.Exists(name);
            Console.WriteLine("INFO  real Task Scheduler: added " + added + ", found " + seen + ", ran " + ran + ", removed " + gone);
            Check("Windows accepts the task SecHUD writes, finds it and removes it", added && seen && gone);
            bool openOnly = AdminStart.Register(name, AdminStart.TaskXml(cmd, "", Elevation.CurrentUserSid(), false, "A check by SecHUD's build. Safe to delete."));
            Check("and the one with no trigger and no arguments", openOnly && AdminStart.Delete(name));

            string folder = Path.Combine(Path.GetTempPath(), "sechud-protect-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(folder);
            try
            {
                bool before = AdminStart.IsProtected(folder);
                AdminStart.Protector(folder);
                File.WriteAllText(Path.Combine(folder, "inside.txt"), "x");
                Console.WriteLine("INFO  folder permissions: an ordinary temp folder protected " + before + ", after locking " + AdminStart.IsProtected(folder));
                Check("a locked folder leaves ordinary users no way to change it", !before && AdminStart.IsProtected(folder));
            }
            finally { try { Directory.Delete(folder, true); } catch { } }
        }

        // On Windows, ask the real account. Nothing is started.
        if (Path.DirectorySeparatorChar == '\\')
        {
            string state = Elevation.State();
            Console.WriteLine("INFO  this account, as Windows describes it: " + state);
            Check("Windows says whether this account has, can have or cannot have administrator rights", state == Elevation.Elevated || state == Elevation.Able || state == Elevation.Unable);
        }
    }

    static void PortAlertsOnce()
    {
        Console.WriteLine("-- a new port is reported once --");
        DateTime now = new DateTime(2026, 12, 9, 23, 1, 0);
        var alerted = new List<string>();
        Check("a port nobody has reported yet is news", !PortAlerts.Reported(alerted, 2869, "System", now) && !PortAlerts.Reported(null, 2869, "System", now));
        PortAlerts.Remember(alerted, 2869, "System", now);
        Check("once reported it is not reported again when it closes and reopens", alerted.Count == 1 && alerted[0] == "2869|System|2026-12-09T23:01:00"
            && PortAlerts.Reported(alerted, 2869, "System", now.AddMinutes(1)) && PortAlerts.Reported(alerted, 2869, "system", now.AddDays(29)));
        Check("another port, or another program on the same port, is still news", !PortAlerts.Reported(alerted, 2870, "System", now) && !PortAlerts.Reported(alerted, 2869, "nc", now));
        Check("when Windows cannot name the program, the port alone decides", PortAlerts.Reported(alerted, 2869, "", now) && PortAlerts.Reported(alerted, 2869, null, now) && PortAlerts.Reported(alerted, 2869, "pid 4", now));
        Check("after 30 days a port that comes back is news again", !PortAlerts.Reported(alerted, 2869, "System", now.AddDays(30)));
        PortAlerts.Remember(alerted, 2869, "System", now.AddDays(2));
        PortAlerts.Remember(alerted, 2869, "nc", now.AddDays(2));
        PortAlerts.Remember(alerted, 5357, "Sys|tem", now.AddDays(3));
        Check("remembering again keeps one line per port and program", alerted.Count == 3 && alerted[0] == "2869|System|2026-12-11T23:01:00" && alerted[1].StartsWith("2869|nc|") && alerted[2].StartsWith("5357|Sys tem|"));
        alerted.Add("rubbish"); alerted.Add("12|x|not a date"); alerted.Add("80|old|2026-01-01T00:00:00");
        Check("a damaged line never hides a port", !PortAlerts.Reported(alerted, 12, "x", now) && !PortAlerts.Reported(alerted, 80, "old", now));
        PortAlerts.Tidy(alerted, now.AddDays(4));
        Check("tidying drops what is too old or cannot be read", alerted.Count == 3 && alerted.All(a => a.StartsWith("2869|") || a.StartsWith("5357|")));
        PortAlerts.Tidy(alerted, now.AddDays(40));
        PortAlerts.Tidy(null, now);
        Check("and in the end everything expires", alerted.Count == 0);

        Check("the alert names what the port is usually for, when SecHUD knows", PortAlerts.Text(2869, "System", "") == "new listening port 2869 (System, usually Windows device discovery)"
            && PortAlerts.Text(4444, "nc", "not signed") == "new listening port 4444 (nc, not signed)" && PortAlerts.Text(4444, "", null) == "new listening port 4444");
        DoorInfo upnp = Doors.Lookup(2869);
        Check("port 2869 is explained as Windows' own, to leave alone", upnp != null && upnp.Verdict == Doors.Leave && upnp.What.Contains("comes and goes on its own"));

        var state = AppState.CreateDefault();
        state.Normalize();
        Check("an older state file gets an empty memory, not a missing one", state.AlertedPorts != null && state.AlertedPorts.Count == 0);
    }

    static void DriversTab()
    {
        var now = new DateTime(2026, 12, 9, 15, 0, 0);
        var drivers = new List<DriverInfo>
        {
            new DriverInfo { Device = "Zeta Graphics Card", Provider = "Zeta", Version = "32.0.1", Date = now.AddMonths(-4), Kind = "DISPLAY", Inf = "oem12.inf", Signed = true },
            new DriverInfo { Device = "Game Controller Adapter", Provider = "Example Devices", Version = "1.0.0.4", Date = now.AddYears(-8), Kind = "HIDCLASS", Inf = "oem31.inf", Signed = false },
            new DriverInfo { Device = "Old Network Card", Provider = "Acme", Version = "9.1", Date = now.AddYears(-6), Kind = "NET", Inf = "oem7.inf", Signed = true },
            new DriverInfo { Device = "Alpha Mouse", Provider = "", Maker = "Alpha Corp", Version = "", Date = null, Kind = "MOUSE", Inf = "oem18.inf", Signed = true },
            new DriverInfo { Device = "HID Keyboard Device", Provider = "Microsoft", Version = "10.0.26100.1", Date = new DateTime(2006, 6, 21), Kind = "KEYBOARD", Inf = "keyboard.inf", Signed = true },
            new DriverInfo { Device = "Odd Microsoft Thing", Provider = "microsoft corporation", Version = "1.0", Date = new DateTime(2006, 6, 21), Kind = "SYSTEM", Inf = "odd.inf", Signed = false },
            null
        };
        var problems = new List<DeviceProblem> { new DeviceProblem { Device = "Bluetooth USB Adapter", Code = 28 }, new DeviceProblem { Device = "Switched Off Thing", Code = 22 }, new DeviceProblem { Device = "Unplugged Thing", Code = 45 }, null };

        Check("a driver that comes with Windows is told apart by who supplied it", Drivers.IsMicrosoft(drivers[4]) && Drivers.IsMicrosoft(drivers[5]) && !Drivers.IsMicrosoft(drivers[0]) && !Drivers.IsMicrosoft(drivers[3]) && !Drivers.IsMicrosoft(null));
        Check("a device problem number is put in plain words, with something to do", Drivers.ProblemText(28)[0] == "Windows has no working driver for it." && Drivers.ProblemText(28)[1].StartsWith("Open Windows Update, go to Optional updates")
            && Drivers.ProblemText(43)[0] == "The device reported a problem and stopped." && Drivers.ProblemText(14)[1] == "Restart the PC." && Drivers.ProblemText(22)[0] == "It is switched off."
            && Drivers.ProblemText(48)[0].StartsWith("Windows blocked its driver") && Drivers.ProblemText(99)[0] == "Windows reports problem number 99 for it." && Drivers.ProblemText(99)[1].Contains("Device Manager code 99"));
        Check("the advice never sends anyone to a driver download tool", new[] { 1, 10, 14, 22, 28, 43, 48, 52, 99 }.All(c => !Drivers.ProblemText(c)[1].ToLowerInvariant().Contains("driver updater") && !Drivers.ProblemText(c)[1].ToLowerInvariant().Contains("download site")));
        Check("a device switched off or unplugged on purpose is not a problem", !Drivers.IsRealProblem(22) && !Drivers.IsRealProblem(45) && !Drivers.IsRealProblem(47) && !Drivers.IsRealProblem(0) && Drivers.IsRealProblem(28) && Drivers.IsRealProblem(43));
        Check("old means another maker's driver from more than five years back, never Windows' own", Drivers.IsOld(drivers[2], now) && Drivers.IsOld(drivers[1], now) && !Drivers.IsOld(drivers[0], now)
            && !Drivers.IsOld(drivers[4], now) && !Drivers.IsOld(drivers[3], now) && !Drivers.IsOld(null, now) && Drivers.DateText(new DateTime(2020, 3, 5)) == "Mar 2020" && Drivers.DateText(null) == "no date");

        List<DriverRow> rows = Drivers.Rows(drivers, problems, now, false, "");
        Check("the list starts with what is not working, then unsigned, then old, then the rest by name",
            rows.Select(r => r.Device).SequenceEqual(new[] { "Bluetooth USB Adapter", "Game Controller Adapter", "Odd Microsoft Thing", "Old Network Card", "Alpha Mouse", "Zeta Graphics Card" })
            && rows.Select(r => r.Level).SequenceEqual(new[] { "act", "caution", "caution", "note", "ok", "ok" }) && rows.Select(r => r.Verdict).Take(4).SequenceEqual(new[] { "Not working", "Not signed", "Not signed", "Old" }));
        Check("Windows' own drivers are hidden unless asked for, except one that is not signed", !rows.Any(r => r.Device == "HID Keyboard Device") && rows.Any(r => r.Device == "Odd Microsoft Thing")
            && Drivers.Rows(drivers, problems, now, true, "").Any(r => r.Device == "HID Keyboard Device" && r.Detail == "Comes with Windows. Version 10.0.26100.1."));
        Check("each line says who made the driver, its version and its date", rows[5].Detail == "By Zeta. Version 32.0.1, Aug 2026." && rows[4].Detail == "By Alpha Corp. Version not given, no date."
            && rows[0].Detail == "Windows has no working driver for it." && rows[0].Advice.Length > 0 && rows[1].Advice.StartsWith("Windows cannot vouch for who made this driver")
            && rows[3].Advice.Contains("Old is not broken") && rows[5].Advice == "");
        Check("the search looks at the device and the maker", Drivers.Rows(drivers, problems, now, false, "zeta").Count == 1 && Drivers.Rows(drivers, problems, now, false, "ACME").Single().Device == "Old Network Card"
            && Drivers.Rows(drivers, problems, now, false, "nothing like this").Count == 0 && Drivers.Rows(null, null, now, false, null).Count == 0);

        string[] headline = Drivers.Headline(drivers, problems, now);
        Check("the headline counts devices that are not working first", headline[0] == "One device is not working." && headline[1] == "6 drivers are installed. 2 come with Windows and 4 are from other makers.");
        Check("with every device working, unsigned drivers are the headline", Drivers.Headline(drivers, null, now)[0] == "2 drivers are not signed."
            && Drivers.Headline(drivers.Where(d => d != null && d.Signed).ToList(), null, now)[0] == "Your drivers look fine."
            && Drivers.Headline(drivers.Where(d => d != null && d.Signed).ToList(), null, now)[1].EndsWith("Every device is working and every driver is signed.")
            && Drivers.Headline(null, null, now)[0] == "Your drivers look fine.");

        string report = Drivers.Report(drivers, problems, now);
        Check("the report lists what is worth a look and then every driver", report.StartsWith("SecHUD driver report, 2026-12-09 15:00") && report.Contains("WORTH A LOOK (4)") && report.Contains("ALL DRIVERS (6)")
            && report.Contains("Not working: Bluetooth USB Adapter. Windows has no working driver for it.") && report.Contains("Game Controller Adapter | HIDCLASS | Example Devices | 1.0.0.4 | 2018-12-09 | NOT SIGNED | oem31.inf")
            && report.Contains("HID Keyboard Device | KEYBOARD | Microsoft"));
        Check("the report names neither this PC nor its user", report.IndexOf(Environment.MachineName, StringComparison.OrdinalIgnoreCase) < 0 && (Environment.UserName.Length < 3 || report.IndexOf(Environment.UserName, StringComparison.OrdinalIgnoreCase) < 0));
        Check("the backup command is Windows' own export of every non-Windows driver", Drivers.BackupArguments("C:\\Users\\ty\\Documents\\SecHUD Driver Backups\\2026-12-09 1500\\") == "/export-driver * \"C:\\Users\\ty\\Documents\\SecHUD Driver Backups\\2026-12-09 1500\""
            && Drivers.PnpUtil.EndsWith("pnputil.exe") && Drivers.RestoreSteps("D:\\Backup").Contains("D:\\Backup") && Drivers.RestoreSteps("D:\\Backup").Contains("SecHUD does not install drivers itself"));

        // Which offered updates are worth installing.
        const string goodId = "12345678-1234-1234-1234-123456789abc";
        Func<string, DateTime?, DriverUpdate> offer = (device, date) => new DriverUpdate { Id = goodId, Title = "An update", Device = device, Date = date };
        DriverUpdate judged = offer("Old Network Card", now.AddMonths(-2));
        Drivers.Judge(judged, drivers, problems);
        Check("an offered driver newer than the installed one is put in", judged.Install && judged.Verdict == "Newer than the driver you have, which is from Dec 2020.");
        judged = offer("zeta graphics card", now.AddYears(-2));
        Drivers.Judge(judged, drivers, problems);
        Check("an offered driver that is older than the installed one is left alone", !judged.Install && judged.Verdict == "Not newer than the driver you have, which is from Aug 2026. SecHUD leaves it alone.");
        judged = offer("Zeta Graphics Card", now.AddMonths(-4));
        Drivers.Judge(judged, drivers, problems);
        Check("the same date is not newer", !judged.Install && judged.Verdict.StartsWith("Not newer"));
        judged = offer("Bluetooth USB Adapter", now.AddYears(-3));
        Drivers.Judge(judged, drivers, problems);
        Check("a driver for a device that is not working is put in whatever its date", judged.Install && judged.Verdict == "This device is not working, and this driver is for it.");
        // Windows Update often names a device differently from Device Manager. The hardware ID settles it.
        var byId = new List<DriverInfo> { new DriverInfo { Device = "Intel(R) UHD Graphics", Version = "31.0.101.5186", Date = now.AddMonths(-10), HardwareIds = new List<string> { @"PCI\VEN_8086&DEV_9A49&SUBSYS_0A6B1028&REV_01", @"PCI\VEN_8086&DEV_9A49" } } };
        judged = offer("Intel Corporation Display", now.AddYears(-4)); judged.HardwareId = @"pci\ven_8086&dev_9a49";
        Drivers.Judge(judged, byId, null);
        bool olderById = !judged.Install && judged.Verdict.StartsWith("Not newer than the driver you have");
        judged = offer("Intel Corporation Display", now.AddMonths(-1)); judged.HardwareId = @"PCI\VEN_8086&DEV_9A49";
        Drivers.Judge(judged, byId, null);
        bool newerById = judged.Install;
        judged = offer("", now.AddMonths(-1)); judged.HardwareId = @"PCI\VEN_8086&DEV_0000";
        Drivers.Judge(judged, byId, null);
        Check("a driver is matched to its device by hardware ID even when the names differ", olderById && newerById && !judged.Install && judged.Verdict.StartsWith("SecHUD could not find the driver you have"));
        judged = offer("Mystery Device", now.AddYears(-3)); judged.HardwareId = @"USB\VID_1234&PID_0001";
        Drivers.Judge(judged, byId, new List<DeviceProblem> { new DeviceProblem { Device = "Unknown device", Code = 28, HardwareIds = new List<string> { @"USB\VID_1234&PID_0001" } } });
        Check("a device with no driver at all gets the one Windows Update has for it", judged.Install && judged.Verdict == "This device is not working, and this driver is for it.");

        judged = offer("Something Not Installed", now);
        Drivers.Judge(judged, drivers, problems);
        bool unknownLeft = !judged.Install && judged.Verdict.StartsWith("SecHUD could not find the driver you have for this device");
        judged = offer("Alpha Mouse", now);
        Drivers.Judge(judged, drivers, problems);
        Check("a driver that cannot be compared is left alone, with where to install it yourself", unknownLeft && !judged.Install && judged.Verdict.EndsWith("You can still install it yourself in Windows Update."));
        judged = offer("Old Network Card", now); judged.NeedsLicence = true;
        Drivers.Judge(judged, drivers, problems);
        bool licenceLeft = !judged.Install && judged.Verdict.StartsWith("Windows wants licence terms accepted for this one, and SecHUD does not accept terms for you.");
        judged = offer("Old Network Card", null);
        Drivers.Judge(judged, drivers, problems);
        bool undatedLeft = !judged.Install;
        judged = offer("Old Network Card", now); judged.Id = "not-an-id";
        Drivers.Judge(judged, drivers, problems);
        Check("licence terms, no date or no proper ID all mean SecHUD leaves it alone", licenceLeft && undatedLeft && !judged.Install && judged.Verdict.StartsWith("SecHUD could not tell which device"));

        string installLine = Drivers.InstallArguments("C:\\Users\\ty\\AppData\\Local\\SecHUD\\result.txt", new[] { goodId, "not an id", "x\" & calc", null, "11111111-2222-3333-4444-555555555555" });
        Check("the install request names updates by Windows Update ID and nothing else", installLine == "--install-driver-updates=\"C:\\Users\\ty\\AppData\\Local\\SecHUD\\result.txt\" " + goodId + " 11111111-2222-3333-4444-555555555555"
            && Drivers.IsUpdateId(goodId) && !Drivers.IsUpdateId("{" + goodId + "}") && !Drivers.IsUpdateId("") && !Drivers.IsUpdateId(null));
        string[] request = Drivers.ParseInstallArguments(new[] { "--install-driver-updates=C:\\x\\result.txt", goodId, "--tray", "rm -rf", "11111111-2222-3333-4444-555555555555" });
        Check("it is read back the same way, and anything that is not an ID is dropped", request != null && request.SequenceEqual(new[] { "C:\\x\\result.txt", goodId, "11111111-2222-3333-4444-555555555555" })
            && Drivers.ParseInstallArguments(new[] { "--tray" }) == null && Drivers.ParseInstallArguments(new string[0]) == null && Drivers.ParseInstallArguments(null) == null
            && Drivers.ParseInstallArguments(new[] { "--install-driver-updates=" }) == null && Drivers.ParseInstallArguments(new[] { "--demo", "--install-driver-updates=x" }) == null);

        string resultFile = Path.Combine(Path.GetTempPath(), "sechud-driver-result-" + Guid.NewGuid().ToString("N") + ".txt");
        File.WriteAllText(resultFile, "ok\tAcme - Net - 10.2\nok\tBeta - Audio - 3\nfailed\tGamma - Display - 1\tWindows error 0x80240022\nrestart\njunk line\n");
        DriverInstallResult installed = Drivers.ReadInstallResult(resultFile);
        Check("the result file is read into what went in, what did not and whether to restart", installed.Installed.SequenceEqual(new[] { "Acme - Net - 10.2", "Beta - Audio - 3" })
            && installed.Failed.SequenceEqual(new[] { "Gamma - Display - 1 (Windows error 0x80240022)" }) && installed.Restart
            && Drivers.Summary(installed) == "Windows installed 2 drivers. 1 did not go in: Gamma - Display - 1 (Windows error 0x80240022). Restart the PC to finish.");
        File.WriteAllText(resultFile, "error\tThe service is stopped.\n");
        Check("a Windows Update that could not be reached is said so, and a missing file means nothing was installed", Drivers.Summary(Drivers.ReadInstallResult(resultFile)) == "Nothing was installed. Windows Update said: The service is stopped."
            && Drivers.Summary(Drivers.ReadInstallResult(resultFile + ".nope")) == "Nothing was installed." && Drivers.Summary(null) == "Nothing was installed.");
        File.Delete(resultFile);

        Func<List<DriverInfo>> realDrivers = Drivers.DriverReader;
        Func<List<DeviceProblem>> realProblems = Drivers.ProblemReader;
        Func<List<DriverUpdate>> realUpdates = Drivers.UpdateReader;
        Func<string, string, int, bool, ToolRun> realRunner = Drivers.Runner;
        Func<string> realState = Elevation.StateReader;
        string scratch = Path.Combine(Path.GetTempPath(), "sechud-drivers-" + Guid.NewGuid().ToString("N"));
        try
        {
            Drivers.BackupRootOverride = scratch;
            Check("a backup made now goes in its own dated folder", Drivers.BackupFolder(now) == Path.Combine(scratch, "2026-12-09 1500") && Drivers.MeasureBackup(Path.Combine(scratch, "nope")).SequenceEqual(new long[] { 0, 0 }));

            var runs = new List<string>();
            Func<string, string, int, bool, ToolRun> exporting = (exe, arguments, seconds, elevated) =>
            {
                runs.Add(Path.GetFileName(exe) + " " + (elevated ? "as administrator" : "as is") + " " + arguments);
                int a = arguments.IndexOf('"') + 1;
                string folder = arguments.Substring(a, arguments.LastIndexOf('"') - a);
                foreach (string package in new[] { "oem12.inf_amd64_1", "oem31.inf_amd64_2" })
                {
                    Directory.CreateDirectory(Path.Combine(folder, package));
                    File.WriteAllBytes(Path.Combine(folder, package, "driver.sys"), new byte[600000]);
                }
                return new ToolRun { Started = true, ExitCode = 0, Output = "Exported 2 driver packages." };
            };
            Drivers.DriverReader = () => drivers.Where(d => d != null).ToList();
            Drivers.ProblemReader = () => problems.Where(p => p != null).ToList();
            const string newerId = "aaaaaaaa-1111-2222-3333-444444444444", olderId = "bbbbbbbb-1111-2222-3333-444444444444";
            Drivers.UpdateReader = () => new List<DriverUpdate>
            {
                new DriverUpdate { Id = newerId, Title = "Acme - Net - 10.2", Device = "Old Network Card", Date = DateTime.Now.AddMonths(-6), Detail = "For Old Network Card, by Acme." },
                new DriverUpdate { Id = olderId, Title = "Zeta - Display - 20.0", Device = "Zeta Graphics Card", Date = DateTime.Now.AddYears(-3), Detail = "For Zeta Graphics Card, by Zeta." }
            };
            Drivers.Runner = exporting;
            Elevation.StateReader = () => Elevation.Able;

            File.Delete(Store.ConfigPath);
            var vm = new MainViewModel();
            var asked = new List<string>();
            var messages = new List<string>();
            bool answer = false;
            vm.Confirm = question => { asked.Add(question); return answer; };
            vm.ShowMessage = text => messages.Add(text);
            Check("the driver list is not read until its tab is opened", vm.DriverRows.Count == 0 && vm.DriversTitle == "Looking at your drivers...");
            vm.LoadDrivers();
            for (int i = 0; i < 400 && vm.DriversTitle.StartsWith("Looking"); i++) Thread.Sleep(25);
            for (int i = 0; i < 100 && vm.DriverRows.Count == 0; i++) Thread.Sleep(25);
            Check("the tab shows the headline and the list, worst first", vm.DriversTitle == "One device is not working." && vm.DriverRows.Count == 6 && vm.DriverRows[0].Device == "Bluetooth USB Adapter" && vm.DriverRows[0].Level == "act"
                && vm.DriverRows[0].HasAdvice && !vm.DriverRows[5].HasAdvice && vm.DriversListNote == "Showing 6. The 1 that come with Windows are hidden.");
            vm.DriverRows[0].AdviceCommand.Execute(null);
            Check("What to do explains the problem and the way out", messages.Count == 1 && messages[0].StartsWith("Bluetooth USB Adapter") && messages[0].Contains("Optional updates"));
            vm.ShowWindowsDrivers = true;
            Check("ticking the box shows Windows' own drivers too", vm.DriverRows.Count == 7 && vm.DriversListNote == "Showing 7.");
            vm.DriverFilter = "acme";
            Check("typing narrows the list", vm.DriverRows.Count == 1 && vm.DriverRows[0].Device == "Old Network Card" && vm.DriverRows[0].Verdict == "Old");
            vm.DriverFilter = "";
            vm.ShowWindowsDrivers = false;

            Check("updates are not looked up until asked", vm.DriverUpdates.Count == 0 && vm.DriverUpdateStatus.StartsWith("Not checked yet.") && vm.CanCheckDriverUpdates && vm.CanUpdateDrivers);
            answer = false;
            vm.UpdateDriversCommand.Execute(null);
            for (int i = 0; i < 400 && (asked.Count == 0 || !vm.CanCheckDriverUpdates); i++) Thread.Sleep(25);
            Check("one press of Update drivers now asks Windows Update itself, then lists what would go in and waits for a yes", vm.DriverUpdates.Count == 2 && asked.Count == 1
                && asked[0].StartsWith("Update 1 driver now?") && asked[0].Contains("Acme - Net - 10.2") && vm.DriverUpdateStatus.StartsWith("Windows Update has 2 driver updates"));
            vm.CheckDriverUpdatesCommand.Execute(null);
            for (int i = 0; i < 400 && (vm.DriverUpdates.Count == 0 || !vm.CanCheckDriverUpdates); i++) Thread.Sleep(25);
            Check("what Windows Update offers is listed, and each is compared with the driver that is installed", vm.DriverUpdates.Count == 2 && vm.DriverUpdates[0].Title == "Acme - Net - 10.2"
                && vm.DriverUpdates[0].WillInstall && vm.DriverUpdates[0].Verdict.StartsWith("Newer than the driver you have, which is from ")
                && !vm.DriverUpdates[1].WillInstall && vm.DriverUpdates[1].Verdict.StartsWith("Not newer than the driver you have") && vm.DriverUpdates[1].Verdict.EndsWith("SecHUD leaves it alone.")
                && vm.DriverUpdateStatus == "Windows Update has 2 driver updates for this PC. 1 is newer than what you have." && vm.CanUpdateDrivers);

            // Update drivers now.
            var installs = new List<string>();
            string installOutcome = "ok\tAcme - Net - 10.2\nrestart\n";
            Func<string, string, int, bool, ToolRun> realRunnerHere = Drivers.Runner;
            Drivers.Runner = (exe, arguments, seconds, elevated) =>
            {
                installs.Add((elevated ? "as administrator " : "as is ") + arguments);
                string[] parsed = Drivers.ParseInstallArguments(new[] { arguments.Substring(0, arguments.LastIndexOf('"') + 1) }.Concat(arguments.Substring(arguments.LastIndexOf('"') + 1).Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries)).ToArray());
                if (installOutcome == null) return new ToolRun { Started = false, Error = "declined" };
                File.WriteAllText(parsed[0], installOutcome);
                return new ToolRun { Started = true, ExitCode = 0 };
            };
            int askedBefore = asked.Count;
            answer = false;
            vm.UpdateDriversCommand.Execute(null);
            Check("Update drivers now lists what will go in, says Windows does it, and asks first", asked.Count == askedBefore + 1 && asked.Last().StartsWith("Update 1 driver now?") && asked.Last().Contains("Acme - Net - 10.2")
                && !asked.Last().Contains("Zeta - Display") && asked.Last().Contains("Windows Update downloads and installs it. SecHUD only asks it to.") && asked.Last().Contains("restart")
                && asked.Last().Contains("You have no driver backup yet") && asked.Last().Contains("Windows asks for permission") && installs.Count == 0);
            answer = true;
            installOutcome = null;
            vm.UpdateDriversCommand.Execute(null);
            for (int i = 0; i < 400 && !vm.DriverUpdateStatus.StartsWith("Windows was not given"); i++) Thread.Sleep(25);
            for (int i = 0; i < 100 && !vm.CanCheckDriverUpdates; i++) Thread.Sleep(25);
            Check("a no at Windows' prompt installs nothing and says so", vm.DriverUpdateStatus == "Windows was not given permission, so nothing was installed." && installs.Count == 1 && vm.DriverUpdates.Count == 2 && vm.CanUpdateDrivers);
            installOutcome = "ok\tAcme - Net - 10.2\nrestart\n";
            vm.UpdateDriversCommand.Execute(null);
            for (int i = 0; i < 400 && !vm.DriverUpdateStatus.StartsWith("Windows installed"); i++) Thread.Sleep(25);
            for (int i = 0; i < 100 && !vm.CanCheckDriverUpdates; i++) Thread.Sleep(25);
            Check("a yes has Windows install only the newer driver, by its Windows Update ID", installs.Count == 2 && installs[1].StartsWith("as administrator --install-driver-updates=\"") && installs[1].EndsWith("\" " + newerId)
                && !installs[1].Contains(olderId));
            Check("the result says what went in and that a restart finishes it", vm.DriverUpdateStatus == "Windows installed 1 driver. Restart the PC to finish." && vm.FooterNote == "Drivers updated. Restart the PC to finish."
                && vm.Events.Any(e => (e.RawMessage ?? e.Message ?? "").Contains("Windows Update installed 1 driver updates: Acme - Net - 10.2")));
            Check("what went in is taken off the list, and the older one is still left alone", vm.DriverUpdates.Count == 1 && vm.DriverUpdates[0].Title == "Zeta - Display - 20.0"
                && !File.Exists(Path.Combine(Store.Dir, "driver-update-result.txt")));
            int askedAfter = asked.Count;
            vm.UpdateDriversCommand.Execute(null);
            Check("pressing it again with only an older driver on offer installs nothing and says why", installs.Count == 2 && asked.Count == askedAfter
                && vm.FooterNote == "Nothing to install: none of the offered drivers is newer than what you have.");
            Drivers.Runner = realRunnerHere;
            for (int i = 0; i < 100 && vm.DriversTitle.StartsWith("Looking"); i++) Thread.Sleep(25);
            Thread.Sleep(150);
            Drivers.UpdateReader = () => new List<DriverUpdate>();
            vm.CheckDriverUpdatesCommand.Execute(null);
            for (int i = 0; i < 400 && !vm.DriverUpdateStatus.StartsWith("Windows Update has no"); i++) Thread.Sleep(25);
            Check("no updates is said plainly, and there is nothing to install", vm.DriverUpdates.Count == 0 && vm.DriverUpdateStatus.StartsWith("Windows Update has no driver updates for this PC. Checked "));
            for (int i = 0; i < 100 && !vm.CanUpdateDrivers; i++) Thread.Sleep(25);
            vm.UpdateDriversCommand.Execute(null);
            Check("with nothing on offer the button says so and Windows is not asked for anything", vm.FooterNote == "Windows Update has no driver updates for this PC.");
            Drivers.UpdateReader = () => { throw new InvalidOperationException("The service is stopped."); };
            for (int i = 0; i < 100 && !vm.CanCheckDriverUpdates; i++) Thread.Sleep(25);
            vm.CheckDriverUpdatesCommand.Execute(null);
            for (int i = 0; i < 400 && !vm.DriverUpdateStatus.StartsWith("Windows Update could not"); i++) Thread.Sleep(25);
            Check("a Windows Update that cannot be asked is reported, with the way to look yourself", vm.DriverUpdateStatus == "Windows Update could not be asked: The service is stopped. You can still look yourself with Open Windows Update.");

            // Backup.
            asked.Clear();
            answer = false;
            Check("there is no backup to open at first", !vm.HasDriverBackup && vm.DriverBackupStatus == "No backup made yet." && vm.CanBackupDrivers);
            vm.BackupDriversCommand.Execute(null);
            Check("a backup says where it goes and that Windows will ask, and waits for a yes", asked.Count == 1 && asked[0].StartsWith("Back up your drivers?") && asked[0].Contains(scratch)
                && asked[0].Contains("Windows asks for permission") && runs.Count == 0 && !Directory.Exists(scratch));
            answer = true;
            vm.BackupDriversCommand.Execute(null);
            for (int i = 0; i < 400 && !vm.HasDriverBackup; i++) Thread.Sleep(25);
            for (int i = 0; i < 100 && !vm.CanBackupDrivers; i++) Thread.Sleep(25);
            Check("a yes has Windows export the drivers, as administrator", runs.Count == 1 && runs[0].StartsWith("pnputil.exe as administrator /export-driver * \"" + scratch) && vm.HasDriverBackup);
            Check("it reports how many packages and how big", vm.DriverBackupStatus.StartsWith("Backed up 2 driver packages, 1 MB, to " + scratch) && vm.FooterNote == "Driver backup finished."
                && vm.Events.Any(e => (e.RawMessage ?? e.Message ?? "").Contains("backed up 2 driver packages")));
            messages.Clear();
            vm.DriverRestoreHelpCommand.Execute(null);
            Check("how to put a driver back names that backup's folder", messages.Count == 1 && messages[0].Contains(scratch) && messages[0].Contains("Update driver"));

            Elevation.StateReader = () => Elevation.Elevated;
            Drivers.Runner = (exe, arguments, seconds, elevated) => { runs.Add(elevated ? "asked again" : "no second prompt"); return new ToolRun { Started = false, Error = "declined" }; };
            messages.Clear();
            int folders = Directory.GetDirectories(scratch).Length;
            Thread.Sleep(1100); // the next backup folder is named by the minute, and must not be the one just made
            string kept = vm.DriverBackupStatus;
            Drivers.BackupRootOverride = Path.Combine(scratch, "second");
            vm.BackupDriversCommand.Execute(null);
            for (int i = 0; i < 400 && messages.Count == 0; i++) Thread.Sleep(25);
            Check("with administrator rights already there, Windows is not asked again", runs.Last() == "no second prompt" && !asked.Last().Contains("Windows asks for permission"));
            Check("a backup that did not happen says so and leaves no empty folder", messages.Count == 1 && messages[0].StartsWith("No backup was made.") && messages[0].Contains("not given permission")
                && (!Directory.Exists(Path.Combine(scratch, "second")) || Directory.GetDirectories(Path.Combine(scratch, "second")).Length == 0) && vm.DriverBackupStatus == kept);
            Drivers.BackupRootOverride = scratch;

            // A new window finds the backup that is already there.
            Drivers.Runner = exporting;
            var later = new MainViewModel();
            later.LoadDrivers();
            for (int i = 0; i < 400 && !later.HasDriverBackup; i++) Thread.Sleep(25);
            Check("the last backup is found again next time", later.HasDriverBackup && later.DriverBackupStatus.StartsWith("Last backup: ") && later.DriverBackupStatus.EndsWith("2 driver packages, 1 MB."));

            // A list Windows will not give.
            Drivers.DriverReader = () => { throw new UnauthorizedAccessException(); };
            var blocked = new MainViewModel();
            blocked.LoadDrivers();
            for (int i = 0; i < 400 && blocked.DriversTitle.StartsWith("Looking"); i++) Thread.Sleep(25);
            Check("a driver list that cannot be read is said so, not shown as fine", blocked.DriversTitle == "The driver list could not be read." && blocked.DriverRows.Count == 0);

            // The demo.
            runs.Clear();
            Drivers.DriverReader = () => { runs.Add("read"); return new List<DriverInfo>(); };
            File.Delete(Store.ConfigPath);
            var demo = new MainViewModel();
            demo.LoadDemo();
            demo.Confirm = question => true;
            demo.LoadDrivers();
            demo.CheckDriverUpdatesCommand.Execute(null);
            bool demoOffers = demo.CanUpdateDrivers && demo.DriverUpdates.Count == 2 && demo.DriverUpdates[0].WillInstall && !demo.DriverUpdates[1].WillInstall;
            demo.UpdateDriversCommand.Execute(null);
            demo.BackupDriversCommand.Execute(null);
            demo.SaveDriverReportCommand.Execute(null);
            Check("the demo's drivers are made up, and nothing is read, installed, backed up or saved", demo.DriversTitle == "One device is not working." && demo.DriverRows.Count == 6 && demo.DriverUpdates.Count == 2
                && demoOffers && runs.Count == 0 && demo.FooterNote.StartsWith("Demo:") && !demo.HasDriverBackup);
        }
        finally
        {
            Drivers.DriverReader = realDrivers; Drivers.ProblemReader = realProblems; Drivers.UpdateReader = realUpdates; Drivers.Runner = realRunner;
            Drivers.BackupRootOverride = null;
            Elevation.StateReader = realState;
            try { Directory.Delete(scratch, true); } catch { }
        }

        // On Windows, read the real driver list. On the build machine, also make a real backup into a scratch folder.
        if (Path.DirectorySeparatorChar == '\\')
        {
            List<DriverInfo> real = Drivers.DriverReader();
            List<DeviceProblem> realProblemList = Drivers.ProblemReader();
            Console.WriteLine("INFO  real drivers: " + real.Count + " installed, " + real.Count(d => !Drivers.IsMicrosoft(d)) + " from other makers, " + real.Count(d => !d.Signed) + " not signed, "
                + real.Count(d => d.Date.HasValue) + " dated, " + realProblemList.Count + " devices with a problem number");
            Check("Windows' driver list can be read, with names and versions", real.Count > 0 && real.All(d => d.Device.Length > 0 && d.Version.Length > 0) && real.Any(d => d.Date.HasValue));
            Check("a report can be written from the real list", Drivers.Report(real, realProblemList, DateTime.Now).Contains("ALL DRIVERS (" + real.Count + ")"));

            if (Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true" && Elevation.IsElevated)
            {
                string folder = Path.Combine(Path.GetTempPath(), "sechud-driver-backup-" + Guid.NewGuid().ToString("N"));
                Directory.CreateDirectory(folder);
                try
                {
                    ToolRun run = Drivers.Runner(Drivers.PnpUtil, Drivers.BackupArguments(folder), 600, false);
                    long[] size = Drivers.MeasureBackup(folder);
                    Console.WriteLine("INFO  real driver backup: started " + run.Started + ", exit " + run.ExitCode + ", timed out " + run.TimedOut + ", " + size[0] + " packages, " + PcCare.SizeText(size[1]));
                    Check("Windows' own tool accepts the backup command", run.Started && !run.TimedOut && (size[0] > 0 || run.ExitCode == 0 || (run.Output ?? "").Length > 0));
                }
                finally { try { Directory.Delete(folder, true); } catch { } }

                var search = System.Threading.Tasks.Task.Run(() => { try { return "found " + Drivers.UpdateReader().Count; } catch (Exception ex) { return "could not be asked: " + ex.GetType().Name; } });
                Console.WriteLine("INFO  real Windows Update driver search: " + (search.Wait(90000) ? search.Result : "still running after 90 seconds"));

                // The real "Update drivers now" path, asked for an update that does not exist: Windows Update is
                // searched for real, nothing matches, so nothing is downloaded or installed.
                string realResult = Path.Combine(Path.GetTempPath(), "sechud-driver-install-" + Guid.NewGuid().ToString("N") + ".txt");
                var install = System.Threading.Tasks.Task.Run(() => Drivers.RunInstall(realResult, new[] { "00000000-0000-0000-0000-000000000001" }));
                if (install.Wait(120000))
                {
                    DriverInstallResult asked = Drivers.ReadInstallResult(realResult);
                    Console.WriteLine("INFO  real install request for an update that is not there: exit " + install.Result + ", installed " + asked.Installed.Count + ", not installed " + asked.Failed.Count + ", error " + (asked.Error ?? "none"));
                    Check("asking Windows Update to install an update it does not have installs nothing and says so", asked.Installed.Count == 0 && (asked.Failed.Count == 1 || !string.IsNullOrEmpty(asked.Error)));
                }
                else Console.WriteLine("INFO  real install request: still running after 2 minutes");
                try { File.Delete(realResult); } catch { }
            }
        }
    }

    static void HelpersAndUndo()
    {
        // What Defender has caught.
        Check("Defender's status numbers are named, and an unknown one is shown as a number", Defender.StatusText(3) == "Quarantined" && Defender.StatusText(4) == "Removed" && Defender.StatusText(77) == "Status 77"
            && Defender.StatusNeedsAction(1) && Defender.StatusNeedsAction(102) && !Defender.StatusNeedsAction(3));
        DateTime? stamp = Defender.ParseCimTime("20261209201522.000000+000");
        Check("a Windows management time is read, with its offset", stamp.HasValue && stamp.Value.ToUniversalTime() == new DateTime(2026, 12, 9, 20, 15, 22, DateTimeKind.Utc)
            && Defender.ParseCimTime("20261209201522.000000-360").Value.ToUniversalTime() == new DateTime(2026, 12, 10, 2, 15, 22, DateTimeKind.Utc)
            && Defender.ParseCimTime("") == null && Defender.ParseCimTime("not a time at all") == null);
        Check("a caught file's path is shown without Defender's prefix", Defender.ResourcePath("file:_C:\\Users\\ty\\Downloads\\bad.exe") == "C:\\Users\\ty\\Downloads\\bad.exe"
            && Defender.ResourcePath("file:C:\\x\\y.dll") == "C:\\x\\y.dll" && Defender.ResourcePath("C:\\plain\\path.exe") == "C:\\plain\\path.exe" && Defender.ResourcePath("") == "");

        Func<List<CaughtItem>> realHistory = Defender.HistoryReader;
        Func<string> realFinder = Defender.ToolFinder;
        Func<string, string, int, bool, ToolRun> realRunner = Defender.Runner;
        Func<List<AvProduct>> realProducts = Defender.Products;
        try
        {
            Defender.HistoryReader = () => new List<CaughtItem>
            {
                new CaughtItem { Threat = "Old one", When = new DateTime(2026, 11, 1), Status = "Removed" },
                null,
                new CaughtItem { Threat = "New one", File = "C:\\bad.exe", When = new DateTime(2026, 12, 8), Status = "Quarantined" }
            };
            Check("what Defender caught is listed newest first", Defender.History().Select(i => i.Threat).SequenceEqual(new[] { "New one", "Old one" }));
            Defender.HistoryReader = () => { throw new InvalidOperationException("no access"); };
            Check("records that cannot be read give an empty list, not an error", Defender.History().Count == 0);

            // This PC in the device list.
            var devices = new List<DeviceRecord>
            {
                new DeviceRecord { Mac = "AA-BB-CC-00-00-01", Ip = "192.168.1.8", Online = true },
                new DeviceRecord { Mac = "AA-BB-CC-00-00-02", Ip = "192.168.1.9", Online = true },
                new DeviceRecord { Mac = "AA-BB-CC-00-00-03", Ip = "192.168.1.8", Online = false }
            };
            Scanner.MarkSelf(devices, "192.168.1.8");
            Check("the row with this PC's address is marked, and only while it is online", devices[0].Self && !devices[1].Self && !devices[2].Self);
            Scanner.MarkSelf(devices, null);
            Check("with no address of its own, nothing is marked", devices.All(d => !d.Self));

            var ports = new List<PortInfo>
            {
                new PortInfo { Port = 135, Process = "svchost" }, new PortInfo { Port = 139, Process = "System" }, new PortInfo { Port = 445, Process = "System" },
                new PortInfo { Port = 27036, Process = "steam" }, new PortInfo { Port = 902, Process = "vmware-authd" }, new PortInfo { Port = 50123, Process = "" }
            };
            List<DoorRow> own = Doors.DescribeOwn(ports, "192.168.1.8", new RouterSnapshot { Found = true });
            Check("this PC's own doors are the complete list: explained when known, named by program when not", own.Count == 5
                && own.Any(r => r.Name == "File and printer sharing" && r.Known) && own.Any(r => r.Name == "steam" && !r.Known && r.What.StartsWith("Opened by the program steam."))
                && own.Any(r => r.Name == "vmware-authd") && own.Any(r => r.Name == "Port 50123" && r.What == "SecHUD has no plain description for this port."));

            // Words explained.
            var card = new AlertCard { Title = "A new program now starts with Windows", What = "It is listening on port 4444.", Why = "It is not signed.", Do = "Check your router." };
            List<string> words = Guide.WordsIn(Guide.CardText(card)).Select(w => w.Key).ToList();
            Check("the words on a placard that need explaining are found, whole words only", words.SequenceEqual(new[] { "port", "router", "listening", "signed" })
                && Guide.WordsIn("An important report about transport.").Count == 0 && Guide.WordsIn("Two ports are open.").Any(w => w.Key == "port"));
            Check("each word gets one plain sentence", Guide.ExplainWords(card).StartsWith("Port: A numbered door on a computer.") && Guide.ExplainWords(card).Contains("\n\nRouter: ")
                && Guide.ExplainWords(new AlertCard { Title = "Nothing technical here" }) == "" && Guide.Glossary.All(g => g.Value.EndsWith(".") && g.Value.Length > 30));

            // The helper report.
            var cards = new List<AlertCard> { new AlertCard { Title = "A new device joined your network", What = "A device is connected.", Detail = "Address 192.168.1.47, device ID AA-BB-CC-00-00-02", Place = "network" } };
            string report = Guide.HelperReport("0.9.2", cards, new[] { new CheckRow("FIREWALL", "2/3 profiles", true, false) }, new[] { new CheckRow("GATEWAY", "mac ok", false, true) },
                "Last scan today at 3:10 PM: no threats.", "3:34 PM", "tyisa", "SIVADYT");
            Check("the helper report says how the PC stands in plain lines", report.StartsWith("SecHUD 0.9.2 report, last full scan at 3:34 PM") && report.Contains("One thing needs you.")
                && report.Contains("* A new device joined your network (Caution, on your network)") && report.Contains("FIREWALL: 2/3 profiles  <-- flagged") && report.Contains("GATEWAY: mac ok")
                && report.Contains("Virus scan: Last scan today at 3:10 PM: no threats."));
            Check("the helper report leaves out addresses and device IDs", !report.Contains("192.168.") && !report.Contains("AA-BB-CC") && report.Contains("(address hidden)")
                && Guide.HelperReport("0.9.2", null, null, null, "", "", "", "").Contains("Nothing is flagged right now."));

            Check("limited detection is recognised from the checks", MainViewModel.IsDetectionLimited(new[] { new CheckRow("FAILED LOGINS 24H", "no access", false, true) })
                && MainViewModel.IsDetectionLimited(new[] { new CheckRow("DETECTIONS", "0 open | partial", false, true) })
                && !MainViewModel.IsDetectionLimited(new[] { new CheckRow("FAILED LOGINS 24H", "0", false, true), new CheckRow("DETECTIONS", "0 open", false, true) }) && !MainViewModel.IsDetectionLimited(null));

            // In the window.
            File.Delete(Store.ConfigPath);
            File.Delete(Store.VirusPath);
            var calls = new List<string>();
            Defender.ToolFinder = () => "C:\\Defender\\MpCmdRun.exe";
            Defender.Products = () => new List<AvProduct>();
            Defender.Runner = (exe, arguments, seconds, elevated) => { calls.Add(arguments); return Ran(0, "Scanning found no threats.\r\n"); };
            Defender.HistoryReader = () => new List<CaughtItem> { new CaughtItem { Threat = "Trojan:Win32/Example", File = "C:\\bad.exe", When = DateTime.Now, StatusId = 103, Status = "Removal failed", NeedsAction = true } };

            var vm = new MainViewModel();
            var messages = new List<string>();
            vm.ShowMessage = text => messages.Add(text);
            var apply = typeof(MainViewModel).GetMethod("Apply", BindingFlags.NonPublic | BindingFlags.Instance);
            ScanResult scan = SampleResult();
            scan.Devices[0].Self = true;
            scan.PcRows.Add(new CheckRow("FAILED LOGINS 24H", "no access", false, true));
            apply.Invoke(vm, new object[] { scan });
            for (int i = 0; i < 200 && !vm.HasCaught; i++) Thread.Sleep(25);

            DeviceViewModel me = vm.Devices.First(d => d.IsSelf);
            Check("this PC's row says THIS PC", me.Status == "THIS PC" && vm.Devices.Count(d => d.IsSelf) == 1 && vm.Devices.Where(d => !d.IsSelf).All(d => d.Status != "THIS PC"));
            me.ScanPortsCommand.Execute(null);
            Check("its door check uses Windows' own complete list and says so", me.HasDoors && me.Doors.Count == scan.Ports.Select(p => Doors.Lookup(p.Port) == null ? "p" + p.Port : Doors.Lookup(p.Port).Name).Distinct().Count()
                && me.DoorsNote == DeviceViewModel.OwnNote && me.Doors.Any(d => d.Name == "nc"));

            Check("what Defender caught is shown, with the ones that still need you marked", vm.HasCaught && vm.Caught.Count == 1 && vm.Caught[0].Threat == "Trojan:Win32/Example" && vm.Caught[0].NeedsAction && vm.Caught[0].Status == "Removal failed");

            // Custom scan of a folder the user picked.
            string folder = Path.GetTempPath().TrimEnd('\\', '/');
            vm.PickFolder = () => folder;
            vm.PickFile = () => null;
            vm.ScanFileCommand.Execute(null);
            Check("cancelling the picker starts nothing", calls.Count == 0 && !vm.VirusBusy);
            vm.ScanFolderCommand.Execute(null);
            for (int i = 0; i < 200 && (vm.VirusBusy || calls.Count == 0); i++) Thread.Sleep(25);
            Check("a custom scan checks just the folder that was picked", calls.Count == 1 && calls[0] == "-Scan -ScanType 3 -File \"" + folder + "\"" && messages.Any(m => m.Contains("found no threats")));

            // Words, the helper report, full detection.
            messages.Clear();
            CardViewModel portCard = vm.Cards.First(c => c.Card.Kind == "port");
            Check("a placard that uses such words offers to explain them", portCard.HasWords);
            portCard.ExplainCommand.Execute(null);
            Check("the explanation is shown in plain sentences", messages.Count == 1 && messages[0].Contains("Port: A numbered door"));

            string copied = null;
            vm.CopyToClipboard = text => copied = text;
            vm.HelperReportCommand.Execute(null);
            Check("the helper report is copied from the current state", copied != null && copied.StartsWith("SecHUD ") && copied.Contains("things need you.") && copied.Contains("Checks on this PC:") && vm.FooterNote.StartsWith("Report copied"));

            messages.Clear();
            int granted = 0; string asked = null;
            vm.SecurityLogGranter = () => { granted++; return ""; };
            Check("Home offers full detection while sign-in records are out of reach", vm.DetectionLimited);
            vm.Ask = question => { asked = question; return false; };
            vm.FullDetectionCommand.Execute(null);
            Check("full detection explains what it changes and does nothing on no", asked != null && asked.Contains("Event Log Readers") && asked.Contains("nothing else") && granted == 0);
            vm.Ask = question => true;
            vm.FullDetectionCommand.Execute(null);
            for (int i = 0; i < 200 && messages.Count == 0; i++) Thread.Sleep(25);
            Check("on yes the permission is granted once and the user is told to sign in again", granted == 1 && messages.Count == 1 && messages[0].StartsWith("Done.") && messages[0].Contains("Sign out and back in"));
            messages.Clear();
            vm.SecurityLogGranter = () => "Windows was not given permission, so nothing was changed.";
            vm.FullDetectionCommand.Execute(null);
            for (int i = 0; i < 200 && messages.Count == 0; i++) Thread.Sleep(25);
            Check("when Windows refuses, that is what is said", messages.Count == 1 && messages[0].StartsWith("Full detection was not turned on.") && messages[0].Contains("nothing was changed"));

            ScanResult fine = SampleResult();
            apply.Invoke(vm, new object[] { fine });
            Check("with the sign-in log readable the offer goes away", !vm.DetectionLimited);
            Check("the Undo screen knows when nothing was removed", vm.NothingRemoved == (vm.Removed.Count == 0));
        }
        finally
        {
            Defender.HistoryReader = realHistory; Defender.ToolFinder = realFinder; Defender.Runner = realRunner; Defender.Products = realProducts;
            File.Delete(Store.ConfigPath);
            File.Delete(Store.VirusPath);
        }

        // On Windows, ask the real Defender for its records. Usually empty, but the question itself must work.
        if (Path.DirectorySeparatorChar == '\\')
        {
            List<CaughtItem> real = Defender.History();
            Console.WriteLine("INFO  real Defender records read: " + real.Count + (real.Count > 0 ? " | newest: " + real[0].Threat + " | " + real[0].Status + " | " + real[0].File : ""));
            Check("reading Defender's real records never throws", real != null);
        }
    }

    static void SetupProgram()
    {
        SetupOptions parsed = Installer.ParseArgs(new[] { "--UNINSTALL", "--silent", "--dir", "\"C:\\Some Folder\\SecHUD\"", "--remove-data", "--no-launch", "--no-desktop", "--nonsense" });
        SetupOptions plain = Installer.ParseArgs(null);
        Check("setup reads its options, and with none it simply installs", parsed.Uninstall && parsed.Silent && parsed.RemoveData && parsed.NoLaunch && parsed.NoDesktopShortcut && parsed.Dir == "C:\\Some Folder\\SecHUD"
            && !plain.Uninstall && !plain.Silent && !plain.NoLaunch && !plain.NoDesktopShortcut && plain.Dir == "" && Installer.ParseArgs(new[] { "--dir" }).Dir == "");

        string scratch = Path.Combine(Store.Dir, "setup-test");
        if (Directory.Exists(scratch)) Directory.Delete(scratch, true);
        Directory.CreateDirectory(scratch);
        byte[] program = FakeProgram("installed program");
        string zip = MakeZip(Path.Combine(scratch, "release.zip"), "SecHUD.exe", program, "README.md", Encoding.UTF8.GetBytes("readme"), "LICENSE", Encoding.UTF8.GetBytes("licence"));
        string self = Path.Combine(scratch, "SecHUD-Setup.exe");
        File.WriteAllBytes(self, FakeProgram("setup program"));
        string dir = Path.Combine(scratch, "Programs", "SecHUD");
        string exe = Path.Combine(dir, "SecHUD.exe");
        const string baseUrl = "https://github.com/sivadyt/SecHUD/releases/download/v0.9.0/";

        ISetupSystem realSystem = Installer.Windows;
        Func<UpdateInfo> realFinder = Installer.ReleaseFinder;
        Func<string, string> realReader = Updater.VersionReader;
        Func<string, string, long, Action<int>, string> realDownloader = Updater.Downloader;
        string realData = Store.Dir;
        try
        {
            var system = new FakeSetupSystem();
            Installer.Windows = system;
            Updater.VersionReader = path => "0.9.0.0";
            string servedHash = Updater.Sha256File(zip);
            Updater.Downloader = (url, path, max, progress) =>
            {
                if (url.EndsWith(".zip")) { File.Copy(zip, path, true); if (progress != null) progress(50); } else File.WriteAllText(path, servedHash);
                return "";
            };
            var release = new UpdateInfo { Version = "0.9.0", ZipUrl = baseUrl + "SecHUD-v0.9.0.zip", HashUrl = baseUrl + "SecHUD-v0.9.0.sha256.txt", Digest = Updater.Sha256File(zip) };
            Installer.ReleaseFinder = () => release;

            Check("setup installs for the current user unless told where", Installer.TargetDir(new SetupOptions()) == Installer.DefaultDir && Installer.DefaultDir.EndsWith(Path.Combine("Programs", "SecHUD"))
                && Installer.TargetDir(new SetupOptions { Dir = dir }) == Path.GetFullPath(dir));

            var said = new List<string>();
            string version, error;
            bool installed = Installer.Install(new SetupOptions { Dir = dir }, self, said.Add, out version, out error);
            Check("setup downloads the newest release and puts the program in place", installed && version == "0.9.0" && File.ReadAllBytes(exe).SequenceEqual(program) && File.Exists(Path.Combine(dir, "README.md")) && File.Exists(Path.Combine(dir, "LICENSE")) && !File.Exists(exe + ".old"));
            Check("it leaves a copy of itself behind as the uninstaller", File.ReadAllBytes(Path.Combine(dir, "Uninstall.exe")).SequenceEqual(FakeProgram("setup program")));
            Check("it adds Start menu and desktop shortcuts, registers with Windows, and starts SecHUD",
                system.Calls.SequenceEqual(new[] { "stop", "shortcut " + Installer.StartMenuShortcut + " -> " + exe, "shortcut " + Installer.DesktopShortcut + " -> " + exe, "register 0.9.0 " + Path.GetFullPath(dir), "startup " + exe, "launch " + exe }));
            Check("progress is worded for an install, not an update", said.Contains("LOOKING FOR THE NEWEST VERSION...") && said.Contains("DOWNLOADING SECHUD 50%") && said.Contains("INSTALLING...") && said.Contains("STARTING SECHUD...") && !said.Any(x => x.Contains("UPDATE")));

            // Running it again over an existing install is how an old copy is updated or repaired.
            File.WriteAllBytes(exe, FakeProgram("older program"));
            File.WriteAllText(Path.Combine(dir, "my-notes.txt"), "mine");
            system.Calls.Clear();
            bool again = Installer.Install(new SetupOptions { Dir = dir, NoDesktopShortcut = true, NoLaunch = true }, self, null, out version, out error);
            Check("running setup again updates the program and keeps anything else in the folder", again && File.ReadAllBytes(exe).SequenceEqual(program) && File.ReadAllText(Path.Combine(dir, "my-notes.txt")) == "mine" && !File.Exists(exe + ".old"));
            Check("the desktop shortcut and the launch can be switched off", system.Calls.Count(c => c.StartsWith("shortcut")) == 1 && !system.Calls.Any(c => c.StartsWith("launch")));

            // Failures leave the existing install alone, and a running SecHUD is not even stopped.
            File.WriteAllBytes(exe, FakeProgram("older program"));
            system.Calls.Clear();
            servedHash = new string('0', 64);
            bool badDownload = !Installer.Install(new SetupOptions { Dir = dir }, self, null, out version, out error);
            string badError = error;
            Installer.ReleaseFinder = () => { Installer.FindError = "could not reach GitHub"; return null; };
            bool offline = !Installer.Install(new SetupOptions { Dir = dir }, self, null, out version, out error);
            string offlineError = error;
            Installer.ReleaseFinder = () => null;
            bool nothingPublished = !Installer.Install(new SetupOptions { Dir = dir }, self, null, out version, out error);
            Installer.ReleaseFinder = () => new UpdateInfo { Version = "0.9.0", ZipUrl = baseUrl + "SecHUD-v0.9.0.zip" };
            bool unchecked_ = !Installer.Install(new SetupOptions { Dir = dir }, self, null, out version, out error);
            Check("a failed install changes nothing and does not stop a running SecHUD", badDownload && badError.Contains("does not match") && offline && offlineError == "could not reach GitHub" && nothingPublished && unchecked_ && error.Length > 0
                && system.Calls.Count == 0 && File.ReadAllBytes(exe).SequenceEqual(FakeProgram("older program")));

            // Removing it again.
            Installer.ReleaseFinder = () => release;
            servedHash = Updater.Sha256File(zip);
            Installer.Install(new SetupOptions { Dir = dir, NoLaunch = true }, self, null, out version, out error);
            File.WriteAllText(exe + ".old", "left over");
            system.Calls.Clear();
            string data = Path.Combine(scratch, "data");
            Directory.CreateDirectory(data);
            File.WriteAllText(Path.Combine(data, "config.json"), "{}");
            Store.UseDirectory(data);

            Check("the uninstaller finds where SecHUD was installed", Installer.TargetDir(new SetupOptions { Uninstall = true }) == Path.GetFullPath(dir));
            bool removed = Installer.Uninstall(new SetupOptions { Uninstall = true }, null, out error);
            Check("uninstall removes the program, its shortcuts, its startup entry and its Windows entry", removed && !File.Exists(exe) && !File.Exists(exe + ".old") && !File.Exists(Path.Combine(dir, "Uninstall.exe")) && !File.Exists(Path.Combine(dir, "README.md"))
                && system.Calls.SequenceEqual(new[] { "unadmin", "stop", "unstartup", "unshortcut " + Installer.StartMenuShortcut, "unshortcut " + Installer.DesktopShortcut, "unregister" }));
            Check("it only deletes its own files, and keeps your settings unless asked", File.ReadAllText(Path.Combine(dir, "my-notes.txt")) == "mine" && File.Exists(Path.Combine(data, "config.json")));

            File.Delete(Path.Combine(dir, "my-notes.txt"));
            Installer.Install(new SetupOptions { Dir = dir, NoLaunch = true }, self, null, out version, out error);
            bool removedAll = Installer.Uninstall(new SetupOptions { Uninstall = true, Dir = dir, RemoveData = true }, null, out error);
            Check("with nothing else in it the folder goes too, and settings go when asked", removedAll && !Directory.Exists(dir) && !Directory.Exists(data));
            Check("uninstalling when it is not installed is not an error", Installer.Uninstall(new SetupOptions { Uninstall = true, Dir = dir }, null, out error));
        }
        finally
        {
            Store.UseDirectory(realData);
            Installer.Windows = realSystem;
            Installer.ReleaseFinder = realFinder;
            Updater.VersionReader = realReader;
            Updater.Downloader = realDownloader;
        }
    }
}

/// <summary>Stands in for the Windows event log.</summary>

class FakeEvents : IEventSource
{
    public List<RawEvent> Items = new List<RawEvent>();
    public bool DenySecurity;

    public List<RawEvent> Read(string log, int[] ids, DateTime sinceUtc, int max)
    {
        if (DenySecurity && string.Equals(log, Detector.Security, StringComparison.OrdinalIgnoreCase)) throw new UnauthorizedAccessException();
        return Items.Where(e => string.Equals(e.Log, log, StringComparison.OrdinalIgnoreCase) && ids.Contains(e.Id) && e.TimeUtc >= sinceUtc).ToList();
    }
}
