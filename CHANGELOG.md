# What changed

The newest version is at the top. The text under each version is what people see in the app
when an update is available.

## 0.9.5

- **Administrator mode.** A new switch in Settings, off unless you turn it on. With it on,
  SecHUD runs with administrator rights, so virus scans and sign-in records work without extra
  prompts. Windows asks once, when you turn it on, and not again at each start or at sign-in.
- To start that way safely, SecHUD keeps a protected copy of itself in Program Files, where only
  administrators can change files, and adds two tasks to Windows' Task Scheduler that start it.
  Turning the switch off, or uninstalling SecHUD, removes them (Windows asks once for that).
- With administrator rights, web pages and reports are opened through the desktop, so your
  browser does not start with those rights too.
- A Windows account that is not an administrator cannot turn the switch on, and SecHUD says why.
- Recommended and Custom leave the switch alone.

## 0.9.3

- **PC care.** A fifth area at the top, next to Inventory. It reads this PC when you open it and
  changes nothing until you press a button.
- **Crashed programs.** Which programs crashed or stopped responding in the last 7 days, from
  Windows' own records, with a plain verdict (one-off, or keeps crashing) and what to try.
- **Junk files.** How much room old temporary files and the Recycle Bin take. Clean up shows
  what will go and asks first. Only temp files older than a day are removed, files in use are
  skipped, and there is no registry cleaning.
- **Programs.** Everything installed, with who made it, when it arrived and how big it is.
  **Newest first** puts something you did not mean to install at the top. **Biggest first**
  shows what takes the most room, with a bar for each program and the total underneath.
  Programs that report no size to Windows (most games) are measured from their folder.
- **Uninstall.** Starts the program's own uninstaller, the same one Windows uses, after asking.

## 0.9.2

- **Scan a file, scan a folder.** Two more buttons next to Quick scan and Full scan: pick one
  file or one folder (Downloads, a USB stick) and Defender checks just that.
- **What Defender has caught.** Home lists what Defender has caught on this PC, from Defender's
  own records: the threat, the file, when, and what was done with it. Anything that still needs
  you is marked. Restoring a caught file stays in Windows Security, on purpose.
- **This PC is marked in the device list.** Its row says THIS PC, and its door check shows the
  complete list from Windows instead of probing from the outside.
- **What do these words mean?** A placard that uses a word like port, router or signed can
  explain each one in a sentence.
- **A report for whoever helps you.** Inventory, Checks has "Copy a report": how the PC stands,
  in plain lines, with your name, addresses and device IDs left out.
- **Undo in one place.** Settings, Undo lists the startup items you removed (with Restore) and
  everything you told SecHUD to ignore.
- **One-click full detection.** When Windows will not let SecHUD read sign-in records, Home
  offers to fix it. It adds your account to the built-in Event Log Readers group, which allows
  reading Windows' logs and nothing else. Windows asks for permission, and it takes effect the
  next time you sign in.

## 0.9.1

- **Virus scans, through Microsoft Defender.** Home has Quick scan and Full scan. SecHUD starts
  the antivirus that is built into Windows and reports what it says in a sentence. It has no
  detection engine of its own. If another antivirus is in charge of the PC, it says so and
  points you there.
- **Scan this file.** A placard about a program (a new startup item, a new listening port) can
  have Defender check that one file.
- **Check the file online.** Opens VirusTotal for the file. Only the file's fingerprint is
  sent, never the file.
- **Defender's own findings are placards.** A detected threat, or live protection being
  switched off, shows on Home with how to check that it was dealt with.
- **A review after the first scan.** On a new install, Home shows what the first scan found
  before it is taken as normal: the totals, and anything worth a second look, such as startup
  items Windows cannot vouch for, Remote Desktop being on, and ports open from the internet.
  Existing installs can open the same review from Inventory, Checks.
- The welcome screen is rewritten in plain words.
- Fixed: the top bar kept saying "Live watch starts after the first scan" while live watch
  was running.
- Fixed: the note at the bottom could run underneath the buttons next to it.
- Each port list now says what it covers: complete for this PC, common ports only for a device
  checked from the outside.

## 0.9.0

This is the first test build on the way to 1.0. The checks underneath are the same. What
changed is how SecHUD talks to you.

- **A new look.** Four areas across the top: Home, Timeline, Inventory and Settings. Everything
  that was a tab is still there, inside one of them.
- **Home tells you what needs you.** Each finding is a placard that says what happened, why it
  matters and what to do, with the buttons right there. Red means act now, yellow means caution.
  When nothing is flagged, it says "All clear."
- **The way in.** A line across Home shows Internet, Router, Your network and This PC, and marks
  the stop where each problem sits.
- **Related alerts are grouped.** A program that opens seven ports on the router is one placard
  with "Close all 7", not seven alerts.
- **Copy this alert.** Puts a plain-English version on the clipboard to paste into a search or
  send to someone. Your user name, the PC name, addresses and device IDs are left out.
- **Look it up online.** Opens a web search for the program or feature name only.
- **Ports explained.** Check doors on a device lists each open port by a plain name, says what
  it is for, whether the internet can reach it, and whether to leave it on or turn it off, with
  the steps. Known ports on this PC get the same one-line explanation.
- **Recommended or Custom.** Settings opens with two choices. Recommended picks the safe
  settings for you and shows what it turned on. Custom unlocks every switch. A new install
  starts on Recommended. If you already had settings, nothing is changed until you choose.
- **A demo with made-up findings.** Start `SecHUD.exe --demo` to see every screen with fake
  devices and alerts. Nothing is scanned, and nothing real is shown or changed. Handy for
  screenshots. The same demo is opened on every build to check that each screen still works.

## 0.8.7

- **No more SoftLanding alerts at every start.** Windows 11 makes a fresh set of "tips and
  suggestions" tasks with new names each time you sign in, and SecHUD flagged them as new every
  time. They are now recognised as Windows' own and left alone. A task in that folder that runs
  anything else is still flagged.

## 0.8.6

- **Deny a router forward.** Every port forward on the Router tab has a Deny button. It asks
  the router to close the port, so it is no longer reachable from the internet.
- **Ignore a router forward by name.** A program such as Plex can ask the router for a new port
  again and again. Press Ignore on one of its forwards and new ones with that name stop raising
  alerts. Settings lists what is ignored, with Stop ignoring.
- When a router will not say which device a forward goes to, the app now says so, where before
  it showed 0.0.0.0:0.

## 0.8.5

- Every program on the Ports tab now has an **Ignore program** button, not only flagged ones.
- Settings, under Ignored programs, has **Add a program**: browse to any program and ignore it,
  even when it is not running.

## 0.8.4

- **Ignore a program.** Some programs, such as Plex or a game launcher, open different ports
  every time they run and kept setting off alerts. In Settings, under Ignored programs, pick the
  program and press Ignore. A flagged port on the Ports tab has the same button. Only that exact
  program file is ignored, and Stop ignoring undoes it.
- A new listening port now says who is behind it: the program, whether it is signed, and by whom.

## 0.8.3

- **"Is this safe?" notes.** A new startup item now says what is behind it in plain words:
  who signed the program, whether Windows trusts that signature, and whether it runs from an
  odd place such as a temp folder. The same few words are added to the alert.
- **Guests.** A new setting lists phones and tablets that use a private address as GUEST
  without raising an alert. Off unless you switch it on.
- **Weekly summary.** If Discord alerts are set up, SecHUD sends one message a week with what
  happened, so a quiet week still shows it is working. Settings has a button to see one now.

## 0.8.2

- **An installer.** New here? Under Assets below, download `SecHUD-Setup.exe` and run it. A small
  window downloads SecHUD, installs it, adds Start menu and desktop shortcuts, and starts it.
  There is nothing to unzip. Windows may show a blue "Windows protected your PC" box the first
  time: choose More info, then Run anyway.
- Already have SecHUD? Just press the yellow update button, or run the installer over it. Your
  settings are kept either way.
- SecHUD can now be removed from Installed apps in Windows Settings, like any other program.

## 0.8.1

- **One-click updates.** From this version on, updating is one button. When a new version is
  out, click the yellow UPDATE AVAILABLE button at the top and answer Yes. SecHUD downloads it,
  closes, and opens again by itself.

**Updating to this version is the last time you do it by hand:**

1. On this page, under Assets, click `SecHUD-v0.8.1.zip` to download it.
2. Close SecHUD: right-click its icon near the clock and choose Exit.
3. Open the zip and drag everything in it into your SecHUD folder. Say yes to replacing the files.
4. Start SecHUD again.

## 0.8.0

- **Live watch.** SecHUD no longer waits for the next scan to notice a change on this PC. Windows
  tells it the moment a startup entry, service, scheduled task, account, listening port, firewall
  or antivirus setting changes, and the alert arrives within a second or two.
- **Who made it.** The device list shows the maker of each device, worked out from its MAC
  address. Phones that invent a private address are labelled as such.
- **Watch a device.** Press Watch on a camera, doorbell or NAS and you are alerted when it goes
  offline.
- **Welcome screen.** A first run explains the baseline and offers the Wi-Fi and Discord setup
  before anything is scanned.
- **Restore.** Anything removed with Deny is listed under the Autoruns tab with a Restore button.
- **Quiet hours.** Ordinary Discord alerts can be held overnight and sent as one summary. Urgent
  ones still arrive straight away.
- The window can be resized and maximized, and remembers its size.
- The Proxmox, Router and Logs tabs only appear when those features are switched on.
- Discord now gets every alert from a scan, not only the last one.

## 0.7.0

- First public release.
