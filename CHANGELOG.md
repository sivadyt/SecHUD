# What changed

The newest version is at the top. The text under each version is what people see in the app
when an update is available.

## 1.0.4

- **Look it up.** Every crashed program in PC care has a new Look it up link. It opens your
  browser on a web search for that program crashing, so you can see why it happens and whether
  other people have the same problem. Only the program's name goes into the search, and only
  when you press it.

## 1.0.3

- **A new port is reported once.** Windows opens and closes some of its own ports all day,
  and SecHUD reported port 2869 again every time it came back, which filled Discord with the
  same line. A new port is now reported one time. A different program on the same port is
  still reported. The alert also says what the port is usually for when SecHUD knows, and
  port 2869 is explained as Windows device discovery.

## 1.0.2

- **Update drivers now.** The Drivers tab has a new button. One press checks Windows Update and
  then has it download and install the driver updates that are newer than the drivers you
  already have, or that are for a device that is not working. It shows you the list and asks
  first, and Windows asks for permission.
- **Older drivers are left alone.** Windows Update's optional list often offers drivers that
  are older than the one you have. Each offered driver now says whether it is newer, and the
  ones that are not are never installed by the button. You can still install those yourself in
  Windows Update.
- Drivers still only come from Windows Update, and Windows does the downloading and
  installing. Making a driver backup first is a good idea, and the button reminds you if you
  have none.

## 1.0.1

- **A new icon.** The taskbar, the tray and the shortcuts now show the same red plate and
  shield as the top of the window, in place of the old icon.

## 1.0.0

SecHUD 1.0. The checks underneath are the ones you already had. What is new is how SecHUD
talks to you, and a few things it can now do for you.

**A new look, in plain words**

- **Five areas across the top:** Home, Timeline, Inventory, PC care and Settings. Everything
  that was a tab is still there, inside one of them.
- **Home tells you what needs you.** Each finding is a placard that says what happened, why it
  matters and what to do, with the buttons right there. Red means act now, yellow means
  caution. When nothing is flagged, it says "All clear."
- **The way in.** A line across Home shows Internet, Router, Your network and This PC, and
  marks the stop where each problem sits.
- **Related alerts are grouped.** A program that opens seven ports on the router is one
  placard with "Close all 7", not seven alerts.
- **Recommended or Custom.** Settings opens with two choices. Recommended picks the safe
  settings for you. Custom unlocks every switch. If you already had settings, nothing is
  changed until you choose.

**Help built in**

- **Ports explained.** Open ports are listed by a plain name, with what each is for, whether
  the internet can reach it, and whether to leave it on or turn it off.
- **Copy this alert** puts a plain version on the clipboard, with your name, PC name and
  addresses left out. **Look it up online** searches for the program or feature name only.
- **What do these words mean?** A placard can explain words like port, router or signed.
- **A report for whoever helps you**, and **Undo in one place** for everything you removed or
  told SecHUD to ignore.
- **This PC is marked** in the device list.

**Virus scans, through Microsoft Defender**

- Quick scan, full scan, or one file or folder. SecHUD starts the antivirus that is built into
  Windows and reports what it says. It has no detection engine of its own.
- Home lists what Defender has caught, and Defender's own findings show up as placards.
- **Check the file online** opens VirusTotal for a file. Only its fingerprint is sent.

**PC care**

- **Crashed programs** in the last 7 days, with a plain verdict and what to try.
- **Junk files:** old temporary files and the Recycle Bin. Clean up shows what will go and asks
  first. There is no registry cleaning.
- **Programs** by date or by size, so you can see what takes the most room, with Uninstall.
- **Drivers**, on their own tab: which devices are not working and what to do, which drivers
  are not signed or old, and a report you can save.
- **Driver updates** are looked up in Windows Update and installed there. SecHUD never
  downloads or installs a driver itself.
- **Driver backup:** Windows copies your drivers into a folder in Documents, so one can be put
  back after a reinstall or a bad update.

**Also new**

- **A review after the first scan** on a new install, before what it found is taken as normal.
- **One-click full detection** when Windows will not let SecHUD read sign-in records.
- **Administrator mode**, a switch that is off unless you turn it on. Windows asks once, and
  SecHUD then starts with administrator rights through a protected copy in Program Files.
  Turning it off removes that copy again.
- **A demo with made-up findings:** start `SecHUD.exe --demo` to see every screen safely.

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
