# trafficam user guide

trafficam learns which places each program on your PC normally talks to, and
shows a notification when one starts talking somewhere new. It only watches: it
never blocks or deletes anything, and sends nothing off your PC. It is not an
antivirus.

To install it, see the [README](../README.md#download). If you built it from
source on Linux instead of using a package:

```sh
sudo groupadd -f trafficam && sudo usermod -aG trafficam $USER
sudo ./trafficam live
./trafficam agent -autostart on
./trafficam ui
```

## The first 30 days

| Stage | Days | What to expect |
|---|---|---|
| Listening | 0 to 3 | It learns. New programs can alert after 48 hours. |
| Settling in | 4 to 10 | New programs, and new destinations for quiet programs, can alert. |
| Watching | 11 to 29 | The model also judges new behaviour against each program's habits. |
| Guarding | 30 and later | A full month of habits is known. |

You don't need to teach it anything.

## When you get an alert

Click the notification, or open trafficam from the Start menu (Linux:
`trafficam ui`).

- **OK** means "I know about this".
- **Don't show again** puts that program and destination on your ignore list.

## The trafficam window

```sh
trafficam ui       # open it (clicking a notification does too)
trafficam check    # the same self-check, in the terminal; exit code 1 if something is wrong
```

![Overview screen](images/window-progress.png)

- **Overview:** whether anything needs your attention, where trafficam is on its
  30-day learning ramp, how many programs and destinations it has learned, and how
  many alerts it raised this week. The doodle shows what trafficam is doing:
  listening, learning (training now), watching, an alert to look at, or asleep
  when the service can't be reached.
- **Network:** programs and services that used the network in the last 24 hours,
  and, if you allow it, what they send and receive (see
  [Captured text](#captured-text)).
- **Model:** how many records it has collected, when it last trained and what came
  of it, and the programs and destinations it knows. The first training needs
  10,000 records older than a day. It trains each night after 3 AM, or half an
  hour after the service starts if the computer was off then.
- **Alerts:** each alert with its reasons. **OK** means "I know about this".
  **Don't show again** puts exactly that program and destination on your ignore
  list. If a program keeps doing the same thing, you get one alert with a
  count, not one alert a minute.
- **Lists:** add to your watch list, take rules off your ignore list.
- **Self-check:** is the service running, is it seeing traffic, do
  notifications work, does the agent start at login. Installers run
  `trafficam check` for the same list.

- **Settings:** start on login, and whether closing the window keeps trafficam
  running.

![Alerts](images/window-alerts.png)

![Model](images/window-model.png)

On Windows, `trafficam ui` opens a window of its own using Microsoft Edge, or
your default browser if Edge is missing. On Linux it opens in your browser. The
window follows your light or dark setting until you use the switch at the
bottom of the sidebar.

The window is served by `trafficam agent` on `127.0.0.1` only, on a random
port. Getting in needs a one-time link, which is used up on first use, so a
link left in your browser history doesn't work again and other users on the
PC can't get in. It loads nothing from the internet.

**The icon by the clock.** trafficam starts there when you log in, without
opening its window, and stays there when you close the window. Click the icon to
open the window. Right-click it for alerts, settings and Quit. On Windows the
icon may be behind the `^` arrow; drag it out to keep it in view. On Linux the
icon needs a desktop that shows such icons, such as KDE, Xfce or Cinnamon.

**Recording is separate.** The background service keeps recording when you close
the window or quit. It saves about every minute, and once more when it stops. To
stop it, choose **Stop recording until restart** in the icon's menu on Windows,
or run `sudo systemctl stop trafficam` on Linux.

**What the desktop can change.** The window, and anything else running as
you, can make trafficam *louder* (add to the watch list, take rules off the
ignore list, press OK). It can make trafficam *quieter* only for one alert
you were actually shown ("Don't show again"). Other quieting changes, such as
new ignore rules or removing watch rules, need an administrator
(`trafficam lists ...`), so malware running as you can't quietly whitelist
itself.

## Captured text

The Network page can show what programs send and receive right now, as text.
Press **Show text** and answer the administrator prompt (or run
`trafficam text on` in an administrator terminal, with `sudo` on Linux).

Most of it is encrypted, so you see noise, with dots for bytes that are not
readable characters. What you can often read: the start of encrypted connections,
which names the site; name lookups; and old-style unencrypted pages.

- **It needs an administrator**, and the permission runs out after one hour or
  when you press **Stop**. While it lasts, any program running as you could read
  the text too. That is why it is not simply always on.
- **Nothing is saved.** Text is read only while the page is open, stays in the
  watcher's memory, and is forgotten about 8 seconds after you leave. It never
  goes into the history, the log or the model.
- **Common passwords and sign-in codes are shown as [hidden]** in unencrypted
  traffic. Not every kind can be recognised, so take care when sharing your screen.
- Only the first 1,000 bytes of each message are shown, and the latest 8 messages
  of each connection. Traffic between programs on the same PC is left out.

`trafficam text off` takes the permission back.

## Desktop notifications

The watcher runs as root (Linux) or as a Windows service, and a service can't
show anything on your desktop. So a second, small program runs as you, gets
the alerts from the watcher and shows them as normal desktop notifications:

```sh
trafficam agent -test            # check that a notification appears
trafficam agent -autostart on    # start the agent every time you log in
trafficam agent                  # or run it now
trafficam status                 # how the watcher is doing (stage, flows, unread alerts)
```

The two talk over a **local socket** (Linux, `/run/trafficam/api.sock`) or a
**named pipe** (Windows, `\\.\pipe\trafficam`). It isn't a network port, so
no other computer can reach it. The operating system checks who is
connecting before anything is read:

- **Linux:** root, or members of the `trafficam` group. Add yourself once:
  `sudo groupadd -f trafficam && sudo usermod -aG trafficam $USER`. The .deb
  and .rpm packages do this for the person who installs them.
- **Windows:** SYSTEM, Administrators and the signed-in user.

The agent never floods you. It shows at most 3 notifications a minute and
sums up the rest ("5 new alerts"). Alerts raised while you were logged out
are shown once when you log in. Host names come from the network, so the
text is cleaned before it is shown and is never run or opened.

## Your watch and ignore lists

You do not need to edit files by hand. Use `trafficam lists` (with `sudo` on
Linux, or from an administrator terminal on Windows, when the watcher runs as a
service, because its data folder is locked to administrators):

```sh
trafficam lists                                   # show both lists
trafficam lists add watch example.org             # always tell me about example.org
trafficam lists add ignore updates.example.net -note "my backup tool"
trafficam lists add ignore 198.51.100.0/24 curl   # only for the program curl
trafficam lists add ignore -program backupd       # every destination of one program or service
trafficam lists add watch -program powershell.exe # tell me about everything this program connects to
trafficam lists remove ignore updates.example.net
trafficam lists edit watch                        # open the file in a text editor
```

Each change is checked before it is saved, so a typo cannot break the list.
The running watcher notices the change within a few seconds; nothing needs a
restart. If you edit the file by hand and make a mistake, the watcher keeps
using the last good version and writes the problem to its log.

## List file format

Used by `-blocklist`, `-watch` and `-ignore`. One rule per line, `#` starts a
comment.

```text
evil.example.com            # a domain; also matches sub.evil.example.com
203.0.113.7                 # one IP address
198.51.100.0/24             # a network
cdn.example.net firefox     # applies only to the program "firefox"
* backupd                   # every destination of the program or service "backupd"
```

The program can be its name, its full path, or the service it runs (a Windows
service such as `wuauserv`, or a systemd unit such as `chronyd.service`).
Ignoring a whole program never silences the known-bad list or your watch list.

The `-asn` file is CSV (optionally gzip-compressed), one network per line:
`cidr,asn,country[,owner name]`, for example `93.184.216.0/24,15133,US`. If you
don't pass `-asn`, trafficam uses `asn.csv.gz` (or `asn.csv`) from its data
folder when there is one. The full table (about 700,000 networks, 5 MB) is
built from the public-domain IPtoASN data with `cmd/asnbuild`; see
[ASN.md](ASN.md).

## Command line

Everything is one program, `trafficam`. `demo`, `record` and `replay` work from
synthetic or recorded traffic, so you can try it without watching your network.

| Command | What it does |
|---|---|
| `trafficam demo [-n N]` | Runs the pipeline on N synthetic flows (default 600), including one suspicious connection |
| `trafficam record -out FILE [-n N]` | Saves synthetic traffic to a replay file (`.gz` compresses it) |
| `trafficam replay FILE` | Runs the pipeline on a replay file |
| `trafficam live` | Watches real traffic in the terminal (administrator or root) |
| `trafficam status` | Prints how the running watcher is doing |
| `trafficam tamper status` / `ack` | Shows or dismisses a tamper alert ([details](TAMPER.md)) |
| `trafficam pack install FILE` / `status` | Installs or shows a knowledge pack ([details](PACKS.md)) |
| `trafficam export`, `eval`, `attacks`, `tune` | Measure alerts on recorded traffic ([details](VALIDATION.md)) |
| `trafficam dump` | Prints what is stored in the database |

Common flags:

| Flag | Meaning |
|---|---|
| `-data DIR` | Where the encrypted database and key live (default: your user config folder, `trafficam/`) |
| `-blocklist FILE` | Known-bad snapshot. Matches always alert. Off unless given |
| `-watch FILE` | Your "alert me anyway" list (default: `watch.txt` in the data folder) |
| `-ignore FILE` | Your "ignore" list (default: `ignore.txt` in the data folder). Silences novelty alerts and the model, never blocklist or watch hits |
| `-asn FILE` | Offline table that adds network owner (ASN) and country to each row |
| `-prior FILE` | Optional pretrained prior-risk weights (head C). Off unless given |
| `-on-tamper destroy` or `quarantine` | What happens to the old files after tampering. Default: `destroy` |
| `-trust-os=false` | Also raise "new program" and "new destination" alerts for core system services such as Windows Update |

## Try it

```sh
# Use a throwaway data folder
mkdir /tmp/tc-demo
printf 'evil-c2.example.net\n' > /tmp/tc-demo/bad.txt

./trafficam demo -data /tmp/tc-demo/data -blocklist /tmp/tc-demo/bad.txt
./trafficam dump -data /tmp/tc-demo/data | tail
```

You should see one `ALERT` line for `evil-c2.example.net`, then a summary such
as `done: flows=600 rows=201 ... alerts=1`.

Record and replay:

```sh
./trafficam record -out capture.jsonl.gz -n 300
./trafficam replay -data /tmp/tc-demo/data2 capture.jsonl.gz
```

Recordings contain program paths and host names. Read one before sharing it.
