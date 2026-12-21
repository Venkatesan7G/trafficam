# trafficam

A quiet, local, offline watcher for your PC's network traffic. It learns what
each program normally talks to, and tells you when one starts calling somewhere
new.

trafficam is **not** an antivirus and it **never blocks anything**. It only
watches and notifies, so you get peace of mind that a bad call from a program
on your machine will be noticed.

> **Status: early development.** On Windows there is an installer that sets up
> the watcher, desktop notifications and a Start menu entry. The installed app
> has not been tried on a real Windows PC yet. See
> [What works today](#what-works-today) before you try it.

## Principles

- **Passive only.** No drivers, no packet-filter hooks, no proxy. If trafficam
  crashes, your network keeps working.
- **Offline.** No server, no telemetry, no account. Nothing leaves your
  machine, and there is no central service that could be abused.
- **Private.** It stores metadata only (which program, which destination,
  when, how much). It never reads packet contents.
- **Encrypted at rest.** The database is encrypted (SQLCipher) with a random
  key sealed to your machine.
- **Learns by watching.** It does not ask you to label things as good or bad.
- **Your lists, your switches.** Threat lists and TLS server-name inspection
  are opt-in. You can add your own watch and ignore lists.
- **Open source**, GPL-3.0.

## What works today

| Area | State |
|---|---|
| Event schema (versioned), per-minute rollup | Working |
| Encrypted store (SQLCipher), machine-sealed key, in-place upgrades | Working |
| Record and replay files (JSONL, optional gzip) | Working |
| Service: panic recovery, collector restart, bounded queues | Working |
| Always-alert rules (known-bad list, watch list, new program, new destination) | Working |
| Ignore list, offline blocklist, offline ASN/country table | Working |
| Baseline counters (first seen, days seen, auto-absorb after 3 days) | Working |
| Synthetic traffic generator and the `demo` command | Working |
| Anomaly model (learns each program's habits), nightly self-training, wired into the service | Working, tested on synthetic data only |
| Optional pretrained prior (head C) | Loader and trainer work; no real weights shipped yet |
| **Real capture on Linux (eBPF)** | Works: `sudo trafficam live`; see [docs/LINUX.md](docs/LINUX.md) |
| **Real capture on Windows (ETW)** | Works: `trafficam live` and `trafficam service install`; see [docs/WINDOWS.md](docs/WINDOWS.md) |
| Desktop notifications | Working on Linux (tested); Windows toast built, needs a check on a real desktop. See below |
| Learning ramp shown to the user, alert view, self-check | Working: `trafficam ui` and `trafficam check` |
| Windows installer | Installs, upgrades and uninstalls under Wine; not yet tried on a real Windows PC |

## Installation

### Windows 10 and 11

There are no published releases yet. Once you have a
`trafficam-<version>-windows-amd64-setup.exe` (see [Build it](#build-it)):

1. Run it. It asks for administrator rights, because the watcher runs as a
   Windows service. The installer is not signed yet, so Windows may show
   "Windows protected your PC": click **More info**, then **Run anyway**.
2. Leave **Open trafficam** ticked on the last page.

trafficam now runs in the background, starts with the PC, and shows a
notification when something needs your attention. Open it from the Start menu
at any time. For the first two days it mostly learns, so a quiet trafficam is
normal.

To remove it, use **Settings > Apps**. It asks whether to delete what it has
learned as well.

### Build it

**You need:**

- Go 1.24 or newer
- A C compiler (the encrypted database uses SQLCipher through cgo)
  - Linux: `gcc` (Debian/Ubuntu: `sudo apt install build-essential`)
  - Windows: a MinGW-w64 `gcc` on your `PATH` (for example from MSYS2)
  - macOS is not a target

```sh
git clone https://github.com/Venkatesan7G/trafficam
cd trafficam
go build -o trafficam ./cmd/trafficam
go test ./...
```

On Windows the binary is `trafficam.exe`. `packaging/windows/build.sh VERSION`
builds the Windows programs and the installer, on Windows or on Linux; see
[docs/RELEASING.md](docs/RELEASING.md). [docs/WINDOWS.md](docs/WINDOWS.md) has
the steps to try it from a terminal.

## Usage

Everything is one binary, `trafficam`. The commands below work from synthetic or
recorded traffic, so you can try it without watching your network. To watch
real traffic, install it, or run `trafficam live` as administrator or root.

| Command | What it does |
|---|---|
| `trafficam demo [-n N]` | Runs the pipeline on N synthetic flows (default 600), including one suspicious connection |
| `trafficam record -out FILE [-n N]` | Saves synthetic traffic to a replay file (`.gz` compresses it) |
| `trafficam replay FILE` | Runs the pipeline on a replay file |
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

### Try it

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

### Desktop notifications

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
  `sudo groupadd -f trafficam && sudo usermod -aG trafficam $USER`, then log
  out and back in.
- **Windows:** SYSTEM, Administrators and the signed-in user.

The agent never floods you. It shows at most 3 notifications a minute and
sums up the rest ("5 new alerts"). Alerts raised while you were logged out
are shown once when you log in. Host names come from the network, so the
text is cleaned before it is shown and is never run or opened.

### The trafficam window

```sh
trafficam ui       # open it (clicking a notification does too)
trafficam check    # the same self-check, in the terminal; exit code 1 if something is wrong
```

![Overview screen](docs/images/window-progress.png)

- **Overview:** whether anything needs your attention, where trafficam is on its 30-day learning ramp (Listening, then
  Settling in, Watching and Guarding), how many programs and destinations it
  has learned, and how many alerts it raised this week.
- **Alerts:** each alert with its reasons. **OK** means "I know about this".
  **Don't show again** puts exactly that program and destination on your ignore
  list. If a program keeps doing the same thing, you get one alert with a
  count, not one alert a minute.
- **Lists:** add to your watch list, take rules off your ignore list.
- **Self-check:** is the service running, is it seeing traffic, do
  notifications work, does the agent start at login. Installers run
  `trafficam check` for the same list.

![Alerts](docs/images/window-alerts.png)

On Windows, `trafficam ui` opens a window of its own using Microsoft Edge, or
your default browser if Edge is missing. On Linux it opens in your browser. The
window follows your light or dark setting.

The window is served by `trafficam agent` on `127.0.0.1` only, on a random
port. Getting in needs a one-time link, which is used up on first use, so a
link left in your browser history doesn't work again and other users on the
PC can't get in. It loads nothing from the internet.

**What the desktop can change.** The window, and anything else running as
you, can make trafficam *louder* (add to the watch list, take rules off the
ignore list, press OK). It can make trafficam *quieter* only for one alert
you were actually shown ("Don't show again"). Other quieting changes, such as
new ignore rules or removing watch rules, need an administrator
(`trafficam lists ...`), so malware running as you can't quietly whitelist
itself.

### Your watch and ignore lists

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

### List file format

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
[docs/ASN.md](docs/ASN.md).

## How it works

```text
 collector ──▶ bounded queue ──▶ 1-minute rollup ──▶ scoring ──▶ encrypted store
 (Linux eBPF /                                        │
  Windows ETW /                                       └──▶ notifier
  replay / synthetic)
```

1. A **collector** watches TCP, UDP and DNS activity and reports which program
   talked to which destination. It only observes.
2. Flows are rolled up into **one row per minute** per program, protocol,
   direction, destination and port. Destinations are keyed by DNS name when
   known, so CDN address changes do not look like new destinations.
3. **Scoring** combines the always-alert rules and the model. If the model
   fails, the rules still answer.
4. Rows and verdicts go into the **encrypted database**.
5. Alerts are stored and handed to **trafficam agent**, which shows desktop notifications and serves the trafficam window.

The always-alert rules:

1. Destination is on the known-bad list: always alerts.
2. Destination is on your watch list: always alerts.
3. A program uses the network for the first time: alerts.
4. A settled program with few destinations contacts a new one: alerts.
   Browsers and other programs with many destinations are left to the model.

Rules 3 and 4 are held back during the first 48 hours after install. A
destination seen on three separate days is treated as normal.

For the layout and the two plug-in interfaces (`Collector` for capture,
`Scorer` for the model), see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## The model

A small neural network (about 94,000 parameters, written in Go with no
external ML library) learns each program's normal behaviour from your own
traffic over a rolling 30-day window, with no labelling from you.

- **Head A** predicts which program made a connection, and **head B**
  reconstructs the connection's numeric features. A connection that is hard to
  explain is unusual for that program.
- A score is the program's own percentile of that surprise. The alert line is
  set from your machine's own history, aiming for only an alert or two a day.
- It trains itself every night in under a minute, and only keeps the new
  version if it is not worse on the last day of data.
- Until it has seen about 10,000 rows it stays in the **Listening** phase and
  does not alert; the rules still do.
- An optional pretrained **prior (head C)** can raise a score a little using
  patterns from public datasets. It never alerts on its own and is off unless
  you pass `-prior`.
- Its state is saved in `model.tcw` inside your data folder.

**Honest status:** it is tested against a PyTorch reference and on synthetic
traffic only. Its detection quality on real networks has not been measured.
Details: [docs/model.md](docs/model.md) and [docs/DATASETS.md](docs/DATASETS.md).

## Upcoming features

Roughly in order:

1. **Linux capture** with eBPF (needs root or `CAP_BPF`).
2. **Windows capture** with ETW (needs administrator; no driver).
3. **Real-traffic measurement**: volunteer recordings, planted attacks in a
   test VM, and an ablation of rules versus rules plus model.
4. ~~Desktop notifications~~ (done: `trafficam agent`).
5. ~~A learning ramp you can see~~ (done: `trafficam ui`).
6. ~~Stronger key sealing~~ (done: Windows TPM/DPAPI and Linux TPM2, see [docs/KEYS.md](docs/KEYS.md)).
7. **Tamper response**: loud alert if the database or key is tampered with.
8. **Signed offline knowledge packs** (in review, see [docs/PACKS.md](docs/PACKS.md)) for updating the blocklist and model prior
   by hand, with no update server.
9. **Real prior weights** trained on public datasets, after checking licences.
10. **Optional TLS server-name inspection** (off by default).
11. **Tuning on real traffic**, including the novelty thresholds.

Supported platforms are planned as Windows 10/11 and the latest Linux kernel.

## Known limits

- The installed Windows app has not been tried on a real PC yet.
- The portable key sealing protects against copied files, not against malware
  already running as you.
- Detection quality is unmeasured on real networks, and no real prior weights ship yet.
- It cannot see inside encrypted traffic, only who talked to whom.

## Contributing

Issues and pull requests are welcome. Run `go vet ./...` and `go test ./...`
before sending a change. The code is commented for people new to Go. Python
(PyTorch) is needed only for the offline model tools in `python/`; the product
itself is Go only. See [docs/model.md](docs/model.md) for how to regenerate the
test fixtures.

## Licence

GPL-3.0. See [LICENSE](LICENSE).
