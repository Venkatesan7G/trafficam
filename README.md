<h1><img src="internal/ui/static/icon.svg" width="32" height="32" alt=""> trafficam</h1>

**See when a program on your PC starts talking to somewhere new.**

trafficam runs quietly in the background and learns which places each program
normally connects to. When one does something unusual, you get a notification.
It never blocks anything, and nothing leaves your computer.

![The trafficam window](docs/images/window-progress.png)

## Download

### Windows 10 and 11

**[Download the installer](https://github.com/Venkatesan7G/trafficam/releases/download/v0.1.0-beta.2/trafficam-0.1.0-beta.2-windows-amd64-setup.exe)** (64-bit, beta)

1. Run the installer. It asks for administrator rights, because the watcher
   runs as a Windows service.
2. It isn't signed yet, so Windows may say "Windows protected your PC". Click
   **More info**, then **Run anyway**.
3. Leave **Open trafficam** ticked on the last page.

After that it starts with your PC. Open it from the Start menu at any time. For
the first two days it mostly learns, so a quiet trafficam is normal. To remove
it, use **Settings > Apps**.

### Linux

| | Intel/AMD | ARM |
|---|---|---|
| Debian 12+, Ubuntu 22.04+ | [.deb](https://github.com/Venkatesan7G/trafficam/releases/download/v0.1.0-beta.2/trafficam_0.1.0.beta.2_amd64.deb) | [.deb](https://github.com/Venkatesan7G/trafficam/releases/download/v0.1.0-beta.2/trafficam_0.1.0.beta.2_arm64.deb) |
| Fedora | [.rpm](https://github.com/Venkatesan7G/trafficam/releases/download/v0.1.0-beta.2/trafficam-0.1.0.beta.2-1.x86_64.rpm) | [.rpm](https://github.com/Venkatesan7G/trafficam/releases/download/v0.1.0-beta.2/trafficam-0.1.0.beta.2-1.aarch64.rpm) |

It needs Linux 6.1 or newer (`uname -r` shows yours). Install it from the
folder you downloaded it to:

```sh
sudo apt install ./trafficam_*.deb    # Debian, Ubuntu
sudo dnf install ./trafficam-*.rpm    # Fedora
```

The watcher starts by itself. Open **trafficam** from your applications menu.

[All releases](https://github.com/Venkatesan7G/trafficam/releases) · [What's new](CHANGELOG.md) · Something not working? [Open an issue](https://github.com/Venkatesan7G/trafficam/issues).

## What you get

- **Overview:** whether anything needs your attention, and how far trafficam is
  in learning your network.
- **Model:** what the model is doing now, when it last trained and which
  programs and destinations it knows.
- **Network:** which programs and services use the network, where they connect,
  and what they send and receive as text.
- **Alerts:** what happened and why it stood out. **OK** clears an alert.
  **Don't show again** ignores that program and destination.
- **Lists:** places you always want to hear about, and rules to ignore.
- **Self-check:** whether the watcher, notifications and startup all work.

The [user guide](docs/USER-GUIDE.md) covers all of it, including the command line.

## Privacy

- **It only watches.** No driver, packet filter or proxy. If trafficam stops,
  your network keeps working.
- **It stays on your PC.** No server, account or telemetry.
- **It stores who talked to whom, never what was said:** the program, the
  destination, the time and the amount of data.
- **You can look at the contents live**, on the Network page. An administrator
  has to allow it for an hour at a time, and nothing you see there is saved
  ([details](docs/USER-GUIDE.md#captured-text)).
- **Its history is encrypted**, with a key tied to your PC
  ([how](docs/KEYS.md)). If its files are tampered with, it warns you, deletes
  the old history and starts fresh ([details](docs/TAMPER.md)).

trafficam is not an antivirus. It tells you about unusual connections; it
doesn't stop them.

## Known limits

- It's a beta. Notifications and TPM key storage haven't been confirmed on many
  PCs yet.
- How well it spots real attacks on real networks hasn't been measured.
- It doesn't come with a list of known-bad sites. You can add one with
  `-blocklist`.
- It can't see inside encrypted traffic.
- It can't protect itself from malware that already runs as administrator.

## Build from source

You need Go 1.24 or newer and a C compiler: `gcc` on Linux, MinGW-w64 `gcc` on
Windows.

```sh
git clone https://github.com/Venkatesan7G/trafficam
cd trafficam
go build -o trafficam ./cmd/trafficam
go test ./...
```

Then run `sudo ./trafficam live` on Linux, or see
[Windows from a terminal](docs/WINDOWS.md). To try it on made-up traffic,
without administrator rights, run `./trafficam demo`.

[Releases and packages](docs/RELEASING.md) explains how to build the installer.

## Documentation

| | |
|---|---|
| [User guide](docs/USER-GUIDE.md) | Alerts, lists, notifications and every command |
| [Windows](docs/WINDOWS.md) · [Linux](docs/LINUX.md) | How each system is watched, and its limits |
| [How it works](docs/ARCHITECTURE.md) | The parts of the program and how they fit together |
| [The model](docs/model.md) · [Datasets](docs/DATASETS.md) | How it learns what is normal |
| [Keys](docs/KEYS.md) · [Tampering](docs/TAMPER.md) | How the history is protected |
| [Knowledge packs](docs/PACKS.md) · [Network owners](docs/ASN.md) | Offline updates and the owner table |
| [Measuring alerts](docs/VALIDATION.md) | Testing trafficam on recorded traffic |

## Next

- Test on more PCs, and sign the Windows installer.
- Measure false alarms and missed attacks on real traffic.
- Create the signing key for knowledge packs, so known-bad lists can ship.
- Finish the optional pretrained model.
- Optional TLS server-name inspection, off by default.

## Contributing

Issues and pull requests are welcome. Run `go vet ./...` and `go test ./...`
before sending a change. Python is needed only for the offline model tools in
`python/`.

## Licence

[GPL-3.0](LICENSE)
