<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/doodle-dark.svg">
  <img src="docs/images/doodle-light.svg" alt="" width="180">
</picture>

# trafficam

**See when a program on your PC starts talking to somewhere new.**

Private and on-device. It learns what is normal, then tells you what isn't.

<a href="https://github.com/Venkatesan7G/trafficam/releases/download/v0.1.0-beta.2/trafficam-0.1.0-beta.2-windows-amd64-setup.exe"><img src="docs/images/download-windows.svg" alt="Download for Windows" height="44"></a>
<a href="https://github.com/Venkatesan7G/trafficam/releases/download/v0.1.0-beta.2/trafficam_0.1.0.beta.2_amd64.deb"><img src="docs/images/download-deb.svg" alt="Download for Ubuntu and Debian" height="44"></a>
<a href="https://github.com/Venkatesan7G/trafficam/releases/download/v0.1.0-beta.2/trafficam-0.1.0.beta.2-1.x86_64.rpm"><img src="docs/images/download-rpm.svg" alt="Download for Fedora" height="44"></a>

Latest version: **<!-- version -->0.1.0-beta.2<!-- /version -->** · [ARM and install steps](#download)

[![Windows and Linux](https://img.shields.io/badge/Windows_%7C_Linux-2f5fc4?style=flat-square)](#download)
[![GPL-3.0 licence](https://img.shields.io/badge/licence-GPL--3.0-2f5fc4?style=flat-square)](LICENSE)

**[User guide](docs/USER-GUIDE.md)** · **[How it works](#how-it-works)** · **[Privacy](#privacy)**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/overview-dark.png">
  <img src="docs/images/overview-light.png" alt="The trafficam overview: nothing needs your attention, and learning is complete" width="800">
</picture>

</div>

## Why trafficam

- 🔔 **Hear about what's new.** Get a notification when a program does something out of character, with the reason in plain words.
- 🧠 **It learns by itself.** A small model trains on your own PC, on your own traffic. There is nothing to set up.
- 🔒 **Nothing leaves your computer.** No account, no server, no telemetry. The history is encrypted.
- 🪶 **It only watches.** No driver, proxy or packet filter. If trafficam stops, your network keeps working.

## Take a look

<table>
<tr>
<td width="50%" valign="top">

**Alerts** say what happened and why it stood out.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/alerts-dark.png">
  <img src="docs/images/alerts-light.png" alt="Three alerts, each with its reason and an OK button">
</picture>

</td>
<td width="50%" valign="top">

**Network** shows who is online, and where they connect.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/network-dark.png">
  <img src="docs/images/network-light.png" alt="Programs that used the network, with their destinations and traffic">
</picture>

</td>
</tr>
<tr>
<td width="50%" valign="top">

**Model** shows what it has learned, and when it last trained.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/model-dark.png">
  <img src="docs/images/model-light.png" alt="The model page: trained and watching, with training details">
</picture>

</td>
<td width="50%" valign="top">

**And the rest**

- **Lists:** places you always want to hear about, and rules to ignore.
- **Self-check:** whether everything is working, and how to fix what isn't.
- **Settings:** start on login, and stay by the clock when you close the window.
- **Captured text:** see what programs send and receive, live.
- **Light and dark**, to match your desktop.

</td>
</tr>
</table>

<sub>The pictures show sample data.</sub>

## Download

> [!NOTE]
> trafficam is in beta. If something doesn't work, please [open an issue](https://github.com/Venkatesan7G/trafficam/issues).

| System | Download |
|---|---|
| **Windows 10 and 11** (64-bit) | **[Installer (.exe)](https://github.com/Venkatesan7G/trafficam/releases/download/v0.1.0-beta.2/trafficam-0.1.0-beta.2-windows-amd64-setup.exe)** |
| **Debian 12+, Ubuntu 22.04+** | [Intel/AMD (.deb)](https://github.com/Venkatesan7G/trafficam/releases/download/v0.1.0-beta.2/trafficam_0.1.0.beta.2_amd64.deb) · [ARM (.deb)](https://github.com/Venkatesan7G/trafficam/releases/download/v0.1.0-beta.2/trafficam_0.1.0.beta.2_arm64.deb) |
| **Fedora** | [Intel/AMD (.rpm)](https://github.com/Venkatesan7G/trafficam/releases/download/v0.1.0-beta.2/trafficam-0.1.0.beta.2-1.x86_64.rpm) · [ARM (.rpm)](https://github.com/Venkatesan7G/trafficam/releases/download/v0.1.0-beta.2/trafficam-0.1.0.beta.2-1.aarch64.rpm) |

[All releases](https://github.com/Venkatesan7G/trafficam/releases) · [What's new](CHANGELOG.md)

### Install on Windows

1. Run the installer. It asks for administrator rights, because the watcher
   runs as a Windows service.
2. The installer **isn't signed yet**, so Windows may say "Windows protected
   your PC". Click **More info**, then **Run anyway**.
3. Leave **Open trafficam** ticked on the last page.

To remove it, use **Settings > Apps**.

### Install on Linux

You need Linux 6.1 or newer (`uname -r` shows yours). In the folder you
downloaded it to:

```sh
sudo apt install ./trafficam_*.deb    # Debian, Ubuntu
sudo dnf install ./trafficam-*.rpm    # Fedora
```

Then open **trafficam** from your applications menu.

### Your first days

It starts with your PC and mostly listens for the first two days, so a quiet
trafficam is normal. It gets sharper over the first month.

## How it works

```mermaid
flowchart LR
    A["Your programs<br/>use the network"] --> B["trafficam notes<br/>who talked to whom"]
    B --> C["It learns each<br/>program's habits"]
    C --> D{"Out of<br/>character?"}
    D -- No --> E["Stays quiet"]
    D -- Yes --> F["Notifies you,<br/>with the reason"]
```

It reads connection events from Windows (ETW) or the Linux kernel (eBPF). Fixed
rules catch clear cases, such as a program's first time online. The model judges
the rest, and trains again each night.

More in [How it works](docs/ARCHITECTURE.md) and [The model](docs/model.md).

## Privacy

| | |
|---|---|
| **What it stores** | The program, the destination, the time and the amount of data. Never what was said. |
| **Where it goes** | Nowhere. It stays on your PC, encrypted with [a key tied to it](docs/KEYS.md). |
| **Captured text** | Off until an administrator allows it, for one hour at a time. It is shown live and [never saved](docs/USER-GUIDE.md#captured-text). |
| **If its files are tampered with** | It warns you, deletes the old history and [starts fresh](docs/TAMPER.md). |

## Good to know

trafficam is **not an antivirus**. It tells you about unusual connections; it
doesn't stop them.

- Notifications, TPM key storage and the administrator prompt for captured text
  haven't been confirmed on a real Windows PC yet.
- How well it spots real attacks on real networks hasn't been measured.
- It has no built-in list of known-bad sites. You can add one with `-blocklist`.
- It can't see inside encrypted traffic.
- It can't protect itself from malware that already runs as administrator.

**Next up:** a signed installer, tests on more PCs, measuring false alarms and
missed attacks on real traffic, and known-bad lists that work offline.

## Documentation

| | |
|---|---|
| **Using it** | [User guide](docs/USER-GUIDE.md) · [Windows](docs/WINDOWS.md) · [Linux](docs/LINUX.md) |
| **How it's built** | [Architecture](docs/ARCHITECTURE.md) · [Model](docs/model.md) · [Datasets](docs/DATASETS.md) · [Measuring alerts](docs/VALIDATION.md) |
| **Security and data** | [Keys](docs/KEYS.md) · [Tampering](docs/TAMPER.md) · [Knowledge packs](docs/PACKS.md) · [Network owners](docs/ASN.md) |
| **Releasing** | [Releases and packages](docs/RELEASING.md) |

## Build and contribute

Issues and pull requests are welcome.

<details>
<summary><b>Build from source</b></summary>

<br>

You need Go 1.24 or newer and a C compiler: `gcc` on Linux, MinGW-w64 `gcc` on
Windows.

```sh
git clone https://github.com/Venkatesan7G/trafficam
cd trafficam
go build -o trafficam ./cmd/trafficam
./trafficam demo    # made-up traffic, no administrator rights needed
```

To watch real traffic, run `sudo ./trafficam live` on Linux, or see
[Windows from a terminal](docs/WINDOWS.md).

Before sending a change, run `go vet ./...` and `go test ./...`. Python is needed
only for the offline model tools in `python/`.

</details>

## Licence

[GPL-3.0](LICENSE)
