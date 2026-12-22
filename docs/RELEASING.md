# Releases and packages

## Building the Windows installer on your own PC

This needs no GitHub Actions. On Debian or Ubuntu:

```sh
sudo dpkg --add-architecture i386 && sudo apt update
sudo apt install gcc-mingw-w64-x86-64 wine wine32:i386
ISCC=/path/to/ISCC.exe packaging/windows/build.sh 0.1.0
```

`ISCC.exe` is the [Inno Setup 6](https://jrsoftware.org/isinfo.php) compiler.
On Windows, run the same script from Git Bash with a MinGW-w64 `gcc` on your
PATH. The installer appears in `dist/`. Without `ISCC` it only builds
`trafficam.exe` and `trafficamw.exe`.

## Making a release

GitHub Actions builds, tests and publishes the downloads
(`.github/workflows/release.yml`). Ordinary pushes build nothing.

1. Add a `## <version> (<date>)` section to [CHANGELOG.md](../CHANGELOG.md). It
   becomes the release notes.
2. Put the new version, such as `0.1.0`, in `packaging/VERSION`.
3. Merge that to `main`.

The release appears under *Releases* once every build and test has passed. A
version with a suffix, such as `0.1.0-beta.1`, is marked as a pre-release. If a
build fails, nothing is published: fix it, then press **Run workflow** on the
*release* workflow in the Actions tab.

Once the release is public, the workflow also points the README's download
links at it (`packaging/update-readme.sh`) and commits that to `main`.

The workflows use plain commands only, no `uses:` steps, because the repository
allows only its own actions.

## What gets built

| File | For | Installs to |
|---|---|---|
| `trafficam-<v>-windows-amd64-setup.exe` | Windows 10/11 (64-bit) | `C:\Program Files\trafficam`, data in `C:\ProgramData\trafficam`, registers and starts the `trafficam` service, starts the notification agent at sign-in, adds a Start menu entry |
| `trafficam-<v>-windows-amd64.zip` | Windows, no installer | wherever you unzip it (`trafficam.exe service install` by hand) |
| `trafficam_<v>_amd64.deb`, `_arm64.deb` | Debian 12+, Ubuntu 22.04+ | `/usr/bin/trafficam`, systemd unit, lists in `/etc/trafficam`, data in `/var/lib/trafficam` |
| `trafficam-<v>-1.x86_64.rpm`, `.aarch64.rpm` | Fedora, RHEL 9+, openSUSE | same as the .deb |
| `trafficam-<v>-linux-<arch>.tar.gz` | any Linux with glibc 2.35+ | wherever you unpack it |
| `SHA256SUMS.txt` | checking a download | `sha256sum -c SHA256SUMS.txt --ignore-missing` |

The Linux packages start the watcher, now and at every boot, add the user who
installs them to the `trafficam` group, and add a menu entry. Follow the log
with `journalctl -u trafficam -f`.

Removing a package or uninstalling on Windows keeps your encrypted database,
so a reinstall carries on learning. `sudo apt purge trafficam` (or answering
"Yes" in the Windows uninstaller) deletes it too.

## Every build is tested before it is published

- Linux: the `.deb` is installed on the runner, the service must see live
  traffic and answer a normal user, then it is purged. The `.rpm` is installed
  and removed in a Fedora container.
- Windows: the installer runs silently, the service must reach *Running*
  and see live traffic, then the uninstaller must remove it.
- `go vet` and `go test` run first.

A pull request that touches `packaging/` or the release workflow runs the
same build and checks, but publishes nothing.

## Not done yet

- **Code signing.** The Windows installer is not signed, so SmartScreen shows
  "Windows protected your PC" (click *More info* then *Run anyway*). Signing
  needs a certificate; free options for open-source projects include
  SignPath Foundation. The checksum file is not signed either; signing it
  (for example with minisign or GPG) fits with the signed knowledge packs.
- **Package repositories.** There is no apt or dnf repository; you download
  the file and install it with `sudo apt install ./trafficam_*.deb` or
  `sudo dnf install ./trafficam-*.rpm`.
