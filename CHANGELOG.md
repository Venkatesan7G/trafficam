# Changelog

## 0.1.0-beta.2 (2026-12-22)

Still a beta. The Network page and its administrator prompt haven't been tried on
a real Windows desktop yet.

- New Network page: every program and service that used the network in the last
  24 hours, and where it connected. It can also show what they send and receive
  as text. Most of that is encrypted. An administrator has to allow it, for one
  hour at a time, and it is never saved.
- New Model page: what the model is doing, when it last trained and what it knows.
  The Overview has an animated doodle that shows the same.
- A switch for the light and dark look.
- Linux: the .deb and .rpm now start trafficam, add it to the applications menu
  and show notifications after login. Before, the window could not reach the
  installed service.
- An icon by the clock, with a menu to open trafficam, see alerts, change
  settings, stop recording (Windows) and quit.
- Closing the window now keeps trafficam running by the clock. A new Settings
  page can change that, and turns Start on login on or off.
- Opening trafficam again brings back the open window instead of a second one.
- Linux: capture no longer fails on kernels where a loaded module has unusual
  type information, as on some Ubuntu systems.

## 0.1.0-beta.1 (2026-12-21)

The first release you can download. It is a beta: it has been tested under Wine,
but not yet on a real Windows PC.

### For everyone

- Windows installer that sets up the watcher, notifications and a Start menu
  entry. Upgrading keeps what trafficam has learned.
- A clean, minimal window with Overview, Alerts, Lists and Self-check. It
  follows your light or dark setting.
- Desktop notifications, at most three a minute. Repeats are merged into one
  alert.
- Watch and ignore lists you can edit without restarting anything.
- Core system services such as Windows Update don't raise "new program" or
  "new destination" alerts.
- The database key is protected by the PC's TPM chip where there is one.
- If trafficam's own files are tampered with, it warns you, deletes the old
  history and starts fresh.

### Capture

- Windows: refused connections are now seen.
- Linux: fixed DNS lookups shown as "unknown" program.
- Linux: fixed long connections that were counted twice.

### For testers and developers

- Network owner and country for each destination, from an offline table you can
  build with `cmd/asnbuild`.
- Signed offline knowledge packs. No signing key exists yet, so none can be
  installed.
- `trafficam export`, `eval`, `attacks` and `tune` measure alerts on recorded
  traffic.
- Tools to train the optional pretrained model on the CTU-13 dataset. Training
  has not been finished, so no weights are included.
- `packaging/windows/build.sh` builds the installer without GitHub Actions.

### Known problems

- The installer is not signed, so Windows shows a warning.
- Capture from the installed service, notifications and TPM key storage have
  not been confirmed on a real Windows PC.
- On Windows, `dump` and `export` can't read the installed service's database,
  because only the service can unlock it.
