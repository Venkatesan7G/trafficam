# trafficam on Windows (ETW collector)

Code: `internal/collector/etw` (capture) and `cmd/trafficam/service_windows.go`
(Windows service). Windows 10 and 11, 64-bit (x64 or ARM64).

## What it captures

| Field | Where it comes from |
|---|---|
| PID, local/remote IP and port, TCP or UDP | Microsoft-Windows-Kernel-Network (payload PID, not the header PID) |
| Bytes in/out per connection | Sum of that provider's send/receive events for the 4-tuple |
| Direction | Connect event = outbound, accept event = inbound, else guessed from ports |
| Duration | First to last event of the connection |
| Failed connections | Microsoft-Windows-TCPIP event 1034 "connect failed" (refused, timed out, no route), filtered in the kernel to that one event; also TCP with retries and no byte back |
| DNS name per connection | Microsoft-Windows-DNS-Client event 3008, matched by PID then globally |
| DNS lookups by process, incl. failures | Same event; failed lookups are DNS flows with `Established=false` |
| Process path | `QueryFullProcessImageNameW`, or the Kernel-Process start event |
| Parent | Kernel-Process start event, or a Toolhelp snapshot |
| Windows service name | Service Control Manager (`EnumServicesStatusEx`), in `Program.Service` |
| Signer | `WinVerifyTrust`, embedded or catalog signatures, offline (no revocation lookups) |

Long connections are reported every minute (bytes since the last report),
and once more when they close.

## Verified on a real Windows machine

`TestLiveCapture` runs on every push on GitHub's Windows runner (as administrator) and checks:

1. **DNS events carry the asking process's PID.** A lookup made by the test
   process shows up with the test's PID; a lookup made by `curl.exe` shows up
   with curl's PID. Both PASS.
2. **Per-connection byte counts are exact.** Sending 123,456 bytes and
   receiving 7,890 over TCP gives a flow with exactly those totals; three
   100-byte UDP datagrams give 300 bytes. PASS.
3. **Our hand-written parsing of network events matches Windows' own decoder
   (TDH)** for PID, size, addresses and ports on every event seen. PASS.
4. svchost.exe running Dnscache is reported with service `Dnscache` and signer
   `Microsoft Windows Publisher`; curl.exe with signer `Microsoft 3rd Party
   Application Component` and the right parent.

Known limits found while verifying:

- A TCP connection that is **refused** produces no Kernel-Network event at
  all, so it is picked up from the TCPIP provider's event 1034 instead and
  reported as a failed outbound attempt (`TestLiveCapture` Q3 checks this on
  127.0.0.1). Refusals from remote hosts use the same event but are untested.
  If a locked-down machine won't let us switch on that provider, the log says
  so and refused connections are missed; everything else still works.
- Programs that do their own DNS (browsers with DNS-over-HTTPS switched on)
  bypass the DNS-Client, so their connections are labelled by IP, or by a name
  another process looked up.
- Traffic between two programs on this PC (loopback) is ignored by default.

## Safety

ETW is one-way: Windows writes events into buffers and we read them. If
trafficam is slow, Windows drops events (counted as `etw_lost` in the log),
it never waits for us. If trafficam crashes, nothing happens to networking;
the service restarts after 5 s and takes over the old ETW session. No driver
is installed.

The Network page's captured text is separate. It reads copies of packets with raw
sockets (`SIO_RCVALL`), also without a driver, and only while the page shows them
([details](USER-GUIDE.md#captured-text)). Windows Firewall hides received packets
from raw sockets, so `trafficam service install` adds an inbound rule named
"trafficam captured text" for `trafficam.exe` only. The watcher opens no network
ports, so there is nothing to connect to. Uninstalling removes the rule. A
`trafficam live` run from a terminal has no such rule and shows sent text only.

## Try it on your PC

You need [Go 1.24+](https://go.dev/dl/) and a C compiler for the encrypted
database ([MSYS2](https://www.msys2.org/) then `pacman -S mingw-w64-ucrt-x86_64-gcc`,
and add `C:\msys64\ucrt64\bin` to PATH). To just use trafficam, run the
installer instead (see the README).

Open **Terminal as administrator** (right-click Start, "Terminal (Admin)"), then:

```powershell
git clone https://github.com/Venkatesan7G/trafficam
cd trafficam

# 1. The capture check (about 20 s). Look for "Q1 PASS" and "Q2 PASS".
go test -v -run LiveCapture ./internal/collector/etw/

# 2. Watch your own traffic in the foreground. Browse a bit, then Ctrl+C.
go build -o trafficam.exe ./cmd/trafficam
.\trafficam.exe live -data .\trial
.\trafficam.exe dump -data .\trial

# 3. Run it as a Windows service (starts at boot).
.\trafficam.exe service install
.\trafficam.exe service start
Get-Content C:\ProgramData\trafficam\trafficam.log -Wait   # Ctrl+C to stop reading
.\trafficam.exe service stop
.\trafficam.exe service uninstall
```

Note: `dump` and `export` can't read the service's database in
`C:\ProgramData\trafficam`. Its key is sealed to the service's own Windows
account. To look at raw data, use a `live` run with its own folder, as in step 2.

## The two programs

`trafficam.exe` is for the terminal and the service. `trafficamw.exe` is the
same program built without a console window; the Start menu entry and the agent
use it. Its log is `%AppData%\trafficam\agent.log`.

The service cannot show anything on your desktop, so the agent does that. The
installer starts it for everyone who signs in; each user can turn it off on
trafficam's Settings page. (The installer's entry can't be removed without an
administrator, so the agent started by it, with `-login`, exits when you turned
it off.)

The agent also shows the icon by the clock. Closing the window ends only the
window. Quit in the icon's menu ends the agent, and the service keeps
recording. "Stop recording until restart" runs `trafficam service stop` as
administrator; the service then saves what it has and stops.

## Not done yet

- Notifications, the window and the installer have not been seen on a real
  Windows desktop.
- The programs and the installer are not signed.
- 32-bit Windows is not supported.
