# Checks the desktop side of an installed trafficam: the icon by the clock, its
# menu, opening and closing the window, and start on login. The release
# workflow runs it on GitHub's Windows machine. It changes your trafficam
# settings and stops and starts the service, so don't run it on your own PC.
$ErrorActionPreference = 'Stop'
Add-Type -Namespace Tc -Name Win -UsingNamespace System.Text, System.Collections.Generic -MemberDefinition @'
[DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindow(string c, string t);
[DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, uint m, IntPtr w, IntPtr l);
[DllImport("user32.dll")] static extern bool EnumWindows(P p, IntPtr l);
[DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
[DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
[DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern int GetClassName(IntPtr h, StringBuilder s, int n);
delegate bool P(IntPtr h, IntPtr l);
public static IntPtr[] Pages() {
  var r = new List<IntPtr>();
  EnumWindows((h, l) => {
    var t = new StringBuilder(99); var c = new StringBuilder(99);
    GetWindowText(h, t, 99); GetClassName(h, c, 99);
    if (IsWindowVisible(h) && c.ToString().StartsWith("Chrome_WidgetWin") && (t.ToString() == "trafficam" || t.ToString().EndsWith(") trafficam"))) r.Add(h);
    return true;
  }, IntPtr.Zero);
  return r.ToArray();
}
'@
$dir = "$env:ProgramFiles\trafficam"
$mine = "$env:APPDATA\trafficam"
function Agent { Get-Process trafficamw -ErrorAction SilentlyContinue }
function Tray { [Tc.Win]::FindWindow('SystrayClass', [NullString]::Value) }
function Until($what, $seconds, [scriptblock]$ok) {
  for ($i = 0; $i -lt $seconds * 4; $i++) { if (& $ok) { "ok: $what"; return }; Start-Sleep -Milliseconds 250 }
  Get-Content "$mine\agent.log" -Tail 30 -ErrorAction SilentlyContinue | Out-Host
  throw "did not happen within $seconds s: $what"
}
# Menu entries are numbered from the top, separators included (see tray.go).
function Menu($n) { [void][Tc.Win]::PostMessage((Tray), 0x111, [IntPtr]$n, [IntPtr]0) }
$login = 6; $record = 10; $quit = 11
function StartAgent([string[]]$a = 'agent') { Start-Process "$dir\trafficamw.exe" -ArgumentList $a }
function OpenWindow { StartAgent 'ui'; Until 'the window opens' 40 { [Tc.Win]::Pages().Count -eq 1 }; Start-Sleep 4 }
function CloseWindow { [Tc.Win]::Pages() | ForEach-Object { [void][Tc.Win]::PostMessage($_, 0x10, [IntPtr]0, [IntPtr]0) } }

if (-not (Agent)) { StartAgent }
Until 'the icon by the clock is there after installing' 15 { (Tray) -ne [IntPtr]::Zero }
Start-Sleep 3

OpenWindow
# TEMPORARY: a picture for the pull request
Add-Type -AssemblyName System.Drawing, System.Windows.Forms
$b = [Windows.Forms.Screen]::PrimaryScreen.Bounds
$bmp = New-Object Drawing.Bitmap $b.Width, $b.Height
[Drawing.Graphics]::FromImage($bmp).CopyFromScreen(0, 0, 0, 0, $bmp.Size)
$ms = New-Object IO.MemoryStream
$bmp.Save($ms, [Drawing.Imaging.ImageFormat]::Png)
'SHOT-BEGIN'; [Convert]::ToBase64String($ms.ToArray(), 'InsertLineBreaks') -split "`r`n"; 'SHOT-END'
StartAgent 'ui'; Start-Sleep 5
if ([Tc.Win]::Pages().Count -ne 1) { throw "opening trafficam again gave $([Tc.Win]::Pages().Count) windows" }
'ok: opening it again uses the same window'

CloseWindow; Until 'the window closes' 10 { [Tc.Win]::Pages().Count -eq 0 }
Start-Sleep 6
if (-not (Agent)) { throw 'closing the window ended trafficam' }
'ok: closing the window keeps trafficam running'

$run = (Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run').'trafficam-agent'
if ($run -notlike '*" agent -login') { throw "unexpected start entry: $run" }
Menu $login
Until 'the menu turns start on login off' 5 { (Get-Content "$mine\settings.json" -Raw -ErrorAction SilentlyContinue | ConvertFrom-Json).no_login_start }

Menu $record
Until 'the menu stops recording' 30 { (Get-Service trafficam).Status -eq 'Stopped' }
if (-not (Select-String -Path "$env:ProgramData\trafficam\trafficam.log" -Pattern '^done: flows=\d+ rows=[1-9]' -Quiet)) { throw 'the service did not save what it had when it was stopped' }
'ok: what was recorded is saved when recording stops'
Start-Sleep 8
Menu $record
Until 'the menu starts recording again' 30 { (Get-Service trafficam).Status -eq 'Running' }
Start-Sleep 8

OpenWindow
Menu $quit
Until 'Quit ends trafficam' 10 { -not (Agent) }
Until 'Quit closes its window' 10 { [Tc.Win]::Pages().Count -eq 0 }
if ((Get-Service trafficam).Status -ne 'Running') { throw 'Quit stopped the recording' }
'ok: Quit leaves the recording running'

StartAgent 'agent', '-login'; Start-Sleep 5
if (Agent) { throw 'it started at login although that is turned off' }
'ok: it stays off at login when that is turned off'
Start-Process "$dir\trafficam.exe" -ArgumentList 'agent', '-autostart', 'on' -Wait
StartAgent 'agent', '-login'
Until 'it starts at login when that is on' 15 { (Tray) -ne [IntPtr]::Zero }
if ([Tc.Win]::Pages().Count -ne 0) { throw 'starting at login opened the window' }
'ok: starting at login opens no window'
Start-Sleep 3

# "Keep running when I close the window" turned off.
$s = Get-Content "$mine\settings.json" -Raw | ConvertFrom-Json
$s.quit_on_close = $true
[IO.File]::WriteAllText("$mine\settings.json", ($s | ConvertTo-Json))
OpenWindow
CloseWindow
Until 'closing the window quits when the setting says so' 15 { -not (Agent) }

# The installer and uninstaller first ask the agent to close.
StartAgent
Until 'the icon is back' 15 { (Tray) -ne [IntPtr]::Zero }
Start-Sleep 2
taskkill.exe /IM trafficamw.exe
Until 'trafficam closes when the installer asks' 5 { -not (Agent) }
StartAgent # leave one running, for the uninstaller to close
Start-Sleep 3
'the desktop side works'
