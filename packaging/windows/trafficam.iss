; Inno Setup script for the trafficam Windows installer.
; packaging/windows/build.sh and the release workflow build it with:
;   iscc /DAppVersion=0.1.0 /DSourceDir=dist packaging\windows\trafficam.iss
; and the result is dist\trafficam-<version>-windows-amd64-setup.exe.
;
; What the installer does:
;   1. Copies trafficam.exe (terminal and service) and trafficamw.exe (desktop,
;      no console window) to C:\Program Files\trafficam.
;   2. Creates empty watch and ignore lists in C:\ProgramData\trafficam, unless
;      you already have them.
;   3. Registers the "trafficam" Windows service (trafficam.exe service install)
;      and starts it. Its data and log live in C:\ProgramData\trafficam.
;   4. Adds "trafficam" to the Start menu, and starts the agent, which shows
;      notifications, now and whenever someone signs in.
; Uninstalling stops and removes all of that. Your encrypted database in
; C:\ProgramData\trafficam is kept unless you tick the box to delete it.

#ifndef AppVersion
  #define AppVersion "0.0.0-dev"
#endif
#ifndef SourceDir
  #define SourceDir "..\..\dist"
#endif
; The app identity for notifications; the same as trafficamAUMID in
; internal/notify/toast.go.
#define AppUserModelID "Venkatesan7G.trafficam"

[Setup]
; A fixed id so upgrades replace the old version instead of installing twice.
AppId={{6F3D1E52-8C4B-4E5A-9B0F-2A7C9D41E8B3}
AppName=trafficam
AppVersion={#AppVersion}
AppPublisher=trafficam contributors
AppPublisherURL=https://github.com/Venkatesan7G/trafficam
AppSupportURL=https://github.com/Venkatesan7G/trafficam/issues
DefaultDirName={autopf}\trafficam
DisableProgramGroupPage=yes
DisableDirPage=yes
LicenseFile=..\..\LICENSE
OutputDir={#SourceDir}
OutputBaseFilename=trafficam-{#AppVersion}-windows-amd64-setup
; Installing a service needs administrator rights.
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; Windows 10 or newer.
MinVersion=10.0
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\trafficam.ico
SetupIconFile=trafficam.ico
SetupLogging=yes

[Files]
Source: "{#SourceDir}\trafficam.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\trafficamw.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "trafficam.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"
Source: "..\..\README.md"; DestDir: "{app}"
Source: "..\..\docs\WINDOWS.md"; DestDir: "{app}"
; Your lists: only copied if missing, and never deleted on uninstall.
Source: "..\lists\watch.txt"; DestDir: "{commonappdata}\trafficam"; Flags: onlyifdoesntexist uninsneveruninstall
Source: "..\lists\ignore.txt"; DestDir: "{commonappdata}\trafficam"; Flags: onlyifdoesntexist uninsneveruninstall

[Icons]
Name: "{autoprograms}\trafficam"; Filename: "{app}\trafficamw.exe"; Parameters: "ui"; \
  IconFilename: "{app}\trafficam.ico"; AppUserModelID: "{#AppUserModelID}"; \
  Comment: "See what trafficam has noticed on your network"

[Registry]
; Start the agent when anyone signs in. Each user can turn it off for
; themselves on trafficam's Settings page ("-login" checks that choice).
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; \
  ValueName: "trafficam-agent"; ValueData: """{app}\trafficamw.exe"" agent -login"; Flags: uninsdeletevalue
; The name and icon Windows shows on notifications.
Root: HKLM; Subkey: "Software\Classes\AppUserModelId\{#AppUserModelID}"; ValueType: string; \
  ValueName: "DisplayName"; ValueData: "trafficam"; Flags: uninsdeletekey
Root: HKLM; Subkey: "Software\Classes\AppUserModelId\{#AppUserModelID}"; ValueType: string; \
  ValueName: "IconUri"; ValueData: "{app}\trafficam.ico"

[Run]
; The service is set up in CurStepChanged below, so that a failure is shown.
; These run as the signed-in user, not as administrator.
Filename: "{app}\trafficamw.exe"; Parameters: "agent"; Flags: nowait runasoriginaluser
Filename: "{app}\trafficamw.exe"; Parameters: "ui"; Description: "Open trafficam"; \
  Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallRun]
Filename: "{app}\trafficam.exe"; Parameters: "service uninstall"; \
  RunOnceId: "RemoveService"; Flags: runhidden waituntilterminated

[Code]
const
  ServiceName = 'trafficam';

// Stops the service and waits (up to 30 s) until Windows reports it stopped,
// so its .exe file is no longer locked.
procedure StopServiceAndWait();
var
  ResultCode, I: Integer;
begin
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop ' + ServiceName, '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  for I := 1 to 30 do
  begin
    // PowerShell gives a clean yes/no exit code. "Stopping" is not enough: the
    // .exe is still locked then.
    Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
      '-NoProfile -Command "$s = Get-Service ' + ServiceName + ' -ErrorAction SilentlyContinue; if ($s -and $s.Status -ne ''Stopped'') { exit 1 } else { exit 0 }"',
      '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    if ResultCode = 0 then
      Exit;
    Sleep(1000);
  end;
end;

// Asks the agent to close, so its icon by the clock goes away, and ends it if
// it is still there. It keeps nothing in memory that would be lost.
procedure StopAgents();
var
  ResultCode: Integer;
begin
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM trafficamw.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  if ResultCode = 0 then
    Sleep(3000);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM trafficamw.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

// Before copying files: on an upgrade, stop what is running so the files can
// be replaced. The service stays registered and is updated below.
function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  if FileExists(ExpandConstant('{app}\trafficam.exe')) then
  begin
    StopServiceAndWait();
    StopAgents();
  end;
end;

// Runs trafficam.exe hidden and reports whether it succeeded.
function RunTrafficam(Params: String): Boolean;
var
  ResultCode: Integer;
begin
  Result := Exec(ExpandConstant('{app}\trafficam.exe'), Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode)
    and (ResultCode = 0);
  Log(Format('trafficam.exe %s: exit code %d', [Params, ResultCode]));
end;

// After copying files: register and start the service.
procedure CurStepChanged(CurStep: TSetupStep);
var
  Data: String;
begin
  if CurStep <> ssPostInstall then
    Exit;
  Data := ExpandConstant('{commonappdata}\trafficam');
  WizardForm.StatusLabel.Caption := 'Starting the trafficam service...';
  if not (RunTrafficam('service install -watch "' + Data + '\watch.txt" -ignore "' + Data + '\ignore.txt"')
          and RunTrafficam('service start')) then
    SuppressibleMsgBox('trafficam was installed, but its service did not start, so it is not watching your network yet.' + #13#10 + #13#10 +
      'Restart the PC and open trafficam. If it still does not work, the reason is in ' + Data + '\trafficam.log.',
      mbError, MB_OK, IDOK);
end;

// Before uninstalling: stop everything so the files can be deleted.
function InitializeUninstall(): Boolean;
begin
  StopServiceAndWait();
  StopAgents();
  Result := True;
end;

// After uninstalling: offer to delete the data folder (database, key, log).
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  DataDir: String;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    DataDir := ExpandConstant('{commonappdata}\trafficam');
    if DirExists(DataDir) and not UninstallSilent() then
      if MsgBox('Also delete trafficam''s data in ' + DataDir + '?' + #13#10 + #13#10 +
                'This removes the encrypted database, its key, your watch and ignore lists, and the log. ' +
                'Keep it if you plan to reinstall and want trafficam to remember what it has learned.',
                mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
        DelTree(DataDir, True, True, True);
  end;
end;
