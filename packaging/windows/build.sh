#!/usr/bin/env bash
# Builds the Windows downloads into dist/, on Linux or on Windows (Git Bash).
#
#   packaging/windows/build.sh 0.1.0
#
# Needs Go and a MinGW-w64 gcc (Debian/Ubuntu: apt install gcc-mingw-w64-x86-64).
# Always builds trafficam.exe and trafficamw.exe (the same program without a
# console window). If ISCC is set to the path of Inno Setup 6's ISCC.exe, it
# also builds the installer; on Linux that runs under Wine.
set -euo pipefail
cd "$(dirname "$0")/../.."
version=${1:?usage: packaging/windows/build.sh VERSION}
v=${version#v}

export GOOS=windows GOARCH=amd64 CGO_ENABLED=1
windres=windres
if [ "$(go env GOHOSTOS)" != windows ]; then
  export CC=x86_64-w64-mingw32-gcc
  windres=x86_64-w64-mingw32-windres
fi

# The icon and version details shown in Explorer and Task Manager. Go links
# any .syso file in the package folder; it is removed again afterwards.
IFS=.- read -r major minor patch _ <<<"$v.0.0"
res=cmd/trafficam/rsrc_windows_amd64.syso
trap 'rm -f "$res"' EXIT
"$windres" -O coff -o "$res" <<RC
1 ICON "packaging/windows/trafficam.ico"
1 VERSIONINFO
FILEVERSION $major,$minor,$patch,0
PRODUCTVERSION $major,$minor,$patch,0
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904B0"
    BEGIN
      VALUE "FileDescription", "trafficam"
      VALUE "ProductName", "trafficam"
      VALUE "ProductVersion", "$v"
      VALUE "CompanyName", "trafficam contributors"
      VALUE "LegalCopyright", "GPL-3.0"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END
RC

mkdir -p dist
flags="-s -w -X main.version=$v"
go build -trimpath -ldflags "$flags" -o dist/trafficam.exe ./cmd/trafficam
go build -trimpath -ldflags "$flags -H windowsgui -X main.windowed=yes" -o dist/trafficamw.exe ./cmd/trafficam

if [ -n "${ISCC:-}" ]; then
  if [ "$(go env GOHOSTOS)" = windows ]; then
    MSYS2_ARG_CONV_EXCL='*' "$ISCC" /Qp "/DAppVersion=$v" "/DSourceDir=$(cygpath -w "$PWD/dist")" 'packaging\windows\trafficam.iss'
  else
    wine "$ISCC" /Qp "/DAppVersion=$v" "/DSourceDir=Z:${PWD//\//\\}\\dist" 'packaging\windows\trafficam.iss'
  fi
fi
ls -l dist
