#!/usr/bin/env bash
# Points the README's download links, and the version shown next to them, at a
# release. The release workflow runs it, so nobody has to edit the links.
#
#   packaging/update-readme.sh 0.1.0-beta.2
set -euo pipefail
v=$1
readme=${2:-$(dirname "$0")/../README.md}
dots=${v//-/.} # GitHub's names for the .deb and .rpm files
base=releases/download/v$v
any='releases/download/v[^/]+/trafficam[^/)" ]*'

sed -E -i.bak \
  -e "s#$any-windows-amd64-setup\.exe#$base/trafficam-$v-windows-amd64-setup.exe#g" \
  -e "s#$any(_amd64|_arm64)\.deb#$base/trafficam_$dots\1.deb#g" \
  -e "s#$any\.(x86_64|aarch64)\.rpm#$base/trafficam-$dots-1.\1.rpm#g" \
  -e "s#(<!-- version -->)[^<]*#\1$v#g" \
  "$readme"
rm "$readme.bak"

# Stop if someone reworded the README so that a link is no longer found.
for f in "trafficam-$v-windows-amd64-setup.exe" "trafficam_${dots}_amd64.deb" "trafficam_${dots}_arm64.deb" \
  "trafficam-$dots-1.x86_64.rpm" "trafficam-$dots-1.aarch64.rpm"; do
  grep -qF "$base/$f" "$readme" || { echo "README has no download link for $f" >&2; exit 1; }
done
grep -qF "<!-- version -->$v<" "$readme" || { echo "README does not show the version" >&2; exit 1; }
