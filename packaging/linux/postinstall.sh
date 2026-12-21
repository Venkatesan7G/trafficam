#!/bin/sh
# Runs after the package is installed or upgraded.
set -e

# Members of this group may open the trafficam window. Add whoever is
# installing: through sudo, pkexec, or a graphical software installer.
getent group trafficam >/dev/null || groupadd --system trafficam
who=${SUDO_USER:-}
uid=${PKEXEC_UID:-${PACKAGEKIT_CALLER_UID:-}}
if [ -z "$who" ] && [ -n "$uid" ]; then
    who=$(getent passwd "$uid" | cut -d: -f1)
fi
if [ -n "$who" ] && [ "$who" != root ]; then
    usermod -aG trafficam "$who" || true
else
    echo "To let a user open the trafficam window, run: sudo usermod -aG trafficam THEIR-NAME"
fi

# Skip the rest where systemd isn't running, such as in a container.
[ -d /run/systemd/system ] || exit 0
systemctl daemon-reload || true

# Debian passes "configure" and the old version, if there was one. RPM passes
# how many copies are installed: 1 is a new install, 2 an upgrade.
fresh=no
case "$1" in
    configure) if [ -z "$2" ]; then fresh=yes; fi ;;
    1) fresh=yes ;;
esac
if [ "$fresh" = yes ]; then
    systemctl enable --now trafficam || true
    sleep 2
    if systemctl is-active --quiet trafficam; then
        echo "trafficam is running. Open it from your applications menu, or run: trafficam ui"
    else
        echo "trafficam is installed but could not start. To see why: journalctl -u trafficam"
    fi
elif systemctl is-active --quiet trafficam; then
    systemctl restart trafficam || true
else
    echo "trafficam is not running. Start it now and at every boot with:"
    echo "  sudo systemctl enable --now trafficam"
fi
exit 0
