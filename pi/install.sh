#!/bin/bash
# Installs Stardew Pi by hand on a Raspberry Pi 3 B with Raspberry Pi OS Lite (64-bit). The ready SD card image is
# the easier way; this is for people who want to set up their own Pi. Run from this folder, needs internet:
#     sudo ./install.sh
# Pins the kernel the patched Wi-Fi driver was built for (6.18.65+rpt-rpi-v8). If that kernel is not running yet,
# it installs it and asks you to reboot and run the script again.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
KVER=6.18.65+rpt-rpi-v8
KPKG=linux-image-$KVER
APP=/opt/stardew-pi
export DEBIAN_FRONTEND=noninteractive PATH=/usr/sbin:/sbin:$PATH

[ "$(id -u)" = 0 ] || { echo "run as root: sudo ./install.sh"; exit 1; }
model=$(tr -d '\0' < /proc/device-tree/model)
case "$model" in
    "Raspberry Pi 3 Model B Rev"*) ;;
    *) echo "this needs a Raspberry Pi 3 Model B (found: $model): other models have another Wi-Fi chip"; exit 1 ;;
esac

if ip route show default | grep -q "dev wlan0"; then
    echo "this Pi reaches your network over Wi-Fi: connect it by cable first (Stardew Pi takes over the Wi-Fi radio)"; exit 1
fi

if [ "$(uname -r)" != "$KVER" ]; then
    echo "== installing kernel $KVER (the patched driver fits exactly this one)"
    apt-get update -q
    apt-get install -y -q "$KPKG" || { echo "kernel $KVER is not available from the Raspberry Pi archive anymore"; exit 1; }
    /etc/kernel/postinst.d/z50-raspi-firmware "$KVER" "/boot/vmlinuz-$KVER"
    # keep every kernel package where it is: an update would put a newer kernel back in charge
    apt-mark hold $(dpkg-query -W -f '${Package}\n' 'linux-image-*' 2>/dev/null)
    echo "== done: reboot, then run sudo ./install.sh again"
    exit 0
fi
apt-mark hold $(dpkg-query -W -f '${Package}\n' 'linux-image-*' 2>/dev/null) >/dev/null

echo "== patched Wi-Fi driver + firmware"
mkdir -p "/lib/modules/$KVER/updates/brcmfmac" /lib/firmware/updates/brcm
cp "$HERE"/driver/*.ko "/lib/modules/$KVER/updates/brcmfmac/"
cp "$HERE/driver/brcmfmac43430-sdio.bin" /lib/firmware/updates/brcm/brcmfmac43430-sdio.bin
cp "$HERE/driver/brcmfmac43430-sdio.bin" "/lib/firmware/updates/brcm/brcmfmac43430-sdio.raspberrypi,3-model-b.bin"
depmod -a "$KVER"

echo "== app -> $APP"
apt-get install -y -q --no-install-recommends python3-venv iw rfkill
systemctl stop stardew-pi 2>/dev/null || true
mkdir -p "$APP"
cp -r "$HERE/app/." "$APP/"
find "$APP" -name __pycache__ -prune -exec rm -rf {} +
[ -x "$APP/venv/bin/python" ] || python3 -m venv "$APP/venv"
"$APP/venv/bin/pip" install -q --no-cache-dir -r "$APP/requirements.txt"

echo "== service, Wi-Fi left to Stardew Pi"
sed "s#@BASE@#$APP#g" "$APP/stardew-pi.service" > /etc/systemd/system/stardew-pi.service
mkdir -p /etc/NetworkManager/conf.d
printf '[keyfile]\nunmanaged-devices=interface-name:wlan0;interface-name:ldn*\n' > /etc/NetworkManager/conf.d/stardew-pi.conf
systemctl daemon-reload
systemctl enable stardew-pi.service
echo "== done: put prod.keys in /boot/firmware/ (see the README), then reboot"
