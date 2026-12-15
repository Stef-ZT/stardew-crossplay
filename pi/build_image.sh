#!/bin/bash
# Builds the "Stardew Pi" SD card image from a fresh Raspberry Pi OS Lite (64-bit).
# Run as root on any 64-bit Raspberry Pi with Raspberry Pi OS (installs arm64 packages natively, no emulation):
#     sudo ./build_image.sh            (needs internet and ~10 GB free in /var/tmp)
# Takes the app from ./app and the patched Wi-Fi driver + firmware from ./driver; nothing of the building Pi.
# Output: stardew-pi-YYYYMMDD.img next to this script. Compress it on a PC (xz -T0 -6 takes minutes there,
# about an hour on a Pi 3).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
SRC=$HERE/app                               # the cleaned app (see README: no keys, logs or personal data)
WORK=${WORK:-/var/tmp/stardew-img}
KVER=6.18.65+rpt-rpi-v8                     # the kernel the patched driver was built for
KPKG=linux-image-$KVER
APP=/opt/stardew-pi
IMG=$HERE/stardew-pi-$(date +%Y%m%d).img
R=$WORK/root
export PATH=/usr/sbin:/sbin:$PATH

[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
[ "$(uname -m)" = aarch64 ] || { echo "run this on a 64-bit Raspberry Pi OS"; exit 1; }
for f in "$HERE/driver/brcmfmac.ko" "$HERE/driver/brcmfmac43430-sdio.bin"; do
    [ -f "$f" ] || { echo "missing $f (patched driver/firmware)"; exit 1; }
done

LOOP=
cleanup() {
    set +e
    for m in dev/pts dev proc sys boot/firmware ""; do umount "$R/$m" 2>/dev/null; done
    [ -n "$LOOP" ] && losetup -d "$LOOP"
}
trap cleanup EXIT
in_root() { chroot "$R" env DEBIAN_FRONTEND=noninteractive LC_ALL=C "$@"; }

mkdir -p "$WORK" "$R"; cd "$WORK"
[ -f raspios.img.xz ] || wget -q --show-progress -O raspios.img.xz https://downloads.raspberrypi.com/raspios_lite_arm64_latest
echo "== unpacking"; rm -f "$IMG"; xz -dc raspios.img.xz > "$IMG"
truncate -s +2G "$IMG"                      # room for the venv; Raspberry Pi OS grows it to the card on first boot
LOOP=$(losetup -fP --show "$IMG")
parted -s "$LOOP" resizepart 2 100%
e2fsck -pf "${LOOP}p2" || true
resize2fs "${LOOP}p2"
mount "${LOOP}p2" "$R"; mount "${LOOP}p1" "$R/boot/firmware"
mount --bind /dev "$R/dev"; mount --bind /dev/pts "$R/dev/pts"; mount -t proc proc "$R/proc"; mount -t sysfs sys "$R/sys"
cp -a "$R/etc/resolv.conf" "$WORK/resolv.conf.orig" 2>/dev/null || true
cp --remove-destination /etc/resolv.conf "$R/etc/resolv.conf"

echo "== kernel $KVER only (the patched driver fits exactly this one), held"
in_root apt-get update -q
in_root apt-get install -y -q --no-install-recommends "$KPKG" python3-venv iw rfkill
for p in $(in_root dpkg-query -W -f '${Package}\n' 'linux-image-*' 'linux-headers-*' 2>/dev/null); do
    [ "$p" = "$KPKG" ] || in_root apt-get purge -y -q "$p"
done
in_root apt-mark hold "$KPKG"
in_root /etc/kernel/postinst.d/z50-raspi-firmware "$KVER" "/boot/vmlinuz-$KVER"
cmp "$R/boot/vmlinuz-$KVER" "$R/boot/firmware/kernel8.img" || { echo "kernel8.img is not $KVER"; exit 1; }

echo "== patched Wi-Fi driver + nexmon firmware"
mkdir -p "$R/lib/modules/$KVER/updates/brcmfmac" "$R/lib/firmware/updates/brcm"
cp "$HERE"/driver/*.ko "$R/lib/modules/$KVER/updates/brcmfmac/"
cp "$HERE/driver/brcmfmac43430-sdio.bin" "$R/lib/firmware/updates/brcm/brcmfmac43430-sdio.bin"
cp "$HERE/driver/brcmfmac43430-sdio.bin" "$R/lib/firmware/updates/brcm/brcmfmac43430-sdio.raspberrypi,3-model-b.bin"
in_root depmod -a "$KVER"

echo "== app -> $APP"
mkdir -p "$R$APP"
cp -r "$SRC/." "$R$APP/"
find "$R$APP" -name __pycache__ -prune -exec rm -rf {} +
in_root python3 -m venv "$APP/venv"
in_root "$APP/venv/bin/pip" install -q --no-cache-dir -r "$APP/requirements.txt"

echo "== service, hostname, Wi-Fi left to us"
sed "s#@BASE@#$APP#g" "$SRC/stardew-pi.service" > "$R/etc/systemd/system/stardew-pi.service"
in_root systemctl enable stardew-pi.service
mkdir -p "$R/etc/NetworkManager/conf.d"
printf '[keyfile]\nunmanaged-devices=interface-name:wlan0;interface-name:ldn*\n' > "$R/etc/NetworkManager/conf.d/stardew-pi.conf"
echo stardew-pi > "$R/etc/hostname"
sed -i 's/^127\.0\.1\.1.*/127.0.1.1\tstardew-pi/' "$R/etc/hosts"
[ -f "$HERE/../README.md" ] && cp "$HERE/../README.md" "$R/boot/firmware/STARDEW-CROSSPLAY-README.txt"   # the repo README

echo "== cleanup"
in_root apt-get clean
rm -rf "$R/root/.cache" "$R/var/lib/apt/lists/"*
[ -e "$WORK/resolv.conf.orig" ] && cp -a --remove-destination "$WORK/resolv.conf.orig" "$R/etc/resolv.conf"
find "$R$APP" -not -path "*/venv/*" \( -name "*.log" -o -name "rf_session.json" -o -name "rf_farm.bin" -o -name "sv_capture_*" \) | grep . && { echo "logs or session data left in the app"; exit 1; }
ls "$R/boot/firmware/prod.keys" 2>/dev/null && { echo "keys in the image!"; exit 1; }
sync; cleanup; LOOP=; trap - EXIT

ls -la "$IMG"
echo "done: $IMG (compress it on a PC: xz -T0 -6 $(basename "$IMG"))"
