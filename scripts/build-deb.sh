#!/bin/sh
# 実機向けの droid-check の .deb を dist/ に作る(先に scripts/build-aarch64.sh でビルドする)。
set -eu
cd "$(dirname "$0")/.."
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
BIN=target/aarch64/release
STAGE=$(mktemp -d)
chmod 0755 "$STAGE"
trap 'rm -rf "$STAGE"' EXIT
put() { mkdir -p "$(dirname "$STAGE/$3")" && cp "$2" "$STAGE/$3" && chmod "$1" "$STAGE/$3"; }
put 0755 "$BIN/droid-check" usr/bin/droid-check
put 0755 "$BIN/droid-check-ui" usr/bin/droid-check-ui
put 0644 packaging/droid-check.desktop usr/share/APPLaunch/applications/droid-check.desktop
put 0644 packaging/images/droid-check.png usr/share/APPLaunch/share/images/droid-check.png
put 0644 packaging/droid-check.conf etc/droid-check.conf
put 0644 LICENSE usr/share/doc/droid-check/copyright
mkdir -p "$STAGE/DEBIAN"
echo /etc/droid-check.conf > "$STAGE/DEBIAN/conffiles"
SIZE=$(du -sk "$STAGE/usr" | cut -f1)
cat > "$STAGE/DEBIAN/control" <<CTRL
Package: droid-check
Version: $VERSION
Section: utils
Priority: optional
Architecture: arm64
Maintainer: lafine1211 <57655237+lafine1211@users.noreply.github.com>
Installed-Size: $SIZE
Depends: libc6 (>= 2.34), adb, clamav, fonts-noto-cjk
Homepage: https://github.com/lafine1211/droid-check
Description: Check a USB-connected Android with ClamAV before it goes online
 Reads the apps and core system files of an Android over adb (no root) and
 scans them with the Android signatures of ClamAV, then lists test-key
 firmware, special permissions and unfamiliar system apps. Nothing is
 written to the SD card and nothing is sent anywhere.
CTRL
mkdir -p dist
docker run --rm --platform linux/arm64 -v "$STAGE:/stage" -v "$PWD/dist:/dist" debian:trixie \
    dpkg-deb --build --root-owner-group /stage "/dist/droid-check_${VERSION}_arm64.deb" >/dev/null
ls -la "dist/droid-check_${VERSION}_arm64.deb"
