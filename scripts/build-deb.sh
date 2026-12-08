#!/bin/sh
# 実機向けの sp-scanner の .deb を dist/ に作る(先に scripts/build-aarch64.sh でビルドする)。
set -eu
cd "$(dirname "$0")/.."
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
BIN=target/aarch64/release
STAGE=$(mktemp -d)
chmod 0755 "$STAGE"
trap 'rm -rf "$STAGE"' EXIT
put() { mkdir -p "$(dirname "$STAGE/$3")" && cp "$2" "$STAGE/$3" && chmod "$1" "$STAGE/$3"; }
put 0755 "$BIN/sp-scanner" usr/bin/sp-scanner
put 0755 "$BIN/sp-scanner-ui" usr/bin/sp-scanner-ui
put 0644 packaging/sp-scanner.desktop usr/share/APPLaunch/applications/sp-scanner.desktop
put 0644 packaging/images/sp-scanner.png usr/share/APPLaunch/share/images/sp-scanner.png
put 0644 packaging/sp-scanner.conf etc/sp-scanner.conf
put 0644 LICENSE usr/share/doc/sp-scanner/copyright
mkdir -p "$STAGE/DEBIAN"
echo /etc/sp-scanner.conf > "$STAGE/DEBIAN/conffiles"
SIZE=$(du -sk "$STAGE/usr" | cut -f1)
cat > "$STAGE/DEBIAN/control" <<CTRL
Package: sp-scanner
Version: $VERSION
Section: utils
Priority: optional
Architecture: arm64
Maintainer: lafine1211 <57655237+lafine1211@users.noreply.github.com>
Installed-Size: $SIZE
Depends: libc6 (>= 2.34), adb, clamav, fonts-noto-cjk
Homepage: https://github.com/lafine1211/sp-scanner
Description: SP-Scanner for Android: check an Android phone before it goes online
 Reads the apps and the core system files of an Android phone connected by
 USB (adb, no root), scans them with the Android signatures of ClamAV, and
 lists test-key firmware, special permissions and unfamiliar system apps.
 Nothing is written to the SD card and nothing is sent anywhere.
 .
 Android is a trademark of Google LLC.
CTRL
mkdir -p dist
docker run --rm --platform linux/arm64 -v "$STAGE:/stage" -v "$PWD/dist:/dist" debian:trixie \
    dpkg-deb --build --root-owner-group /stage "/dist/sp-scanner_${VERSION}_arm64.deb" >/dev/null
ls -la "dist/sp-scanner_${VERSION}_arm64.deb"
