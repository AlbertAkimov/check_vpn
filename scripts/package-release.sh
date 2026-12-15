#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
scripts/build.sh
STAGE="release/stage"
rm -rf "$STAGE"
mkdir -p "$STAGE/mac" "$STAGE/windows"

MAC_APP="$STAGE/mac/Check VPN.app"
cp -R "Check VPN.app" "$MAC_APP"
mkdir -p "$MAC_APP/Contents/Resources"
cp dist/check-vpn.jar "$MAC_APP/Contents/Resources/check-vpn.jar"
chmod +x "$MAC_APP/Contents/MacOS/CheckVPN"
cp README.md "$STAGE/mac/README.md"

cp dist/check-vpn.jar "$STAGE/windows/check-vpn.jar"
cp "Check VPN.vbs" "$STAGE/windows/Check VPN.vbs"
cp README.md "$STAGE/windows/README.md"

rm -f release/CheckVPN-1.0.6-mac.zip release/CheckVPN-1.0.6-windows.zip
(cd "$STAGE/mac" && ditto -c -k . ../../CheckVPN-1.0.6-mac.zip)
(cd "$STAGE/windows" && ditto -c -k . ../../CheckVPN-1.0.6-windows.zip)
ls -lh release/*.zip
