#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
scripts/build.sh
STAGE="release/stage"
rm -rf "$STAGE"
mkdir -p "$STAGE/mac" "$STAGE/windows"

MAC_APP="$STAGE/mac/Chek VPN.app"
cp -R "Chek VPN.app" "$MAC_APP"
mkdir -p "$MAC_APP/Contents/Resources"
cp dist/chek-vpn.jar "$MAC_APP/Contents/Resources/chek-vpn.jar"
chmod +x "$MAC_APP/Contents/MacOS/ChekVPN"
cp README.md "$STAGE/mac/README.md"

cp dist/chek-vpn.jar "$STAGE/windows/chek-vpn.jar"
cp "Chek VPN.vbs" "$STAGE/windows/Chek VPN.vbs"
cp README.md "$STAGE/windows/README.md"

rm -f release/ChekVPN-1.0.0-mac.zip release/ChekVPN-1.0.0-windows.zip
(cd "$STAGE/mac" && ditto -c -k . ../../ChekVPN-1.0.0-mac.zip)
(cd "$STAGE/windows" && ditto -c -k . ../../ChekVPN-1.0.0-windows.zip)
ls -lh release/*.zip
