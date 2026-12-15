#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
JAVA="${JAVA_HOME:-$(/usr/libexec/java_home)}"
rm -rf build
mkdir -p build/classes dist
find src -name '*.java' > build/sources.txt
"$JAVA/bin/javac" --release 17 -encoding UTF-8 -d build/classes @build/sources.txt
"$JAVA/bin/jar" cfe dist/check-vpn.jar check.vpn.GuardMain -C build/classes .
"$JAVA/bin/java" -jar dist/check-vpn.jar --self-check
echo "Собрано: dist/check-vpn.jar"
