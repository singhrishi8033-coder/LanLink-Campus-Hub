#!/usr/bin/env bash
# LanLink v1.1 - compile production sources only (tests are NOT compiled here) and launch.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p out
echo "[LanLink v1.1] Compiling Java sources..."
find src -name '*.java' > out/sources.txt
javac -encoding UTF-8 -d out @out/sources.txt
rm -f out/sources.txt
echo "[LanLink v1.1] Launching Secure Hub..."
exec java -cp out com.lanlink.Main "$@"
