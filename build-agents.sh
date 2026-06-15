#!/usr/bin/env bash
# DNScat3 — cross-compile Go client for all platforms
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$DIR/go-client"
OUT="$DIR/dist"

mkdir -p "$OUT"

TARGETS=(
    "linux   amd64  dnscat3-linux-amd64"
    "linux   arm64  dnscat3-linux-arm64"
    "linux   386    dnscat3-linux-x86"
    "windows amd64  dnscat3-windows-amd64.exe"
    "windows 386    dnscat3-windows-x86.exe"
    "darwin  amd64  dnscat3-mac-amd64"
    "darwin  arm64  dnscat3-mac-arm64"
)

echo "[*] building DNScat3 Go agents → $OUT/"
echo ""

cd "$SRC"

# Fetch deps once
go mod tidy -e 2>/dev/null || true

PASS=0
FAIL=0

for entry in "${TARGETS[@]}"; do
    read -r OS ARCH BIN <<< "$entry"
    OUTFILE="$OUT/$BIN"
    printf "    %-10s %-8s  →  %-38s" "$OS" "$ARCH" "$BIN"
    if GOOS="$OS" GOARCH="$ARCH" CGO_ENABLED=0 \
       go build -ldflags="-s -w" -trimpath -o "$OUTFILE" . 2>/dev/null; then
        SIZE=$(du -sh "$OUTFILE" | cut -f1)
        echo "  $SIZE  ✓"
        PASS=$(( PASS + 1 ))
    else
        echo "  FAILED"
        FAIL=$(( FAIL + 1 ))
    fi
done

echo ""
echo "[+] built $PASS / $(( PASS + FAIL ))  targets  →  $OUT/"
ls -lh "$OUT/"
