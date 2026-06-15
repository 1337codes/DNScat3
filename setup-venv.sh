#!/usr/bin/env bash
# DNScat3 — create Python venv and install dependencies
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV="$DIR/.venv"

echo "[*] creating venv at $VENV"
python3 -m venv "$VENV"

echo "[*] installing requirements"
"$VENV/bin/pip" install --upgrade pip --quiet
"$VENV/bin/pip" install -r "$DIR/requirements.txt"

echo ""
echo "[+] done — activate with:"
echo "    source $VENV/bin/activate"
echo ""
echo "    then run:"
echo "    sudo $VENV/bin/python server.py --domain t.c2.example.com"
echo "    python client.py --domain t.c2.example.com --dns <C2-IP>"
