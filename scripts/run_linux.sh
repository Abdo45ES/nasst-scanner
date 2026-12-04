#!/usr/bin/env bash
# Start NASST Scanner (run ./scripts/install.sh once first).
#   ./scripts/run_linux.sh          unprivileged: TCP connect scans
#   sudo ./scripts/run_linux.sh     full features: SYN, UDP, OS detection, MAC addresses
set -euo pipefail
cd "$(dirname "$0")/.."
[[ -x .venv/bin/python ]] || { echo "Run ./scripts/install.sh first." >&2; exit 1; }
exec .venv/bin/python run.py "$@"
