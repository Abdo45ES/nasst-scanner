#!/usr/bin/env bash
# NASST Scanner - Linux setup.
#   ./scripts/install.sh            install nmap, create .venv, install Python packages
#   ./scripts/install.sh --setcap   also let nmap use raw sockets without running the app as root
set -euo pipefail
cd "$(dirname "$0")/.."

want_setcap=false
[[ "${1:-}" == "--setcap" ]] && want_setcap=true

sudo_cmd=""
[[ $EUID -ne 0 ]] && sudo_cmd="sudo"

echo "==> Installing system packages (nmap, Python venv)"
if command -v apt-get >/dev/null; then
  $sudo_cmd apt-get update -qq
  $sudo_cmd apt-get install -y nmap python3 python3-venv python3-pip libcap2-bin
elif command -v dnf >/dev/null; then
  $sudo_cmd dnf install -y nmap python3 python3-pip libcap
elif command -v pacman >/dev/null; then
  $sudo_cmd pacman -S --needed --noconfirm nmap python python-pip libcap
elif command -v zypper >/dev/null; then
  $sudo_cmd zypper install -y nmap python3 python3-pip libcap-progs
else
  echo "Unknown package manager: install nmap and Python 3.10+ yourself, then run this script again." >&2
  command -v nmap >/dev/null || exit 1
fi

echo "==> Creating the Python environment in .venv"
python3 -m venv .venv
.venv/bin/pip install --quiet --upgrade pip
.venv/bin/pip install --quiet -r requirements.txt

if [[ ! -f .env ]]; then
  cp .env.example .env
  chmod 600 .env
  echo "==> Created .env from .env.example"
fi

if $want_setcap; then
  nmap_bin="$(readlink -f "$(command -v nmap)")"
  echo "==> Granting raw-socket capabilities to $nmap_bin"
  $sudo_cmd setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip "$nmap_bin"
  if grep -q '^NMAP_PRIVILEGED=' .env; then
    sed -i 's/^NMAP_PRIVILEGED=.*/NMAP_PRIVILEGED=true/' .env
  else
    echo 'NMAP_PRIVILEGED=true' >> .env
  fi
  echo "    Any local user can now run privileged nmap scans. Undo with: sudo setcap -r $nmap_bin"
fi

cat <<'MSG'

Done. Start the app with:

    .venv/bin/python run.py

then open http://127.0.0.1:5000
The first administrator's one-time password is written to instance/initial_admin_password.txt
MSG
