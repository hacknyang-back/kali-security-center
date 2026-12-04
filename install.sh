#!/usr/bin/env bash
# Install KSC: project virtualenv only (PEP 668: never pip into the system Python). No sudo needed.
set -euo pipefail
cd "$(dirname "$0")"
[ "$(id -u)" -eq 0 ] && { echo "Run install.sh as your normal user, not root."; exit 1; }
python3 -m venv .venv
.venv/bin/pip install -q --upgrade pip
.venv/bin/pip install -q -r requirements.txt
chmod +x run.sh scripts/*.sh 2>/dev/null || true
echo
echo "KSC installed. Start it with: ./run.sh"
echo
echo "Optional tools (run yourself; KSC never runs apt):"
for p in lynis trivy testssl.sh; do dpkg -s "$p" >/dev/null 2>&1 || echo "  sudo apt install -y $p"; done
echo
if getcap /usr/lib/nmap/nmap 2>/dev/null | grep -q cap_net_raw; then
  echo "nmap has cap_net_raw: SYN scan and OS detection work without root."
else
  echo "nmap has no raw-socket capability. KSC will use TCP connect scans (-sT)."
  echo "To allow SYN/OS scans for nmap only (not a root shell), you may run:"
  echo "  sudo setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip /usr/lib/nmap/nmap"
fi
