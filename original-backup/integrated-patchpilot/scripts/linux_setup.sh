#!/usr/bin/env bash
# PatchPilot — one-time Linux onboarding for a host that pushes Trivy scans AND can be
# patched for real over SSH by PatchPilot.
#
# Run as root (or with sudo):
#   curl -sS -o /tmp/linux_setup.sh http://10.237.1.15:8002/api/scripts/linux_setup.sh
#   sudo bash /tmp/linux_setup.sh "<PatchPilot public key line>" [http://10.237.1.15:8002]
#
# What it does:
#   1. ensures openssh-server + curl are installed
#   2. creates the least-privilege SSH user "patchpilot" (key-only, no password)
#   3. authorises the PatchPilot public key for that user
#   4. writes /etc/sudoers.d/patchpilot: NOPASSWD for exactly the package-manager/query/
#      systemctl/id commands the real transport runs (apt-get additionally gets SETENV so
#      DEBIAN_FRONTEND=noninteractive is accepted), validated with visudo
#   5. enables sshd
#   6. shows the firewall rule hint for your distro
#   7. checks PatchPilot reachability and downloads trivy_push.py to /opt/patchpilot/
#   8. verifies "sudo -n id -un" works for the patchpilot user and prints next steps
set -euo pipefail

PUBKEY="${1:-}"
PP_URL="${2:-http://10.237.1.15:8002}"
PATCHPILOT_USER="${PATCHPILOT_USER:-patchpilot}"

if [ -z "$PUBKEY" ]; then
  echo "Usage: sudo bash linux_setup.sh \"<PatchPilot public key line>\" [patchpilot-url]" >&2
  exit 1
fi
if [ "$(id -u)" -ne 0 ]; then
  echo "Please run as root:  sudo bash $0 \"<public key>\" [url]" >&2
  exit 1
fi

echo "==> 1/7 Installing OpenSSH server and curl (if needed)"
if command -v apt-get >/dev/null 2>&1; then
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-server curl >/dev/null
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y -q openssh-server curl >/dev/null
elif command -v yum >/dev/null 2>&1; then
  yum install -y -q openssh-server curl >/dev/null
elif command -v apk >/dev/null 2>&1; then
  apk add --no-cache openssh curl >/dev/null
else
  echo "    WARN: no apt/dnf/yum/apk found - ensure OpenSSH server and curl are installed manually."
fi

echo "==> 2/7 Creating least-privilege user '$PATCHPILOT_USER' (SSH key only)"
if id "$PATCHPILOT_USER" >/dev/null 2>&1; then
  echo "    user already exists"
else
  useradd -m -s /bin/bash "$PATCHPILOT_USER"
  echo "    user created"
fi
USER_HOME="$(getent passwd "$PATCHPILOT_USER" | cut -d: -f6)"
USER_GROUP="$(id -gn "$PATCHPILOT_USER")"
install -d -m 700 -o "$PATCHPILOT_USER" -g "$USER_GROUP" "$USER_HOME/.ssh"
AUTH="$USER_HOME/.ssh/authorized_keys"
touch "$AUTH"
if grep -qF "$PUBKEY" "$AUTH"; then
  echo "    PatchPilot public key already authorised"
else
  echo "$PUBKEY" >> "$AUTH"
  echo "    PatchPilot public key authorised"
fi
chown "$PATCHPILOT_USER:$USER_GROUP" "$AUTH"
chmod 600 "$AUTH"

echo "==> 3/7 Writing /etc/sudoers.d/patchpilot (exact commands only)"
SUDOERS=/etc/sudoers.d/patchpilot
APT_GET="$(command -v apt-get 2>/dev/null || true)"
{
  echo "# PatchPilot patch management - least privilege, only the commands the transport runs"
  if [ -n "$APT_GET" ]; then
    echo "$PATCHPILOT_USER ALL=(root) NOPASSWD: SETENV: $APT_GET"
  fi
  OTHERS=""
  for c in dpkg-query dnf yum rpm apk systemctl id; do
    p="$(command -v "$c" 2>/dev/null || true)"
    [ -n "$p" ] && OTHERS="$OTHERS${OTHERS:+, }$p"
  done
  # systemctl lives in /usr/bin on Debian/Ubuntu/RHEL; /bin on older distros - cover both if different
  ALT_SYSTEMCTL="$(command -v systemctl 2>/dev/null || true)"
  if [ -n "$ALT_SYSTEMCTL" ]; then
    case "$ALT_SYSTEMCTL" in
      /usr/bin/systemctl) [ -x /bin/systemctl ] && OTHERS="$OTHERS, /bin/systemctl" ;;
      /bin/systemctl) [ -x /usr/bin/systemctl ] && OTHERS="$OTHERS, /usr/bin/systemctl" ;;
    esac
  fi
  if [ -n "$OTHERS" ]; then
    echo "$PATCHPILOT_USER ALL=(root) NOPASSWD: $OTHERS"
  fi
} > "$SUDOERS"
chmod 440 "$SUDOERS"
if command -v visudo >/dev/null 2>&1; then
  if ! visudo -cf "$SUDOERS" >/dev/null 2>&1; then
    echo "ERROR: sudoers validation failed; showing file:" >&2
    cat "$SUDOERS" >&2
    rm -f "$SUDOERS"
    exit 1
  fi
fi
echo "    sudoers installed:"
sed 's/^/      /' "$SUDOERS"

echo "==> 4/7 Enabling SSH service"
SSH_UNIT=""
if command -v systemctl >/dev/null 2>&1; then
  if systemctl list-unit-files 2>/dev/null | grep -q '^sshd\.service'; then SSH_UNIT="sshd"; fi
  if [ -z "$SSH_UNIT" ] && systemctl list-unit-files 2>/dev/null | grep -q '^ssh\.service'; then SSH_UNIT="ssh"; fi
fi
if [ -n "$SSH_UNIT" ]; then
  systemctl enable --now "$SSH_UNIT" >/dev/null 2>&1 || systemctl start "$SSH_UNIT" >/dev/null 2>&1 || true
  echo "    $SSH_UNIT enabled/running (port 22)"
else
  echo "    WARN: could not find ssh/sshd systemd unit - start your SSH server manually"
fi

echo "==> 5/7 Firewall reminder"
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  echo "    ufw is ACTIVE. Allow SSH only from the PatchPilot host, e.g.:"
  echo "      sudo ufw allow from 10.237.1.15 to any port 22 proto tcp"
elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  echo "    firewalld is ACTIVE. Allow SSH only from the PatchPilot host, e.g.:"
  echo "      sudo firewall-cmd --permanent --add-rich-rule='rule family=ipv4 source address=10.237.1.15 port port=22 protocol=tcp accept' && sudo firewall-cmd --reload"
else
  echo "    no active ufw/firewalld detected - ensure TCP 22 is reachable from the PatchPilot host only"
fi

echo "==> 6/7 Checking PatchPilot $PP_URL and fetching trivy_push.py"
if curl -fsS --max-time 6 "$PP_URL/api/health" >/dev/null 2>&1; then
  echo "    PatchPilot reachable at $PP_URL"
else
  echo "    WARN: $PP_URL/api/health is not reachable from this host - check URL / firewall on the PatchPilot side"
fi
mkdir -p /opt/patchpilot
if curl -fsS --max-time 10 -o /opt/patchpilot/trivy_push.py "$PP_URL/api/scripts/trivy_push.py"; then
  chmod 755 /opt/patchpilot/trivy_push.py
  echo "    push script saved: /opt/patchpilot/trivy_push.py"
else
  echo "    WARN: could not download /api/scripts/trivy_push.py from $PP_URL"
fi
if command -v trivy >/dev/null 2>&1; then
  echo "    trivy detected: $(trivy --version 2>/dev/null | head -n 1)"
else
  echo "    WARN: trivy not found on PATH (install Trivy before pushing scans)"
fi

echo "==> 7/7 Verifying sudo -n for $PATCHPILOT_USER"
SUDO_RESULT="$(su - "$PATCHPILOT_USER" -c 'sudo -n id -un' 2>/dev/null || true)"
if [ "$SUDO_RESULT" = "root" ]; then
  echo "    sudo -n id -un  =>  root   (OK - real SSH patching is ready)"
else
  echo "    WARN: 'sudo -n id -un' returned '${SUDO_RESULT:-<empty>}' for $PATCHPILOT_USER - inspect /etc/sudoers.d/patchpilot"
fi

cat <<EOF

Linux host onboarding complete.
  hostname : $(hostname -s) ($(hostname -I 2>/dev/null | awk '{print $1}' || true))
  user     : $PATCHPILOT_USER (SSH key only, non-interactive sudo for patch commands only)

Next steps:
  1) On the PatchPilot (Windows) host, register this machine as a REAL SSH target (one command):
       cd C:\\Users\\2636676\\Downloads\\patch-management
       .\\scripts\\add_linux_target.ps1 -HostAddress <THIS-HOST-IP> -Hostname "$(hostname -s)"
  2) Push a first Trivy scan (from this host):
       export PATCHPILOT_INGEST_TOKEN='<token from patch-management\\.env>'
       python3 /opt/patchpilot/trivy_push.py --url $PP_URL --hostname "$(hostname -s)" --environment production --criticality high --exposure internal
  3) Schedule it with cron (every 30 minutes):
       crontab -e
       */30 * * * * PATCHPILOT_INGEST_TOKEN='<token>' /usr/bin/python3 /opt/patchpilot/trivy_push.py --url $PP_URL --hostname "$(hostname -s)" --environment production --criticality high --exposure internal >> /var/log/patchpilot-trivy.log 2>&1
EOF
