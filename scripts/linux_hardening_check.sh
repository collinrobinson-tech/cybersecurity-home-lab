#!/usr/bin/env bash
# Read-only Linux hardening checks for the home lab.
# This script reports current state. It does not change the system.
set -euo pipefail

REPORT_ONLY=0
if [[ "${1:-}" == "--report-only" ]]; then
  REPORT_ONLY=1
elif [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  cat <<'EOF'
Usage: linux_hardening_check.sh [--report-only]

Prints a read-only snapshot of SSH, UFW, fail2ban, updates, and sudo settings.
--report-only always exits 0 so the script can run in CI on a non-lab host.
EOF
  exit 0
elif [[ $# -gt 0 ]]; then
  echo "Unknown argument: $1" >&2
  exit 2
fi

pass_count=0
fail_count=0
info_count=0

note() {
  local status="$1"
  local message="$2"
  printf '[%s] %s\n' "$status" "$message"
  case "$status" in
    PASS) pass_count=$((pass_count + 1)) ;;
    FAIL) fail_count=$((fail_count + 1)) ;;
    INFO) info_count=$((info_count + 1)) ;;
  esac
}

have_cmd() {
  command -v "$1" >/dev/null 2>&1
}

sshd_value() {
  local key="$1"
  if have_cmd sshd; then
    sshd -T 2>/dev/null | awk -v k="$key" 'tolower($1) == tolower(k) { print $2; exit }'
  elif [[ -f /etc/ssh/sshd_config ]]; then
    awk -v k="$key" 'BEGIN { IGNORECASE=1 } $1 == k { print $2; exit }' /etc/ssh/sshd_config
  fi
}

echo "Linux hardening check (read-only)"
echo "Host: $(hostname 2>/dev/null || echo unknown)"
echo

if have_cmd sshd || [[ -f /etc/ssh/sshd_config ]]; then
  permit_root="$(sshd_value permitrootlogin || true)"
  password_auth="$(sshd_value passwordauthentication || true)"
  pubkey_auth="$(sshd_value pubkeyauthentication || true)"

  if [[ "${permit_root,,}" == "no" ]]; then
    note PASS "SSH PermitRootLogin is no"
  else
    note FAIL "SSH PermitRootLogin is '${permit_root:-unset}' (lab baseline: no)"
  fi

  if [[ "${pubkey_auth,,}" == "yes" ]]; then
    note PASS "SSH PubkeyAuthentication is yes"
  else
    note FAIL "SSH PubkeyAuthentication is '${pubkey_auth:-unset}' (lab baseline: yes)"
  fi

  if [[ "${password_auth,,}" == "no" ]]; then
    note PASS "SSH PasswordAuthentication is no"
  else
    note INFO "SSH PasswordAuthentication is '${password_auth:-unset}' (disable after key login works)"
  fi
else
  note INFO "OpenSSH server does not appear to be installed"
fi

if have_cmd ufw; then
  ufw_status="$(ufw status 2>/dev/null | head -n 1 || true)"
  if grep -qi "Status: active" <<<"$ufw_status"; then
    note PASS "UFW is active"
  else
    note FAIL "UFW is not active"
  fi
else
  note FAIL "UFW is not installed"
fi

if have_cmd fail2ban-client; then
  if fail2ban-client status sshd >/dev/null 2>&1; then
    note PASS "fail2ban sshd jail is present"
  else
    note FAIL "fail2ban is installed but the sshd jail is not active"
  fi
else
  note FAIL "fail2ban is not installed"
fi

if [[ -f /var/lib/apt/periodic/update-success-stamp ]]; then
  note INFO "Last apt success stamp: $(stat -c %y /var/lib/apt/periodic/update-success-stamp 2>/dev/null || echo unknown)"
else
  note INFO "No apt update-success stamp found"
fi

if have_cmd unattended-upgrade || dpkg -s unattended-upgrades >/dev/null 2>&1; then
  note PASS "unattended-upgrades package is installed"
else
  note FAIL "unattended-upgrades is not installed"
fi

if getent group sudo >/dev/null 2>&1; then
  note INFO "sudo group members: $(getent group sudo | cut -d: -f4)"
else
  note INFO "No sudo group found"
fi

if [[ -f /etc/sudoers ]]; then
  if grep -R --quiet "NOPASSWD" /etc/sudoers /etc/sudoers.d 2>/dev/null; then
    note INFO "A NOPASSWD sudo rule is present; confirm it is intentional"
  else
    note PASS "No NOPASSWD sudo rule found in /etc/sudoers or /etc/sudoers.d"
  fi
fi

echo
echo "Summary: ${pass_count} pass, ${fail_count} fail, ${info_count} info"
echo "Fill in labs/03-linux-hardening findings with your own output. This script does not record results."

if [[ "$REPORT_ONLY" -eq 1 ]]; then
  exit 0
fi

if [[ "$fail_count" -gt 0 ]]; then
  exit 1
fi
exit 0
