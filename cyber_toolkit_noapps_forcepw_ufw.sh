#!/bin/bash
# ========================================================
# CYBER TOOLKIT - No Apps Mode (Force PW + UFW + IPv6 Disabled)
# ========================================================
set -euo pipefail

LOG_FILE="cyber_toolkit.log"
USERS_FILE="users_list.txt"

SUDO_GROUP="sudo"
MIN_UID=1000
PASSWORD="Minecraft#18!"
SSH_PORT="22"

timestamp() { date '+%Y-%m-%d %H:%M:%S'; }
log() { echo "[$(timestamp)] $*" >> "$LOG_FILE"; }
say() { echo "$*"; }

require_root() {
  if [[ $EUID -ne 0 ]]; then
    echo "Run as root: sudo $0"
    exit 1
  fi
}

count_lines() {
  local f="$1"
  [[ -f "$f" ]] || { echo 0; return; }
  awk 'NF{c++} END{print c+0}' "$f"
}

gen_users_file() {
  : > "$USERS_FILE"
  local sudo_members
  sudo_members="$(getent group "$SUDO_GROUP" 2>/dev/null | awk -F: '{print $4}' | tr ',' ' ' | tr -s ' ')"
  while IFS=: read -r name _ uid _ _ _ _; do
    [[ -z "$name" ]] && continue
    if (( uid >= MIN_UID )); then
      if grep -qw "$name" <<<"$sudo_members"; then
        printf "(admin) %s\n" "$name" >> "$USERS_FILE"
      else
        printf "%s\n" "$name" >> "$USERS_FILE"
      fi
    fi
  done < <(getent passwd)
  local n; n=$(count_lines "$USERS_FILE")
  say "✓ Generated $USERS_FILE ($n users)"
  log "Generated $USERS_FILE ($n users)"
}

parse_users_file() {
  DESIRED_USERS=()
  DESIRED_ADMINS=()
  while IFS= read -r raw; do
    line="$(printf "%s" "$raw" | tr -d '\r' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    [[ -z "$line" ]] && continue
    [[ "$line" =~ ^# ]] && continue
    if [[ "$line" =~ ^\(\s*admin\s*\)[[:space:]]+(.+)$ ]]; then
      user="${BASH_REMATCH[1]}"
      DESIRED_USERS+=("$user")
      DESIRED_ADMINS+=("$user")
    else
      DESIRED_USERS+=("$line")
    fi
  done < "$USERS_FILE"
}

pam_and_core_hardening() {
  if grep -qE 'pam_unix\.so' /etc/pam.d/common-password 2>/dev/null; then
    if ! grep -q 'minlen=' /etc/pam.d/common-password; then
      sed -i '/pam_unix\.so/s/$/ minlen=10/' /etc/pam.d/common-password
    else
      sed -i 's/\(pam_unix\.so.*\)minlen=[0-9]\+/\1minlen=10/' /etc/pam.d/common-password
    fi
  fi
  if [[ -f /etc/pam.d/common-auth ]] && grep -q 'nullok' /etc/pam.d/common-auth 2>/dev/null; then
    sed -i 's/\<nullok\>//g' /etc/pam.d/common-auth
  fi

  chmod 640 /etc/shadow 2>/dev/null || true
  [[ -f /boot/grub/grub.cfg ]] && chmod 600 /boot/grub/grub.cfg 2>/dev/null || true

  if [[ -f /etc/ssh/sshd_config ]]; then
    if grep -qE '^\s*PermitRootLogin' /etc/ssh/sshd_config; then
      sed -i 's/^\s*PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config
    else
      echo "PermitRootLogin no" >> /etc/ssh/sshd_config
    fi
    systemctl restart ssh >/dev/null 2>&1 || systemctl restart sshd >/dev/null 2>&1 || true
  fi

  find /home -type f -name "*.mp3" -delete 2>/dev/null || true

  say "✓ Core hardening applied"
  log "Core hardening applied"
}

sysctl_hardening() {
  {
    echo "net.ipv4.tcp_syncookies=1"
    echo "net.ipv4.conf.all.accept_source_route=0"
    echo "net.ipv4.conf.default.accept_source_route=0"
    echo "net.ipv4.icmp_echo_ignore_broadcasts=1"
    echo "net.ipv4.icmp_ignore_bogus_error_responses=1"
    echo "net.ipv4.conf.all.rp_filter=1"
    echo "net.ipv4.conf.default.rp_filter=1"
    echo "net.ipv4.conf.all.accept_redirects=0"
    echo "net.ipv4.conf.default.accept_redirects=0"
    echo "net.ipv4.conf.all.send_redirects=0"
    echo "net.ipv4.conf.default.send_redirects=0"
  } >/etc/sysctl.d/99-cybertoolkit-ipv4.conf

  {
    echo "net.ipv6.conf.all.disable_ipv6=1"
    echo "net.ipv6.conf.default.disable_ipv6=1"
    echo "net.ipv6.conf.lo.disable_ipv6=1"
  } >/etc/sysctl.d/99-cybertoolkit-ipv6.conf

  sysctl --system >/dev/null 2>&1 || true
  say "✓ Sysctl network hardening (IPv4) + IPv6 disabled"
  log "Sysctl applied"
}

ufw_hardening() {
  if ! command -v ufw >/dev/null 2>&1; then
    say "ufw not found; skipping firewall"
    log "ufw missing"
    return 0
  fi

  if [[ -f /etc/default/ufw ]]; then
    sed -i 's/^IPV6=.*/IPV6=no/' /etc/default/ufw
  else
    echo "IPV6=no" > /etc/default/ufw
  fi

  ufw --force reset >/dev/null 2>&1 || true
  ufw default deny incoming >/dev/null 2>&1 || true
  ufw default allow outgoing >/dev/null 2>&1 || true
  ufw allow in on lo >/dev/null 2>&1 || true
  ufw allow out on lo >/dev/null 2>&1 || true
  ufw allow "${SSH_PORT}/tcp" >/dev/null 2>&1 || true
  ufw --force enable >/dev/null 2>&1 || true

  say "✓ UFW enabled (IPv6 disabled, deny in / allow out, SSH ${SSH_PORT}/tcp allowed)"
  log "UFW configured"
}

sync_users() {
  parse_users_file
  say "• Syncing users..."
  mapfile -t current_users < <(getent passwd | awk -F: -v MIN="$MIN_UID" '$3>=MIN{print $1}' | sort -u)
  declare -A want; for u in "${DESIRED_USERS[@]:-}"; do want["$u"]=1; done
  declare -A want_admin; for u in "${DESIRED_ADMINS[@]:-}"; do want_admin["$u"]=1; done

  for u in "${current_users[@]:-}"; do
    [[ "$u" == "root" ]] && continue
    [[ "$u" == "${SUDO_USER:-}" || "$u" == "${USER:-}" ]] && continue
    if [[ -z "${want[$u]:-}" ]]; then
      deluser --remove-home "$u" >/dev/null 2>&1 && log "Removed user $u" || true
    fi
  done

  for u in "${DESIRED_USERS[@]:-}"; do
    id "$u" >/dev/null 2>&1 || continue
    if [[ -n "${want_admin[$u]:-}" ]]; then
      gpasswd -a "$u" "$SUDO_GROUP" >/dev/null 2>&1 && log "Granted sudo $u" || true
    else
      if id -nG "$u" 2>/dev/null | grep -qw "$SUDO_GROUP"; then
        gpasswd -d "$u" "$SUDO_GROUP" >/dev/null 2>&1 && log "Revoked sudo $u" || true
      fi
    fi
  done
  say "✓ Users synced"
}

reset_all_passwords() {
  local count=0
  while IFS=: read -r name _ uid _ _ _ _; do
    [[ -z "$name" ]] && continue
    if (( uid >= MIN_UID )); then
      if [[ "$name" == "root" ]] || [[ "$name" == "${SUDO_USER:-}" ]] || [[ "$name" == "${USER:-}" ]]; then
        continue
      fi
      echo "${name}:${PASSWORD}" | chpasswd && ((count++)) || true
      chage -d 0 "$name" >/dev/null 2>&1 || true
    fi
  done < <(getent passwd)
  say "✓ Reset passwords for $count users; forced change on next login"
  log "Passwords reset for $count users"
}

main() {
  require_root
  touch "$LOG_FILE"

  if [[ ! -f "$USERS_FILE" ]]; then
    gen_users_file
    say "Edit $USERS_FILE, then rerun."
    log "First-run user list generated"
    exit 0
  else
    local n; n=$(count_lines "$USERS_FILE")
    say "✓ Loaded $USERS_FILE ($n users)"
  fi

  pam_and_core_hardening
  sysctl_hardening
  ufw_hardening
  sync_users

  read -r -p "Proceed to set all non-system users' password to '${PASSWORD}' and force change on next login? [y/N] " confirm || true
  if [[ "${confirm:-}" =~ ^[Yy]$ ]]; then
    reset_all_passwords
  else
    say "Password reset skipped"
    log "Password reset skipped"
  fi

  say "✓ Done"
  log "Run complete"
}

main "$@"
