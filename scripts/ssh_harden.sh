#!/usr/bin/env bash
# Osy Infra: disable SSH password login, keep key-only auth.
# Refuses to run if the current user has no authorized key (would lock you out).
# Environment: OSY_ACTION = apply (default) | rollback
set -euo pipefail

DROPIN_DIR=/etc/ssh/sshd_config.d
DROPIN="$DROPIN_DIR/00-osy-hardening.conf"
MAIN=/etc/ssh/sshd_config
BACKUP=/etc/ssh/sshd_config.osy-backup

log() { printf '[setup] %s\n' "$*"; }
die() { printf '[setup] ERROR: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "must run as root"
SSHD=$(command -v sshd || echo /usr/sbin/sshd)
[ -x "$SSHD" ] || die "sshd binary not found"

reload_ssh() {
  systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null \
    || systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null \
    || die "cannot reload the ssh service"
}

effective() { "$SSHD" -T 2>/dev/null | awk -v k="$1" '$1 == k {print $2; exit}'; }

if [ "${OSY_ACTION:-apply}" = rollback ]; then
  rm -f "$DROPIN"
  [ -f "$BACKUP" ] && cp -a "$BACKUP" "$MAIN"
  "$SSHD" -t && reload_ssh
  log "rolled back"; exit 0
fi

# --- safety: never lock the operator out ---
HOME_DIR=$(getent passwd "$(id -un)" | cut -d: -f6)
KEYS="$HOME_DIR/.ssh/authorized_keys"
if ! grep -qE '^(ssh-|ecdsa-|sk-)' "$KEYS" 2>/dev/null; then
  die "no public key found in $KEYS - refusing to disable password login"
fi

[ -f "$BACKUP" ] || cp -a "$MAIN" "$BACKUP"
mkdir -p "$DROPIN_DIR"
cat >"$DROPIN" <<EOC
# Managed by osy-infra
PasswordAuthentication no
KbdInteractiveAuthentication no
ChallengeResponseAuthentication no
PubkeyAuthentication yes
PermitEmptyPasswords no
PermitRootLogin prohibit-password
EOC

# Old OpenSSH (no Include) or an earlier directive in the main file wins over the drop-in: patch it too.
if [ "$(effective passwordauthentication)" != no ]; then
  log "drop-in was not enough, patching $MAIN"
  for k in PasswordAuthentication KbdInteractiveAuthentication ChallengeResponseAuthentication; do
    sed -i -E "s/^[[:space:]]*#?[[:space:]]*$k[[:space:]].*/$k no/" "$MAIN"
    grep -qE "^$k no" "$MAIN" || printf '%s no\n' "$k" >>"$MAIN"
  done
fi

"$SSHD" -t || { rm -f "$DROPIN"; cp -a "$BACKUP" "$MAIN"; die "sshd rejected the new config, reverted"; }
reload_ssh

pa=$(effective passwordauthentication); ka=$(effective kbdinteractiveauthentication || true)
[ "$pa" = no ] || die "PasswordAuthentication is still '$pa' (check cloud-init / Match blocks)"
log "PasswordAuthentication=$pa KbdInteractiveAuthentication=${ka:-n/a} PermitRootLogin=$(effective permitrootlogin)"
log "done: key-only login is enforced"
