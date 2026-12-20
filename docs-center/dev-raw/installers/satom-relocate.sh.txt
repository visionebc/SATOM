#!/bin/bash
# satom-relocate.sh - move an EXISTING SATOM installation off the root filesystem (SI-0028).
# Same layout as the installer's storage locations (docs/INSTALL.md section 3.1):
#   code               /opt/satom              -> /appl/satom
#   data               /opt/satom/data         -> /data/satom/data
#   PostgreSQL         ~postgres               -> /data/satom/postgresql
#   metrics            /var/lib/satom-metrics  -> /data/satom/metrics
#   other state        /var/lib/satom*         -> /data/satom/var-lib/<name>
#   logs               /var/log/satom          -> /userlogs/satom
# Bind mounts keep every original path, so nothing inside SATOM changes.
#
#   satom-relocate.sh             plan, confirm, stop, copy, verify, switch, start
#   satom-relocate.sh --cleanup   once SATOM is healthy: delete the old copies (frees /)
#   satom-relocate.sh --rollback  undo (only before --cleanup)
#   options: --appl DIR  --data DIR  --logs DIR  --yes
# Save it outside / if / is full (e.g. /data/satom-relocate.sh). HA: one node at a time.
set -euo pipefail
APPL=/appl/satom; DATA=/data/satom; LOGS=/userlogs/satom; YES=0; MODE=move
while [ $# -gt 0 ]; do
  case "$1" in
    --appl) APPL=${2%/}; shift 2 ;;
    --data) DATA=${2%/}; shift 2 ;;
    --logs) LOGS=${2%/}; shift 2 ;;
    --yes) YES=1; shift ;;
    --cleanup) MODE=cleanup; shift ;;
    --rollback) MODE=rollback; shift ;;
    -h|--help) sed -n '2,16p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
TAG="# satom-relocate"
BAK=/etc/fstab.satom-relocate.bak
say() { echo "==> $*"; }
die() { echo "ERROR: $*" >&2; exit 1; }
confirm() { [ "$YES" = 1 ] && return 0; read -rp "$1 Type YES: " a; [ "$a" = YES ] || die "aborted"; }
tagged() { awk -v t="$TAG" 'index($0, t" ") == 1 {print $3, $4}' /etc/fstab; }
healthz() { curl -sk -o /dev/null -w '%{http_code}' --max-time 5 https://127.0.0.1/healthz || true; }
units() { systemctl list-unit-files 'satom*' --state=enabled --no-legend | awk '{print $1}'; }
start_all() {
  systemctl start postgresql || true
  local u; u=$(units)
  if [ -n "$u" ]; then systemctl start $u || true; fi
  satom execute restart-all || true
}
unmount_all() { tagged | tac | while read -r orig mp; do umount "$orig" 2>/dev/null && say "unmounted $orig" || true; done; }
drop_fstab_lines() {
  awk -v t="$TAG" 'index($0, t" ") == 1 {skip = 1; next} skip {skip = 0; next} {print}' /etc/fstab > /etc/fstab.new \
    || die "could not rewrite /etc/fstab: restore it with: cp $BAK /etc/fstab"
  mv /etc/fstab.new /etc/fstab
  systemctl daemon-reload
}

# ---------------- rollback
if [ "$MODE" = rollback ]; then
  [ -n "$(tagged)" ] || die "nothing to roll back: no '$TAG' lines in /etc/fstab"
  [ ! -e "$DATA/.relocate-cleaned" ] || die "the old copies were already deleted (--cleanup): rollback is not possible"
  confirm "Stop SATOM and go back to the old copies on the original disks?"
  systemctl stop 'satom*' || true
  systemctl stop postgresql || true
  unmount_all
  drop_fstab_lines
  start_all
  say "rolled back. The copies under $APPL, $DATA and $LOGS were left in place."
  exit 0
fi

# ---------------- cleanup
if [ "$MODE" = cleanup ]; then
  [ -n "$(tagged)" ] || die "no relocation found in /etc/fstab"
  while read -r orig mp; do
    mountpoint -q "$orig" || die "$orig is not mounted from its new place: refusing to delete anything"
  done < <(tagged)
  code=$(healthz)
  [ "$code" = 200 ] || die "SATOM is not healthy (healthz $code). Fix it or --rollback before deleting the old copies"
  confirm "Delete the OLD copies hidden under the mounts?"
  view=/run/satom-relocate-view; mkdir -p "$view"
  while read -r orig mp; do
    mount --bind "$mp" "$view"
    old="$view${orig#"${mp%/}"}"
    if [ -d "$old" ] && [ "$(stat -c %d:%i "$old")" != "$(stat -c %d:%i "$orig")" ]; then
      size=$(du -sh "$old" | cut -f1)
      find "$old" -mindepth 1 -delete
      say "freed $size (old $orig)"
    else
      say "skipped $orig (old copy not found)"
    fi
    umount "$view"
  done < <(tagged | tac)
  touch "$DATA/.relocate-cleaned"
  df -h /
  if findmnt -n -o FSTYPE / | grep -q btrfs && command -v snapper >/dev/null; then
    say "/ is btrfs: snapshots may still hold the deleted files. Check 'snapper list' and remove old ones with 'snapper delete <from>-<to>'"
  fi
  exit 0
fi

# ---------------- move
if mountpoint -q /opt/satom; then die "/opt/satom is already a mount point (already relocated?)"; fi
[ -z "$(tagged)" ] || die "/etc/fstab already has '$TAG' lines: use --rollback or --cleanup"
[ -d /opt/satom/data ] || die "/opt/satom/data not found"
PGHOME=$(getent passwd postgres | cut -d: -f6)
{ [ -n "$PGHOME" ] && [ -d "$PGHOME" ]; } || die "PostgreSQL home directory not found"
ORIG=(/opt/satom /opt/satom/data "$PGHOME")
TGT=("$APPL" "$DATA/data" "$DATA/postgresql")
for d in /var/lib/satom*; do
  if [ -d "$d" ] && [ ! -L "$d" ]; then
    ORIG+=("$d")
    if [ "$d" = /var/lib/satom-metrics ]; then TGT+=("$DATA/metrics"); else TGT+=("$DATA/var-lib/${d##*/}"); fi
  fi
done
if [ -d /var/log/satom ]; then ORIG+=(/var/log/satom); TGT+=("$LOGS"); fi

MP=(); declare -A NEED=()
for i in "${!ORIG[@]}"; do
  o=${ORIG[$i]}; t=${TGT[$i]}
  mkdir -p "$t"
  sfs=$(df -P "$o" | awk 'NR==2 {print $6}'); tfs=$(df -P "$t" | awk 'NR==2 {print $6}')
  [ "$sfs" != "$tfs" ] || die "$t is on the same filesystem as $o ($sfs): nothing would be freed. Mount the disk first or use --appl/--data/--logs"
  MP[$i]=$(findmnt -n -o TARGET -T "$o")
  if [ "$o" = /opt/satom ]; then
    kb=$(( $(du -skx /opt/satom | cut -f1) - $(du -skx /opt/satom/data | cut -f1) ))
  else
    kb=$(du -skx "$o" | cut -f1)
  fi
  NEED[$tfs]=$(( ${NEED[$tfs]:-0} + kb ))
done
for fs in "${!NEED[@]}"; do
  avail=$(df -Pk "$fs" | awk 'NR==2 {print $4}')
  need=$(( ${NEED[$fs]} * 11 / 10 ))
  [ "$need" -lt "$avail" ] || die "$fs needs $(( need / 1024 )) MB but has $(( avail / 1024 )) MB free"
done
if [ -s /opt/satom/data/ha_nodes.json ]; then say "WARNING: this node has an HA configuration: relocate the other node separately"; fi
echo; say "plan:"
for i in "${!ORIG[@]}"; do printf '    %-30s -> %s\n' "${ORIG[$i]}" "${TGT[$i]}"; done
echo
confirm "SATOM and PostgreSQL will be STOPPED while copying."
cp -p /etc/fstab "$BAK" || die "cannot back up /etc/fstab: free a few MB on / first (journalctl --vacuum-size=100M)"

say "stopping SATOM and PostgreSQL"
systemctl stop 'satom*' || true
systemctl stop postgresql
for _ in $(seq 30); do pgrep -x postgres >/dev/null || break; sleep 1; done
if pgrep -x postgres >/dev/null; then start_all; die "PostgreSQL did not stop"; fi

abort_copy() { start_all; die "$1 (nothing was switched; SATOM restarted on the old layout)"; }
for i in "${!ORIG[@]}"; do
  o=${ORIG[$i]}; t=${TGT[$i]}; ex=()
  if [ "$o" = /opt/satom ]; then ex=(--exclude=/data/); fi
  say "copying $o -> $t"
  rsync -aHAX --numeric-ids ${ex[@]+"${ex[@]}"} "$o/" "$t/" || abort_copy "copy of $o failed"
  left=$(rsync -aHAXn --numeric-ids --itemize-changes ${ex[@]+"${ex[@]}"} "$o/" "$t/") || abort_copy "verify of $o failed"
  [ -z "$left" ] || abort_copy "copy of $o is not identical: $(echo "$left" | head -3)"
done
mkdir -p "$APPL/data"

if command -v getenforce >/dev/null && [ "$(getenforce)" = Enforcing ]; then
  for i in "${!ORIG[@]}"; do
    semanage fcontext -a -e "${ORIG[$i]}" "${TGT[$i]}" 2>/dev/null || true
    restorecon -R "${TGT[$i]}"
  done
fi

say "switching to bind mounts (backup of fstab: $BAK)"
for i in "${!ORIG[@]}"; do
  printf '%s %s %s\n%s %s none bind,x-systemd.requires-mounts-for=%s 0 0\n' \
    "$TAG" "${ORIG[$i]}" "${MP[$i]}" "${TGT[$i]}" "${ORIG[$i]}" "${TGT[$i]}" >> /etc/fstab
done
systemctl daemon-reload
for i in "${!ORIG[@]}"; do
  if ! mount "${ORIG[$i]}"; then
    unmount_all; drop_fstab_lines; start_all
    die "mount of ${ORIG[$i]} failed: switched back to the old layout"
  fi
done

say "starting SATOM"
start_all
code=000
for _ in $(seq 60); do code=$(healthz); [ "$code" = 200 ] && break; sleep 2; done
for o in "${ORIG[@]}"; do findmnt -n -o TARGET,SOURCE "$o"; done
df -h / "$DATA" "$APPL" "$LOGS"
if [ "$code" = 200 ]; then
  say "SATOM is up (healthz 200). The old copies still use space on / (hidden under the mounts)."
  say "When you are happy with it: $0 --cleanup"
else
  say "SATOM is NOT healthy (healthz $code). Data is safe in both places."
  say "Check: satom get system health   -   undo: $0 --rollback"
  exit 1
fi
