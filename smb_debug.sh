#!/bin/bash
# Usage: ./smb_debug.sh -u <usernames_file> [-h host] [-p password] [-s share]
set -u

HOST="172.18.14.9"
PASS="cnyrocks"
SHARE="files"
USERFILE=""

while getopts "u:h:p:s:" opt; do
  case $opt in
    u) USERFILE="$OPTARG" ;;
    h) HOST="$OPTARG" ;;
    p) PASS="$OPTARG" ;;
    s) SHARE="$OPTARG" ;;
    *) echo "Usage: $0 -u <usernames_file> [-h host] [-p password] [-s share]" >&2; exit 1 ;;
  esac
done

if [[ -z "$USERFILE" || ! -f "$USERFILE" ]]; then
  echo "Usage: $0 -u <usernames_file> [-h host] [-p password] [-s share]" >&2
  exit 1
fi

mapfile -t USERS < <(grep -v '^\s*$' "$USERFILE")
TESTFILE="/tmp/smb_debug_$$.txt"

echo "smb-debug $(date)" > "$TESTFILE"

# --- colors & tracking ---
RED='\033[0;31m'
GRN='\033[0;32m'
YEL='\033[1;33m'
CYN='\033[0;36m'
BLD='\033[1m'
RST='\033[0m'

declare -a SUMMARY=()

pass() { echo -e "  ${GRN}[PASS]${RST} $*"; }
fail() { echo -e "  ${RED}[FAIL]${RST} $*"; SUMMARY+=("${RED}[FAIL]${RST} $*"); }
warn() { echo -e "  ${YEL}[WARN]${RST} $*"; SUMMARY+=("${YEL}[WARN]${RST} $*"); }
info() { echo -e "  ${CYN}[INFO]${RST} $*"; }

section() {
  printf '\n%b══════ %s ══════%b\n' "$BLD" "$1" "$RST"
}

run() {
  echo -e "  ${CYN}\$${RST} $*"
  eval "$@" 2>&1 | sed 's/^/    /'
}

# ============================================================
section "BASIC INFO"
run "hostname"
run "hostname -I 2>/dev/null || ip -4 addr"
run "date"

# ============================================================
section "SERVICE STATUS"
for svc in smb nmb; do
  if systemctl is-active "$svc" &>/dev/null; then
    pass "$svc is running"
  else
    fail "$svc is NOT running"
  fi
  run "systemctl status $svc --no-pager -l 2>/dev/null || true"
done

# ============================================================
section "LISTENING PORTS"
run "ss -tulpn | egrep ':(22|445|139|137|138)\\b' || true"

# ============================================================
section "FIREWALL CHECK"
run "nft list ruleset 2>/dev/null | egrep 'hook input|hook output|445|139|137|138|22|172\\.18\\.' || true"

# ============================================================
section "TABLES.SH CHECK"
if [ -f ./tables.sh ]; then
  run "grep -n 'SCORING_ENGINES\\|ip saddr !=\\|INBOUND_TCP\\|INBOUND_UDP\\|OUTBOUND_UDP\\|OUTBOUND_TCP' ./tables.sh || true"
else
  warn "tables.sh not found in current directory"
fi

# ============================================================
section "SAMBA CONFIG WARNINGS"
run "testparm -s 2>&1 | tee /tmp/testparm.$$"

# ============================================================
section "KEY SAMBA LINES"
run "grep -RIn 'map to guest\\|guest ok\\|valid users\\|force group\\|force user\\|path *=\\|interfaces\\|bind interfaces only\\|hosts allow\\|hosts deny\\|include *=\\|read only *=\\|browseable *=\\|create mask\\|directory mask' /etc/samba /etc/samba.d 2>/dev/null || true"

# ============================================================
section "FILES SHARE FROM TESTPARM"
run "awk '/^\\[files\\]/{flag=1;print;next}/^\\[.*\\]/{if(flag)exit}flag{print}' /tmp/testparm.$$"

# ============================================================
section "SCORING USERS"
for u in "${USERS[@]}"; do
  echo -e "\n  ${BLD}--- $u ---${RST}"
  if getent passwd "$u" &>/dev/null; then
    pass "passwd entry exists"
    info "$(getent passwd "$u")"
  else
    fail "$u: MISSING passwd entry"
  fi
  if id "$u" &>/dev/null; then
    info "$(id "$u")"
  else
    fail "$u: id lookup failed"
  fi
  if pdbedit -L 2>/dev/null | grep -qE "^$u:"; then
    pass "$u in samba database"
  else
    fail "$u: MISSING from samba database"
  fi
done

# ============================================================
section "GROUP / PATH PERMS"
run "getent group smbscore || true"
run "ls -ld /mnt/files"
run "ls -ldZ /mnt/files 2>/dev/null || true"
run "find /mnt/files -maxdepth 1 -type f | head -10 | xargs -r ls -lZ 2>/dev/null || true"

# ============================================================
section "DIRECT FS WRITE TESTS"
for u in "${USERS[@]}"; do
  if su -s /bin/bash -c "touch /mnt/files/.fs_test_${u}_$$ && rm -f /mnt/files/.fs_test_${u}_$$" "$u" 2>/dev/null; then
    pass "$u: filesystem write"
  else
    fail "$u: filesystem write"
  fi
done

# ============================================================
section "LOCALHOST SMB TESTS"
for u in "${USERS[@]}"; do
  echo -e "\n  ${BLD}--- $u ---${RST}"
  echo -e "  ${CYN}\$ smbclient -L //localhost${RST}"
  output=$(timeout 10 smbclient -L "//localhost" -U "${u}%${PASS}" 2>&1)
  if [[ $? -eq 0 ]]; then
    pass "$u: list shares (localhost)"
  else
    fail "$u: list shares (localhost)"
  fi
  echo "$output" | sed 's/^/    /'

  echo -e "  ${CYN}\$ smbclient //localhost/${SHARE} -c ls${RST}"
  output=$(timeout 10 smbclient "//localhost/${SHARE}" -U "${u}%${PASS}" -c "ls" 2>&1)
  if [[ $? -eq 0 ]]; then
    pass "$u: ls ${SHARE} (localhost)"
  else
    fail "$u: ls ${SHARE} (localhost)"
  fi
  echo "$output" | sed 's/^/    /'
done

# ============================================================
section "HOST SMB TESTS"
for u in "${USERS[@]}"; do
  echo -e "\n  ${BLD}--- $u ---${RST}"
  echo -e "  ${CYN}\$ smbclient -L //${HOST}${RST}"
  output=$(timeout 10 smbclient -L "//${HOST}" -U "${u}%${PASS}" 2>&1)
  if [[ $? -eq 0 ]]; then
    pass "$u: list shares (${HOST})"
  else
    fail "$u: list shares (${HOST})"
  fi
  echo "$output" | sed 's/^/    /'

  echo -e "  ${CYN}\$ smbclient //${HOST}/${SHARE} -c ls${RST}"
  output=$(timeout 10 smbclient "//${HOST}/${SHARE}" -U "${u}%${PASS}" -c "ls" 2>&1)
  if [[ $? -eq 0 ]]; then
    pass "$u: ls ${SHARE} (${HOST})"
  else
    fail "$u: ls ${SHARE} (${HOST})"
  fi
  echo "$output" | sed 's/^/    /'
done

# ============================================================
section "WRITE TESTS"
for u in "${USERS[@]}"; do
  echo -e "\n  ${BLD}--- $u ---${RST}"
  output=$(timeout 10 smbclient "//${HOST}/${SHARE}" -U "${u}%${PASS}" -c "put ${TESTFILE} zz_${u}_$$.txt; ls zz_${u}_$$.txt; del zz_${u}_$$.txt" 2>&1)
  if echo "$output" | grep -q "zz_${u}_$$"; then
    pass "$u: SMB write/read/delete"
  else
    fail "$u: SMB write/read/delete"
  fi
  echo "$output" | sed 's/^/    /'
done

# ============================================================
section "RECENT LOGS"
run "journalctl -u smb -u nmb -n 80 --no-pager 2>/dev/null || true"

# ============================================================
section "SUMMARY"
if [[ ${#SUMMARY[@]} -eq 0 ]]; then
  echo -e "  ${GRN}All checks passed.${RST}"
else
  echo -e "  ${RED}${#SUMMARY[@]} issue(s) found:${RST}"
  for s in "${SUMMARY[@]}"; do
    echo -e "  $s"
  done
fi

echo
echo "Host tested: ${HOST}"
echo "Password used from SMB_PASS or default cnyrocks"
rm -f "$TESTFILE" /tmp/testparm.$$
