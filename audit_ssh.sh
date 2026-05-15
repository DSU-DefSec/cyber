#!/usr/bin/env bash
# Usage: ./audit_ssh.sh <usernames_file>

if [[ $# -ne 1 || ! -f "$1" ]]; then
  echo "Usage: $0 <file_of_usernames>" >&2
  exit 1
fi

mapfile -t users < <(grep -v '^\s*$' "$1")

echo '=== passwd entries ==='
for u in "${users[@]}"; do
  getent passwd "$u"
done

echo
echo '=== shells / locks / expiry ==='
for u in "${users[@]}"; do
  echo "--- $u ---"
  passwd -S "$u" 2>/dev/null
  chage -l "$u" 2>/dev/null | sed 's/^/  /'
done

echo
echo '=== ownership / perms ==='
for u in "${users[@]}"; do
  echo "--- $u ---"
  home=$(getent passwd "$u" | cut -d: -f6)
  ls -ld "$home" "$home/.ssh" "$home/.ssh/authorized_keys" 2>/dev/null
done

echo
echo '=== key file hashes ==='
for u in "${users[@]}"; do
  home=$(getent passwd "$u" | cut -d: -f6)
  echo -n "$u "
  sha1sum "$home/.ssh/authorized_keys" 2>/dev/null || echo MISSING
done

echo
echo '=== sshd clues ==='
pattern=$(IFS='|'; echo "${users[*]}")
journalctl -u sshd -n 100 --no-pager | grep -E "${pattern}|Authentication refused|bad ownership|not allowed|invalid user|Failed"
