#!/usr/bin/env bash
# Usage: ./setup_ssh.sh <usernames_file> <template_authorized_keys>

if [[ $# -ne 2 ]]; then
  echo "Usage: $0 <file_of_usernames> <template_authorized_keys>" >&2
  exit 1
fi

if [[ ! -f "$1" ]]; then
  echo "Error: usernames file '$1' not found" >&2
  exit 1
fi

if [[ ! -f "$2" ]]; then
  echo "Error: template authorized_keys '$2' not found" >&2
  exit 1
fi

mapfile -t users < <(grep -v '^\s*$' "$1")
template="$2"
homes=()

for u in "${users[@]}"; do
  home=$(getent passwd "$u" | cut -d: -f6)
  if [[ -z "$home" ]]; then
    echo "Warning: user '$u' not found in passwd, skipping" >&2
    continue
  fi
  mkdir -p "$home/.ssh"
  cp "$template" "$home/.ssh/authorized_keys"
  chown -R "$u:$u" "$home/.ssh"
  chmod 700 "$home/.ssh"
  chmod 600 "$home/.ssh/authorized_keys"
  chown "$u:$u" "$home"
  chmod 755 "$home"
  homes+=("$home")
  echo "Configured SSH for $u ($home)"
done

if [[ ${#homes[@]} -gt 0 ]]; then
  restorecon -Rv "${homes[@]}" 2>/dev/null || true
  sshd -t && systemctl reload sshd
fi
