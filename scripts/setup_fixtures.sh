#!/usr/bin/env bash
# Recreate throwaway fixtures for manual/systemd-run load tests.
set -eu
D=/tmp/ebpftest
BIN="$(pwd)/bin/ebpfblock"
rm -rf "$D"; mkdir -p "$D"
echo "original content" > "$D/target.txt"; chmod 644 "$D/target.txt"
HASH="$("$BIN" hash-password --password testpass123)"
cat > "$D/ebpfblock.ini" <<EOF
[main]
password_hash = $HASH
socket_path = $D/sock
service_path =
self_protect_binary = false

[paths]
path = $D/target.txt
EOF
echo "fixtures ready at $D"
