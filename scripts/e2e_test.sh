#!/usr/bin/env bash
# End-to-end functional test for ebpfblock. Must be run as root.
# It is self-recovering: on exit it forces the daemon down even if unlock
# was not reached, and clears the bpffs pins.
set -u

D=/tmp/ebpftest
BIN="$(pwd)/bin/ebpfblock"
CFG="$D/ebpfblock.ini"
PIN=/sys/fs/bpf/ebpfblock
DPID=""

pass() { echo "PASS: $1"; }
fail() { echo "FAIL: $1"; }

cleanup() {
  echo "--- cleanup ---"
  if [ -n "$DPID" ] && kill -0 "$DPID" 2>/dev/null; then
    # The lsm/bpf_map program blocks external bpftool map writes while locked,
    # so force the daemon down with a proper password unlock, then kill.
    "$BIN" --config "$CFG" unlock --password testpass123 >/dev/null 2>&1 || true
    sleep 1
    kill -9 "$DPID" 2>/dev/null || true
    sleep 1
  fi
  rm -rf "$PIN" 2>/dev/null || true
  echo "cleanup done"
}
trap cleanup EXIT

echo "=== setup fixtures ==="
rm -rf "$D"; mkdir -p "$D"
echo "original content" > "$D/target.txt"; chmod 644 "$D/target.txt"
HASH="$("$BIN" hash-password --password testpass123)"
cat > "$CFG" <<EOF
[main]
password_hash = $HASH
socket_path = $D/sock
service_path =
self_protect_binary = false

[paths]
path = $D/target.txt
EOF
echo "config written to $CFG"

echo "=== starting daemon ==="
"$BIN" start --config "$CFG" &
DPID=$!
sleep 2

if ! kill -0 "$DPID" 2>/dev/null; then
  fail "daemon did not start"; exit 1
fi
pass "daemon started (pid $DPID)"

echo "=== test 1: write to protected file should fail ==="
if echo "tampered" > "$D/target.txt" 2>/dev/null; then
  fail "write was allowed"
else
  pass "write blocked (EPERM)"
fi
[ "$(cat "$D/target.txt")" = "original content" ] && pass "content unchanged" || fail "content changed"

echo "=== test 2: delete should fail ==="
if rm -f "$D/target.txt" 2>/dev/null; then
  fail "delete allowed"; else pass "delete blocked"; fi

echo "=== test 3: chmod should fail ==="
if chmod 600 "$D/target.txt" 2>/dev/null; then
  fail "chmod allowed"; else pass "chmod blocked"; fi

echo "=== test 4: rename should fail ==="
if mv "$D/target.txt" "$D/renamed.txt" 2>/dev/null; then
  fail "rename allowed"; else pass "rename blocked"; fi

echo "=== test 5: config file protected ==="
if echo "x" >> "$CFG" 2>/dev/null; then
  fail "config write allowed"; else pass "config write blocked"; fi

echo "=== test 6: reading is still allowed ==="
head -1 "$D/target.txt" >/dev/null 2>&1 && pass "read allowed" || fail "read blocked"

echo "=== test 7: SIGTERM to daemon should fail ==="
kill -TERM "$DPID" 2>/dev/null; sleep 1
kill -0 "$DPID" 2>/dev/null && pass "survived SIGTERM" || fail "killed by SIGTERM"

echo "=== test 8: SIGKILL to daemon should fail ==="
kill -KILL "$DPID" 2>/dev/null; sleep 1
kill -0 "$DPID" 2>/dev/null && pass "survived SIGKILL" || fail "killed by SIGKILL"

echo "=== test 9: status via CLI ==="
"$BIN" --config "$CFG" status && pass "status ok" || fail "status failed"

echo "=== test 10: add/remove hot-reload ==="
echo "second" > "$D/second.txt"
"$BIN" --config "$CFG" add "$D/second.txt" && pass "add ok" || fail "add failed"
if echo "y" > "$D/second.txt" 2>/dev/null; then fail "added file writable"; else pass "added file protected"; fi
"$BIN" --config "$CFG" remove "$D/second.txt" && pass "remove ok" || fail "remove failed"
if echo "y" > "$D/second.txt" 2>/dev/null; then pass "removed file writable again"; else fail "removed file still protected"; fi

echo "=== test 11: unlock with WRONG password ==="
if "$BIN" --config "$CFG" unlock --password wrongpw 2>/dev/null; then
  fail "wrong password accepted"; else pass "wrong password refused"; fi
kill -0 "$DPID" 2>/dev/null && pass "daemon still running after wrong pw" || fail "daemon gone after wrong pw"

echo "=== test 12: unlock with CORRECT password ==="
"$BIN" --config "$CFG" unlock --password testpass123 && pass "unlock accepted" || fail "unlock failed"
sleep 1
if kill -0 "$DPID" 2>/dev/null; then fail "daemon still running after unlock"; else pass "daemon exited after unlock"; DPID=""; fi

echo "=== test 13: file writable again after unlock ==="
if echo "now editable" > "$D/target.txt" 2>/dev/null; then pass "write allowed after unlock"; else fail "still blocked after unlock"; fi

echo "=== ALL TESTS DONE ==="
