#!/usr/bin/env bash
# Filesystem coverage test for ebpfblock using loopback block devices.
#
# It builds two throwaway filesystems on loop devices and verifies that
# protection works correctly on each:
#
#   * ext4   - a real block device (major 7). Exercises the new_encode_dev()
#              path: inode->i_sb->s_dev is the raw kernel dev_t while stat(2)
#              reports the encoded form the daemon stores in the map.
#   * btrfs  - reports a per-subvolume anonymous device (btrfs_root->anon_dev)
#              from ->getattr, NOT inode->i_sb->s_dev. Two fresh subvolumes
#              reuse the same inode numbers, so protecting a file in one
#              subvolume must NOT accidentally block the same-inode file in the
#              other subvolume. That collision case is the real regression test
#              for the btrfs device-resolution fix.
#
# Must be run as root. Self-recovering: on exit it force-disables protection,
# unmounts everything and detaches the loop devices even if a test aborts.
set -u

BIN="$(pwd)/bin/ebpfblock"
WORK="$(mktemp -d /tmp/ebpfblock-fstest.XXXXXX)"
CFG="$WORK/ebpfblock.ini"
PIN=/sys/fs/bpf/ebpfblock
PASS_WORD=fstestpass123

EXT4_IMG="$WORK/ext4.img"
BTRFS_IMG="$WORK/btrfs.img"
EXT4_MNT="$WORK/ext4"
BTRFS_MNT="$WORK/btrfs"

DPID=""
FAILURES=0

pass() { echo "PASS: $1"; }
fail() { echo "FAIL: $1"; FAILURES=$((FAILURES + 1)); }

# expect_blocked "<description>" <command...>  -> command MUST fail (EPERM)
expect_blocked() {
	local desc=$1; shift
	if "$@" >/dev/null 2>&1; then
		fail "$desc (was allowed, expected block)"
	else
		pass "$desc (blocked)"
	fi
}

# expect_allowed "<description>" <command...>  -> command MUST succeed
expect_allowed() {
	local desc=$1; shift
	if "$@" >/dev/null 2>&1; then
		pass "$desc (allowed)"
	else
		fail "$desc (was blocked, expected allow)"
	fi
}

cleanup() {
	echo "--- cleanup ---"
	# Force protection off so the daemon can be killed. The lsm/bpf_map program
	# blocks external bpftool map writes while locked, so the only way down is a
	# proper password unlock (or a reboot).
	if [ -n "$DPID" ] && kill -0 "$DPID" 2>/dev/null; then
		"$BIN" --config "$CFG" unlock --password "$PASS_WORD" >/dev/null 2>&1 || true
		sleep 1
		kill -9 "$DPID" 2>/dev/null || true
		sleep 1
	fi
	rm -rf "$PIN" 2>/dev/null || true
	umount "$BTRFS_MNT" 2>/dev/null || true
	umount "$EXT4_MNT" 2>/dev/null || true
	# Detach any loop devices still backing our images.
	for img in "$EXT4_IMG" "$BTRFS_IMG"; do
		for dev in $(losetup -j "$img" 2>/dev/null | cut -d: -f1); do
			losetup -d "$dev" 2>/dev/null || true
		done
	done
	rm -rf "$WORK" 2>/dev/null || true
	echo "cleanup done"
}
trap cleanup EXIT

# --- preconditions -----------------------------------------------------------

if [ "$(id -u)" -ne 0 ]; then
	echo "error: must run as root"; exit 1
fi
if [ ! -x "$BIN" ]; then
	echo "error: $BIN not found; run 'make build' first"; exit 1
fi
for tool in mkfs.ext4 mkfs.btrfs losetup bpftool; do
	command -v "$tool" >/dev/null 2>&1 || { echo "error: missing required tool: $tool"; exit 1; }
done

# --- build the loopback filesystems ------------------------------------------

echo "=== create ext4 loopback filesystem ==="
truncate -s 64M "$EXT4_IMG"
mkfs.ext4 -q -F "$EXT4_IMG"
mkdir -p "$EXT4_MNT"
mount -o loop "$EXT4_IMG" "$EXT4_MNT"
echo "ext4-secret"    > "$EXT4_MNT/protected.txt"
echo "ext4-innocent"  > "$EXT4_MNT/unprotected.txt"
echo "ext4 on: $(findmnt -rn -o SOURCE "$EXT4_MNT")  st_dev=$(stat -c %d "$EXT4_MNT/protected.txt")"

echo "=== create btrfs loopback filesystem (two subvolumes) ==="
truncate -s 300M "$BTRFS_IMG"
mkfs.btrfs -q "$BTRFS_IMG"
mkdir -p "$BTRFS_MNT"
mount -o loop "$BTRFS_IMG" "$BTRFS_MNT"
btrfs subvolume create "$BTRFS_MNT/sub1" >/dev/null
btrfs subvolume create "$BTRFS_MNT/sub2" >/dev/null
echo "btrfs-secret"   > "$BTRFS_MNT/sub1/protected.txt"
echo "btrfs-decoy"    > "$BTRFS_MNT/sub2/decoy.txt"
echo "btrfs-innocent" > "$BTRFS_MNT/sub1/unprotected.txt"
S1_INO=$(stat -c %i "$BTRFS_MNT/sub1/protected.txt")
S2_INO=$(stat -c %i "$BTRFS_MNT/sub2/decoy.txt")
S1_DEV=$(stat -c %d "$BTRFS_MNT/sub1/protected.txt")
S2_DEV=$(stat -c %d "$BTRFS_MNT/sub2/decoy.txt")
echo "sub1/protected.txt: dev=$S1_DEV ino=$S1_INO"
echo "sub2/decoy.txt:     dev=$S2_DEV ino=$S2_INO"
if [ "$S1_INO" = "$S2_INO" ] && [ "$S1_DEV" != "$S2_DEV" ]; then
	echo "note: cross-subvolume inode collision present (ideal regression case)"
fi

# --- write the daemon config -------------------------------------------------

HASH="$("$BIN" hash-password --password "$PASS_WORD")"
cat > "$CFG" <<EOF
[main]
password_hash = $HASH
socket_path = $WORK/sock
service_path =
self_protect_binary = false

[paths]
path = $EXT4_MNT/protected.txt
path = $BTRFS_MNT/sub1/protected.txt
EOF

# --- start the daemon --------------------------------------------------------

echo "=== start daemon ==="
"$BIN" start --config "$CFG" &
DPID=$!
sleep 2
if ! kill -0 "$DPID" 2>/dev/null; then
	fail "daemon did not start (check BTF / 'lsm=...,bpf' on the kernel cmdline)"
	exit 1
fi
pass "daemon started (pid $DPID)"

# --- ext4 tests --------------------------------------------------------------

echo "=== ext4: protected file must be immutable ==="
expect_blocked "ext4 write"  bash -c "echo x > '$EXT4_MNT/protected.txt'"
expect_blocked "ext4 append" bash -c "echo x >> '$EXT4_MNT/protected.txt'"
expect_blocked "ext4 delete" rm -f "$EXT4_MNT/protected.txt"
expect_blocked "ext4 chmod"  chmod 600 "$EXT4_MNT/protected.txt"
expect_blocked "ext4 rename" mv "$EXT4_MNT/protected.txt" "$EXT4_MNT/renamed.txt"
[ "$(cat "$EXT4_MNT/protected.txt")" = "ext4-secret" ] && pass "ext4 content unchanged" || fail "ext4 content changed"
expect_allowed "ext4 read"   cat "$EXT4_MNT/protected.txt"

echo "=== ext4: unprotected file on same fs must stay writable ==="
expect_allowed "ext4 unprotected write" bash -c "echo y > '$EXT4_MNT/unprotected.txt'"

# --- btrfs tests -------------------------------------------------------------

echo "=== btrfs: protected file must be immutable ==="
expect_blocked "btrfs write"  bash -c "echo x > '$BTRFS_MNT/sub1/protected.txt'"
expect_blocked "btrfs delete" rm -f "$BTRFS_MNT/sub1/protected.txt"
expect_blocked "btrfs chmod"  chmod 600 "$BTRFS_MNT/sub1/protected.txt"
[ "$(cat "$BTRFS_MNT/sub1/protected.txt")" = "btrfs-secret" ] && pass "btrfs content unchanged" || fail "btrfs content changed"

echo "=== btrfs: unprotected file in same subvolume must stay writable ==="
expect_allowed "btrfs unprotected write" bash -c "echo y > '$BTRFS_MNT/sub1/unprotected.txt'"

echo "=== btrfs: same-inode file in a DIFFERENT subvolume must stay writable ==="
echo "    (regression test for per-subvolume anon_dev resolution)"
expect_allowed "btrfs cross-subvolume decoy write" bash -c "echo y > '$BTRFS_MNT/sub2/decoy.txt'"

# --- unlock and verify release -----------------------------------------------

echo "=== unlock and confirm protections are released ==="
"$BIN" --config "$CFG" unlock --password "$PASS_WORD" >/dev/null 2>&1 && pass "unlock accepted" || fail "unlock failed"
sleep 1
if kill -0 "$DPID" 2>/dev/null; then fail "daemon still running after unlock"; else pass "daemon exited after unlock"; DPID=""; fi
expect_allowed "ext4 write after unlock"  bash -c "echo z > '$EXT4_MNT/protected.txt'"
expect_allowed "btrfs write after unlock" bash -c "echo z > '$BTRFS_MNT/sub1/protected.txt'"

# --- summary -----------------------------------------------------------------

echo "=== SUMMARY ==="
if [ "$FAILURES" -eq 0 ]; then
	echo "ALL TESTS PASSED"
	exit 0
fi
echo "$FAILURES TEST(S) FAILED"
exit 1
