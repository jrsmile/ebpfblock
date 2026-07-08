#!/usr/bin/env bash
# Verify the daemon loads under the FULL hardened systemd sandbox using the
# fixed SystemCallFilter, then unlock and clean up. Run as root.
set -u
BIN=/usr/local/bin/ebpfblock
CFG=/tmp/ebpftest/ebpfblock.ini
UNIT=ebpftest-ok

install -m0755 "$(pwd)/bin/ebpfblock" "$BIN"
rm -rf /sys/fs/bpf/ebpfblock /tmp/ebpftest
bash "$(pwd)/scripts/setup_fixtures.sh" >/dev/null

echo "=== start under full hardening (fixed filter) ==="
systemd-run --collect --unit="$UNIT" \
  -p LimitMEMLOCK=infinity \
  -p AmbientCapabilities="CAP_BPF CAP_MAC_ADMIN CAP_SYS_ADMIN CAP_DAC_READ_SEARCH CAP_DAC_OVERRIDE" \
  -p CapabilityBoundingSet="CAP_BPF CAP_MAC_ADMIN CAP_SYS_ADMIN CAP_DAC_READ_SEARCH CAP_DAC_OVERRIDE" \
  -p NoNewPrivileges=false -p MemoryDenyWriteExecute=false \
  -p ProtectSystem=strict -p "ReadWritePaths=/tmp/ebpftest /sys/fs/bpf" \
  -p ProtectHome=true -p PrivateTmp=false \
  -p ProtectKernelLogs=true -p ProtectControlGroups=true \
  -p RestrictSUIDSGID=true -p RestrictNamespaces=true -p LockPersonality=true \
  -p "SystemCallFilter=@system-service bpf perf_event_open" \
  -p SystemCallErrorNumber=EPERM \
  "$BIN" start --config "$CFG" >/dev/null 2>&1
sleep 2

echo "--- journal ---"
journalctl -u "$UNIT" --no-pager 2>&1 | tail -3

if systemctl is-active --quiet "$UNIT"; then
  echo "RESULT: daemon ACTIVE under full hardening (fix works)"
else
  echo "RESULT: daemon FAILED to start"; journalctl -u "$UNIT" --no-pager | tail -5
fi

echo "--- protection active? (write must fail) ---"
if dd if=/dev/zero of=/tmp/ebpftest/target.txt count=1 bs=1 2>/dev/null; then
  echo "  NOT protected (bad)"
else
  echo "  protected (good)"
fi

echo "--- unlock as root ---"
"$BIN" --config "$CFG" unlock --password testpass123
sleep 1

echo "--- cleanup ---"
rm -rf /sys/fs/bpf/ebpfblock /tmp/ebpftest
systemctl reset-failed "$UNIT" 2>/dev/null
pgrep -a ebpfblock || echo "no ebpfblock processes remaining"
echo "done"
