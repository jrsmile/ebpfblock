# ebpfblock

`ebpfblock` is a Linux daemon that makes a chosen set of files **immutable** —
even to `root` — using eBPF [LSM](https://docs.kernel.org/bpf/prog_lsm.html)
programs. Protection can only be lifted by unlocking the daemon with a password.
While locked, the daemon also refuses to be killed, so an attacker who gains
root cannot simply stop it and edit the files.

## How it works

The daemon loads five eBPF programs attached to LSM hooks. Each protected file
is identified by its `{device, inode}` pair, stored in a BPF hash map:

| LSM hook          | Blocks                                    |
| ----------------- | ----------------------------------------- |
| `file_open`       | opening a protected file for writing/truncation |
| `inode_unlink`    | deleting a protected file                 |
| `inode_rename`    | renaming a protected file (or renaming *onto* one) |
| `inode_setattr`   | `chmod`/`chown`/`truncate` and other attribute changes |
| `task_kill`       | sending fatal signals to the daemon while locked |
| `bpf_map`         | handing a *writable* fd to the daemon's own maps to any other process while locked |

The daemon's own PID is recorded in a config map so that it can still manage the
files it protects. A second config slot (`unlocked`) is flipped after a
successful password check, which both re-enables signals to the daemon and
triggers a full teardown. Two more slots hold the ids of the daemon's `cfg_map`
and `protected` maps, used by the `bpf_map` hook (see
[Tamper resistance](#tamper-resistance)).

The ini file itself, the systemd unit, the control socket and (optionally) the
running binary are auto-protected in addition to the user's paths.

### Tamper resistance

The protection state lives entirely in two BPF maps: `cfg_map` (the `unlocked`
flag and the daemon PID) and `protected` (the file set). Without extra measures
anyone with `CAP_BPF`/`CAP_SYS_ADMIN` could obtain a writable fd to those maps
with `bpftool map update ...`, flip `unlocked`, and disable everything.

The `lsm/bpf_map` program closes that hole: while locked, it denies any process
other than the daemon a **writable** fd to `cfg_map` or `protected` (matched by
their kernel map ids). `bpftool map update` therefore fails with `Operation not
permitted`, so protection can only be lifted with the password (or a reboot).

* The daemon is unaffected — it keeps the fds it created at load time and never
  re-opens the maps by id, so it never takes this path.
* **Read** access is left alone, so `bpftool map dump` still works for
  inspection.
* The LSM program links themselves cannot be detached (`BPF_LINK_DETACH` is
  unsupported for LSM links) and removing their bpffs pins does not detach them
  while the daemon holds the fds — and the daemon cannot be killed while locked.

### Device-number resolution (btrfs / ext4)

Files are keyed by the device number `stat(2)` reports (`st_dev`). Matching this
inside the kernel is subtler than it looks, and `ebpfblock` handles two cases:

* **Real block devices (ext4, xfs, …):** `inode->i_sb->s_dev` is the *raw*
  kernel `dev_t` (`major << 20 | minor`), but the `stat(2)` syscall re-encodes
  it via `new_encode_dev()` before user space sees it. The eBPF program applies
  the same encoding so its key matches what the daemon stored.
* **btrfs:** every subvolume has its own *anonymous* device
  (`btrfs_root->anon_dev`), which is what `btrfs_getattr()` reports — **not**
  `inode->i_sb->s_dev`. Reading the superblock device would both fail to match
  and be ambiguous (subvolumes reuse inode numbers). The eBPF program detects
  btrfs via `s_magic` and reads the subvolume `anon_dev` instead.

Both filesystems are covered by an automated loopback test (see
[Testing](#testing)).

## Requirements

* Linux kernel with:
  * BTF enabled (`CONFIG_DEBUG_INFO_BTF`), i.e. `/sys/kernel/btf/vmlinux` present.
  * BPF LSM active — add `bpf` to the LSM list on the kernel cmdline, e.g.
    `lsm=lockdown,capability,landlock,yama,bpf`, then reboot. Verify with
    `cat /sys/kernel/security/lsm`.
* `root` (the daemon needs `CAP_BPF` and `CAP_MAC_ADMIN`).
* Build toolchain: Go ≥ 1.25, `clang`, `bpftool`, and libbpf headers under
  `/usr/include/bpf`.
* Runtime uses `cilium/ebpf` ≥ 0.22.0 (earlier versions reject some valid
  kernel-module BTF and fail to load).

## Build

```sh
make build          # runs 'go generate' (bpf2go) then builds bin/ebpfblock
```

`go generate` compiles [internal/bpf/block.c](internal/bpf/block.c) with `clang`
into `block_bpfel.go` / `block_bpfeb.go`. Regenerate the CO-RE type header from
the running kernel with:

```sh
make vmlinux        # bpftool btf dump ... > internal/bpf/vmlinux.h
```

## Install

```sh
sudo make install   # installs the binary, systemd unit, tmpfiles rule and a
                    # default /etc/ebpfblock.ini (existing config is preserved)
```

Then set a password hash and start the service:

```sh
sudo ebpfblock hash-password        # prints an argon2id PHC string
# paste it into password_hash in /etc/ebpfblock.ini, then:
sudo systemctl start ebpfblock
```

## Configuration

`/etc/ebpfblock.ini`:

```ini
[main]
# Generate with: ebpfblock hash-password
password_hash = argon2id$v=19$m=65536,t=3,p=2$...$...
socket_path   = /run/ebpfblock/ebpfblock.sock
service_path  = /etc/systemd/system/ebpfblock.service
self_protect_binary = true

[paths]
path = /etc/important.conf
path = /etc/ssh/sshd_config
```

* `password_hash` — argon2id hash required to unlock. **Required.**
* `socket_path` — control Unix socket (default `/run/ebpfblock/ebpfblock.sock`).
* `service_path` — systemd unit auto-protected while running (leave empty to skip).
* `self_protect_binary` — protect the running daemon binary (default `true`).
* `[paths] path = …` — one line per protected file; add more with `add`.

The daemon hot-reloads the config on change (inotify) and on `SIGHUP`.

## Usage

```sh
ebpfblock start [--config PATH]     # run the daemon in the foreground
ebpfblock add <path>                # protect a file (persisted to config)
ebpfblock remove <path>             # stop protecting a file (persisted)
ebpfblock status                    # list currently protected paths
ebpfblock reload                    # re-read the config file
ebpfblock unlock                    # remove all protection and stop the daemon
ebpfblock hash-password             # print a password_hash for the config
```

Passwords for `unlock` / `hash-password` come from `--password`, the
`EBPFBLOCK_PASSWORD` environment variable, or an interactive prompt (in that
order). Prefer the env var or prompt so the secret does not appear in `ps`.

## systemd hardening notes

The shipped unit ([packaging/systemd/ebpfblock.service](packaging/systemd/ebpfblock.service))
runs under a tight sandbox. Two gotchas are already handled:

* `SystemCallFilter=@system-service bpf perf_event_open` — some systemd builds
  have no `@bpf` group and `@system-service` excludes `bpf()`, which otherwise
  makes map creation fail with a misleading `MEMLOCK` error.
* `LimitMEMLOCK=infinity` — raising the memlock rlimit needs `CAP_SYS_RESOURCE`
  (dropped by the sandbox); on kernels ≥ 5.11 BPF memory is cgroup-accounted so
  the daemon treats a failed `RemoveMemlock()` as non-fatal.

Because `Restart=always`, upgrading the binary safely means:

```sh
sudo ebpfblock unlock && sudo systemctl stop ebpfblock   # stop cancels the restart
sudo make install
sudo systemctl start ebpfblock
```

## Testing

Unit tests:

```sh
make test
```

Functional / integration scripts (root, self-cleaning). Run them with the
production service **stopped**, since they attach to the same bpffs pin
directory:

```sh
sudo bash scripts/e2e_test.sh          # full 13-check functional suite (tmpfs)
sudo bash scripts/fs_loopback_test.sh  # ext4 + btrfs on loopback block devices
sudo bash scripts/verify_hardened.sh   # start under the full systemd sandbox
```

[scripts/fs_loopback_test.sh](scripts/fs_loopback_test.sh) builds a fresh ext4
and a fresh btrfs (with two subvolumes) on loop devices and asserts that:

* protected files reject write/append/delete/chmod/rename on both filesystems;
* unprotected files on the same filesystem stay writable;
* a file in a **different** btrfs subvolume that happens to share the same inode
  number as a protected file is *not* blocked — the regression test for the
  per-subvolume `anon_dev` resolution;
* everything becomes writable again after `unlock`.

## Recovery

The intended way to stop a locked daemon is always:

```sh
ebpfblock unlock          # prompts for the password (or --password / $EBPFBLOCK_PASSWORD)
```

If the password is lost, there is deliberately no `bpftool` escape hatch — the
`bpf_map` hook blocks map writes while locked. All protection state lives in
tmpfs (bpffs pins and the maps), so a **reboot** clears it:

```sh
reboot
# after boot, before the service starts (or with it disabled):
rm -rf /sys/fs/bpf/ebpfblock   # remove any orphaned pins, then fix the config
```

## Layout

```
cmd/ebpfblock/        CLI entry point
internal/bpf/         eBPF C source, CO-RE header, generated bindings
internal/cli/         cobra command definitions
internal/config/      ini parsing, inode resolution, argon2id passwords
internal/daemon/      program loading, attach, protection reconcile, hot-reload
internal/ipc/         Unix-socket control protocol
packaging/            systemd unit, tmpfiles rule, default ini
scripts/              functional test / verification scripts
```

## Security notes & limitations

* Protection is only as strong as BPF LSM: an attacker able to unload LSM
  programs, modify the kernel, or write raw block devices can still bypass it.
* Files are matched by `{device, inode}` resolved when protection is applied. If
  a protected path is replaced by a brand-new inode while the daemon is not
  watching that create, re-`reload` to pick up the new inode.
* The `bpf_map` hook stops `bpftool` map tampering while locked (see
  [Tamper resistance](#tamper-resistance)), so a locked daemon can be disabled
  only with the password or by rebooting.
