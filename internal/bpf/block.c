//go:build ignore

// SPDX-License-Identifier: GPL-2.0
// eBPF LSM programs that block modifications to a set of protected files
// (identified by device+inode) and prevent the owning daemon from being
// killed until it is explicitly unlocked.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

#define EPERM 1

/* open flags (from uapi/asm-generic/fcntl.h) */
#define O_ACCMODE 00000003
#define O_WRONLY  00000001
#define O_RDWR    00000002
#define O_TRUNC   00001000

/* file mode bits (from include/linux/fs.h) */
#define FMODE_WRITE 0x2

/* signals we refuse to deliver to the daemon while locked */
#define SIGINT  2
#define SIGQUIT 3
#define SIGABRT 6
#define SIGKILL 9
#define SIGTERM 15
#define SIGSTOP 19

/* protection flags stored as the map value */
#define PROT_WRITE   (1U << 0)
#define PROT_DELETE  (1U << 1)
#define PROT_RENAME  (1U << 2)
#define PROT_SETATTR (1U << 3)

/* config map indexes */
#define CFG_DAEMON_TGID 0
#define CFG_UNLOCKED    1
#define CFG_CFGMAP_ID   2
#define CFG_PROTMAP_ID  3

/* filesystem magics whose ->getattr reports a device that differs from
 * inode->i_sb->s_dev (see inode_dev below) */
#define BTRFS_SUPER_MAGIC 0x9123683eUL

struct file_key {
	__u32 dev;
	__u64 ino;
};

/* set of protected files: key {dev, ino} -> protection flags */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, struct file_key);
	__type(value, __u32);
} protected SEC(".maps");

/* runtime config set from user space:
 * [0]=daemon tgid, [1]=unlocked, [2]=cfg_map id, [3]=protected map id */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __u32);
} cfg_map SEC(".maps");

static __always_inline __u32 cfg(__u32 idx)
{
	__u32 *v = bpf_map_lookup_elem(&cfg_map, &idx);
	return v ? *v : 0;
}

/* Reproduce the kernel's new_encode_dev(). A kstat.dev value (kernel-internal
 * MKDEV: major << 20 | minor) is re-encoded by the stat(2) syscall before user
 * space sees it, so the daemon stores the encoded form in the map and we must
 * encode the raw dev_t the same way here to match. */
static __always_inline __u32 encode_dev(__u32 dev)
{
	__u32 major = dev >> 20;                /* MINORBITS == 20 */
	__u32 minor = dev & ((1U << 20) - 1);
	return (minor & 0xff) | (major << 8) | ((minor & ~0xffU) << 12);
}

/* Return the device number the kernel presents to user space for this inode,
 * i.e. the value stat(2) reports and that the daemon records in the map.
 *
 * For most filesystems the raw dev_t is inode->i_sb->s_dev, but btrfs gives
 * every subvolume its own anonymous device (btrfs_root->anon_dev) and reports
 * that from btrfs_getattr(). Reading i_sb->s_dev there yields the shared
 * superblock device instead, so the key would never match what user space
 * inserted. In both cases the raw dev_t is re-encoded to match stat(2).
 */
static __always_inline __u32 inode_dev(struct inode *inode)
{
	unsigned long magic = BPF_CORE_READ(inode, i_sb, s_magic);
	if (magic == BTRFS_SUPER_MAGIC) {
		struct btrfs_inode *bi = (void *)inode -
			bpf_core_field_offset(struct btrfs_inode, vfs_inode);
		return encode_dev(BPF_CORE_READ(bi, root, anon_dev));
	}
	return encode_dev(BPF_CORE_READ(inode, i_sb, s_dev));
}

/* returns -EPERM if the current task must be denied the op on this inode */
static __always_inline int deny_inode(struct inode *inode, __u32 need)
{
	if (!inode)
		return 0;

	struct file_key k = {};
	k.ino = BPF_CORE_READ(inode, i_ino);
	k.dev = inode_dev(inode);

	__u32 *flags = bpf_map_lookup_elem(&protected, &k);
	if (!flags)
		return 0;
	if (!(*flags & need))
		return 0;

	/* the daemon itself is always allowed to touch protected files */
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	if (tgid == cfg(CFG_DAEMON_TGID))
		return 0;

	return -EPERM;
}

SEC("lsm/file_open")
int BPF_PROG(on_file_open, struct file *file, int ret)
{
	if (ret)
		return ret;

	unsigned int f_flags = BPF_CORE_READ(file, f_flags);
	int writing = ((f_flags & O_ACCMODE) != 0) || (f_flags & O_TRUNC);
	if (!writing)
		return 0;

	struct inode *inode = BPF_CORE_READ(file, f_inode);
	return deny_inode(inode, PROT_WRITE);
}

SEC("lsm/inode_unlink")
int BPF_PROG(on_inode_unlink, struct inode *dir, struct dentry *dentry, int ret)
{
	if (ret)
		return ret;
	struct inode *inode = BPF_CORE_READ(dentry, d_inode);
	return deny_inode(inode, PROT_DELETE);
}

SEC("lsm/inode_rename")
int BPF_PROG(on_inode_rename, struct inode *old_dir, struct dentry *old_dentry,
	     struct inode *new_dir, struct dentry *new_dentry, int ret)
{
	if (ret)
		return ret;

	int r = deny_inode(BPF_CORE_READ(old_dentry, d_inode), PROT_RENAME);
	if (r)
		return r;
	/* also refuse renaming *onto* a protected file (would overwrite it) */
	return deny_inode(BPF_CORE_READ(new_dentry, d_inode), PROT_RENAME);
}

SEC("lsm/inode_setattr")
int BPF_PROG(on_inode_setattr, struct mnt_idmap *idmap, struct dentry *dentry,
	     struct iattr *attr, int ret)
{
	if (ret)
		return ret;
	struct inode *inode = BPF_CORE_READ(dentry, d_inode);
	return deny_inode(inode, PROT_SETATTR);
}

SEC("lsm/task_kill")
int BPF_PROG(on_task_kill, struct task_struct *p, struct kernel_siginfo *info,
	     int sig, const struct cred *cred, int ret)
{
	if (ret)
		return ret;

	if (cfg(CFG_UNLOCKED))
		return 0;

	__u32 target = BPF_CORE_READ(p, tgid);
	if (target != cfg(CFG_DAEMON_TGID))
		return 0;

	switch (sig) {
	case SIGINT:
	case SIGQUIT:
	case SIGABRT:
	case SIGKILL:
	case SIGTERM:
	case SIGSTOP:
		return -EPERM;
	default:
		return 0;
	}
}

/* Refuse to hand out a writable fd to our own maps while locked. This blocks
 * an attacker (e.g. `bpftool map update`) from clearing the protected set or
 * flipping the unlocked flag to disable protection without the password. The
 * daemon keeps the map fds it created, so it never takes this path; unlocking
 * (which tears everything down) restores normal access. */
SEC("lsm/bpf_map")
int BPF_PROG(on_bpf_map, struct bpf_map *map, fmode_t fmode, int ret)
{
	if (ret)
		return ret;
	if (cfg(CFG_UNLOCKED))
		return 0;

	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	if (tgid == cfg(CFG_DAEMON_TGID))
		return 0;

	/* Read-only access is harmless; only guard write access. */
	if (!(fmode & FMODE_WRITE))
		return 0;

	__u32 id = BPF_CORE_READ(map, id);
	if (id == cfg(CFG_CFGMAP_ID) || id == cfg(CFG_PROTMAP_ID))
		return -EPERM;
	return 0;
}
