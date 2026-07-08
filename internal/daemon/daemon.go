// Package daemon wires the eBPF programs, control socket and config
// hot-reload into a long-running process that can only exit on unlock.
package daemon

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"

	"github.com/ebpfblock/ebpfblock/internal/bpf"
	"github.com/ebpfblock/ebpfblock/internal/config"
	"github.com/ebpfblock/ebpfblock/internal/ipc"
)

// pinDir is where LSM links are pinned so they can be inspected/managed.
const pinDir = "/sys/fs/bpf/ebpfblock"

// config map indexes, mirrored from block.c.
const (
	cfgDaemonTGID uint32 = 0
	cfgUnlocked   uint32 = 1
	cfgCfgMapID   uint32 = 2
	cfgProtMapID  uint32 = 3
)

// protAll enables every protection flag defined in block.c.
const protAll uint32 = 0xF

// Daemon owns the loaded eBPF state and the control socket.
type Daemon struct {
	cfg        *config.Config
	objs       bpf.BlockObjects
	links      map[string]link.Link
	server     *ipc.Server
	selfBinary string

	mu       sync.Mutex
	done     chan struct{}
	doneOnce sync.Once
}

// Preflight verifies the kernel and privileges support BPF LSM.
func Preflight() error {
	if os.Geteuid() != 0 {
		return errors.New("must run as root (needs CAP_BPF and CAP_MAC_ADMIN)")
	}
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		return errors.New("kernel BTF missing at /sys/kernel/btf/vmlinux (need CONFIG_DEBUG_INFO_BTF)")
	}
	lsm, err := os.ReadFile("/sys/kernel/security/lsm")
	if err != nil {
		return fmt.Errorf("cannot read active LSMs: %w", err)
	}
	for _, name := range strings.Split(strings.TrimSpace(string(lsm)), ",") {
		if name == "bpf" {
			return nil
		}
	}
	return errors.New("BPF LSM not active; add 'lsm=...,bpf' to the kernel cmdline and reboot")
}

// New creates a daemon for the given config file path.
func New(configPath string) (*Daemon, error) {
	cfg, err := config.Load(configPath)
	if err != nil {
		return nil, err
	}
	if cfg.PasswordHash == "" {
		return nil, errors.New("config has no password_hash; set one with 'ebpfblock hash-password'")
	}

	self := ""
	if exe, err := os.Executable(); err == nil {
		if resolved, err := filepath.EvalSymlinks(exe); err == nil {
			self = resolved
		} else {
			self = exe
		}
	}

	return &Daemon{
		cfg:        cfg,
		links:      map[string]link.Link{},
		selfBinary: self,
		done:       make(chan struct{}),
	}, nil
}

// Start loads the programs, applies protection and begins serving.
func (d *Daemon) Start() error {
	// On kernels < 5.11 BPF memory is charged against RLIMIT_MEMLOCK. On newer
	// kernels it is accounted to the cgroup, so raising the limit is neither
	// possible under a hardened sandbox (no CAP_SYS_RESOURCE) nor necessary.
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Printf("warning: could not raise memlock rlimit (%v); "+
			"continuing (kernel 5.11+ uses cgroup accounting)", err)
	}
	// Pin CO-RE relocations to the base vmlinux BTF. Enumerating kernel
	// module BTFs can fail if any module ships a malformed BTF blob.
	kernelBTF, err := btf.LoadKernelSpec()
	if err != nil {
		return fmt.Errorf("load kernel BTF: %w", err)
	}
	opts := &ebpf.CollectionOptions{
		Programs: ebpf.ProgramOptions{KernelTypes: kernelBTF},
	}
	if err := bpf.LoadBlockObjects(&d.objs, opts); err != nil {
		return fmt.Errorf("load eBPF objects: %w", err)
	}

	// If startup fails after programs are attached and pinned, tear everything
	// down so we never leave orphaned, unkillable protection behind.
	started := false
	defer func() {
		if !started {
			d.teardown()
		}
	}()

	if err := d.setConfig(cfgDaemonTGID, uint32(os.Getpid())); err != nil {
		return err
	}
	if err := d.setConfig(cfgUnlocked, 0); err != nil {
		return err
	}
	if err := d.recordMapIDs(); err != nil {
		return err
	}

	if err := d.attach(); err != nil {
		return err
	}
	if err := d.applyProtection(); err != nil {
		return err
	}

	srv, err := ipc.Listen(d.cfg.SocketPath, d)
	if err != nil {
		return fmt.Errorf("control socket: %w", err)
	}
	d.server = srv
	go srv.Serve()

	// Protect the socket path too, now that it exists.
	d.protectExtra(d.cfg.SocketPath)

	started = true
	log.Printf("ebpfblock active: protecting %d path(s), pid %d", len(d.cfg.Paths), os.Getpid())
	return nil
}

// attach loads every LSM program and pins its link.
func (d *Daemon) attach() error {
	if err := os.MkdirAll(pinDir, 0o700); err != nil {
		return fmt.Errorf("create pin dir: %w", err)
	}
	progs := map[string]*ebpf.Program{
		"on_file_open":     d.objs.OnFileOpen,
		"on_inode_unlink":  d.objs.OnInodeUnlink,
		"on_inode_rename":  d.objs.OnInodeRename,
		"on_inode_setattr": d.objs.OnInodeSetattr,
		"on_task_kill":     d.objs.OnTaskKill,
		"on_bpf_map":       d.objs.OnBpfMap,
	}
	for name, prog := range progs {
		l, err := link.AttachLSM(link.LSMOptions{Program: prog})
		if err != nil {
			return fmt.Errorf("attach %s: %w", name, err)
		}
		pin := filepath.Join(pinDir, name)
		_ = os.Remove(pin)
		if err := l.Pin(pin); err != nil {
			l.Close()
			return fmt.Errorf("pin %s: %w", name, err)
		}
		d.links[name] = l
	}
	return nil
}

func (d *Daemon) setConfig(idx, val uint32) error {
	if err := d.objs.CfgMap.Put(&idx, &val); err != nil {
		return fmt.Errorf("set config[%d]=%d: %w", idx, val, err)
	}
	return nil
}

// recordMapIDs stores the kernel ids of our own maps so the lsm/bpf_map program
// can refuse writable fds to them from other processes while locked.
func (d *Daemon) recordMapIDs() error {
	cfgID, err := mapID(d.objs.CfgMap)
	if err != nil {
		return err
	}
	protID, err := mapID(d.objs.Protected)
	if err != nil {
		return err
	}
	if err := d.setConfig(cfgCfgMapID, cfgID); err != nil {
		return err
	}
	return d.setConfig(cfgProtMapID, protID)
}

// mapID returns the kernel-assigned id of a map.
func mapID(m *ebpf.Map) (uint32, error) {
	info, err := m.Info()
	if err != nil {
		return 0, fmt.Errorf("map info: %w", err)
	}
	id, ok := info.ID()
	if !ok {
		return 0, errors.New("map id unavailable")
	}
	return uint32(id), nil
}

// protectedPaths returns user paths plus the auto-protected system paths.
func (d *Daemon) protectedPaths() []string {
	ps := append([]string{}, d.cfg.Paths...)
	ps = append(ps, d.cfg.Path)
	if d.cfg.ServicePath != "" {
		ps = append(ps, d.cfg.ServicePath)
	}
	if d.cfg.SelfProtectBinary && d.selfBinary != "" {
		ps = append(ps, d.selfBinary)
	}
	return ps
}

// applyProtection reconciles the protected map with the current path set.
func (d *Daemon) applyProtection() error {
	desired := map[config.InodeKey]bool{}
	for _, p := range d.protectedPaths() {
		key, err := config.ResolveInode(p)
		if err != nil {
			log.Printf("warning: skipping %q: %v", p, err)
			continue
		}
		desired[key] = true
		bk := bpf.BlockFileKey{Dev: key.Dev, Ino: key.Ino}
		val := protAll
		if err := d.objs.Protected.Put(&bk, &val); err != nil {
			return fmt.Errorf("protect %q: %w", p, err)
		}
	}

	// Remove entries that are no longer wanted.
	var (
		bk    bpf.BlockFileKey
		val   uint32
		stale []bpf.BlockFileKey
	)
	it := d.objs.Protected.Iterate()
	for it.Next(&bk, &val) {
		if !desired[config.InodeKey{Dev: bk.Dev, Ino: bk.Ino}] {
			stale = append(stale, bk)
		}
	}
	if err := it.Err(); err != nil {
		return fmt.Errorf("iterate protected map: %w", err)
	}
	for i := range stale {
		if err := d.objs.Protected.Delete(&stale[i]); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return err
		}
	}
	return nil
}

// protectExtra adds a single path (e.g. the socket) to the protected map.
func (d *Daemon) protectExtra(path string) {
	key, err := config.ResolveInode(path)
	if err != nil {
		return
	}
	bk := bpf.BlockFileKey{Dev: key.Dev, Ino: key.Ino}
	val := protAll
	_ = d.objs.Protected.Put(&bk, &val)
}

// Wait blocks until the daemon has been unlocked and torn down.
func (d *Daemon) Wait() { <-d.done }

// Reload re-reads the config file and reconciles protection.
func (d *Daemon) Reload() (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	cfg, err := config.Load(d.cfg.Path)
	if err != nil {
		return "", err
	}
	// Keep the original password hash if the file was cleared by mistake.
	if cfg.PasswordHash == "" {
		cfg.PasswordHash = d.cfg.PasswordHash
	}
	d.cfg = cfg
	if err := d.applyProtection(); err != nil {
		return "", err
	}
	return fmt.Sprintf("reloaded: %d protected path(s)", len(d.cfg.Paths)), nil
}

// Add protects a new path and persists it to the config file.
func (d *Daemon) Add(path string) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if _, err := config.ResolveInode(abs); err != nil {
		return "", err
	}
	if !d.cfg.AddPath(abs) {
		return fmt.Sprintf("%s already protected", abs), nil
	}
	if err := d.cfg.Save(); err != nil {
		return "", fmt.Errorf("save config: %w", err)
	}
	if err := d.applyProtection(); err != nil {
		return "", err
	}
	return "protecting " + abs, nil
}

// Remove stops protecting a path and persists the change.
func (d *Daemon) Remove(path string) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if !d.cfg.RemovePath(abs) {
		return "", fmt.Errorf("%s is not in the protected list", abs)
	}
	if err := d.cfg.Save(); err != nil {
		return "", fmt.Errorf("save config: %w", err)
	}
	if err := d.applyProtection(); err != nil {
		return "", err
	}
	return "no longer protecting " + abs, nil
}

// Status returns the list of currently protected paths.
func (d *Daemon) Status() ([]string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.protectedPaths(), nil
}

// Unlock verifies the password and, on success, tears everything down.
func (d *Daemon) Unlock(password string) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	ok, err := config.VerifyPassword(d.cfg.PasswordHash, password)
	if err != nil {
		return "", fmt.Errorf("verify password: %w", err)
	}
	if !ok {
		return "", errors.New("incorrect password")
	}

	// Allow signals to the daemon again before detaching anything.
	if err := d.setConfig(cfgUnlocked, 1); err != nil {
		return "", err
	}
	d.teardown()

	// Give the response time to flush before the process exits.
	go func() {
		time.Sleep(200 * time.Millisecond)
		d.finish()
	}()
	return "unlocked; all protections removed, daemon exiting", nil
}

// teardown detaches programs, clears state and stops serving.
func (d *Daemon) teardown() {
	for name, l := range d.links {
		_ = l.Unpin()
		_ = l.Close()
		delete(d.links, name)
	}
	_ = os.RemoveAll(pinDir)
	if d.server != nil {
		_ = d.server.Close()
	}
	_ = d.objs.Close()
}

func (d *Daemon) finish() { d.doneOnce.Do(func() { close(d.done) }) }

// ConfigPath exposes the config file path for the reload watcher.
func (d *Daemon) ConfigPath() string { return d.cfg.Path }
