// Package config loads, saves and hot-reloads the ebpfblock ini file and
// resolves protected paths to kernel device+inode identifiers.
package config

import (
	"errors"
	"fmt"
	"os"
	"sort"

	"golang.org/x/sys/unix"
	"gopkg.in/ini.v1"
)

// DefaultPath is the standard location of the configuration file.
const DefaultPath = "/etc/ebpfblock.ini"

// DefaultSocket is the standard control-socket location.
const DefaultSocket = "/run/ebpfblock/ebpfblock.sock"

// Config is the parsed ini file plus the path it was loaded from.
type Config struct {
	// Path is the location of the ini file itself (also auto-protected).
	Path string

	// PasswordHash is the PHC-encoded argon2id hash required to unlock.
	PasswordHash string
	// SocketPath is the control Unix socket the daemon listens on.
	SocketPath string
	// ServicePath is the systemd unit that is auto-protected while running.
	ServicePath string
	// SelfProtectBinary protects the running daemon binary when true.
	SelfProtectBinary bool

	// Paths is the ordered, de-duplicated list of user-protected files.
	Paths []string
}

// Load reads and parses the ini file at path.
func Load(path string) (*Config, error) {
	f, err := ini.LoadSources(ini.LoadOptions{AllowShadows: true}, path)
	if err != nil {
		return nil, fmt.Errorf("load ini %q: %w", path, err)
	}

	main := f.Section("main")
	c := &Config{
		Path:              path,
		PasswordHash:      main.Key("password_hash").String(),
		SocketPath:        main.Key("socket_path").MustString(DefaultSocket),
		ServicePath:       main.Key("service_path").String(),
		SelfProtectBinary: main.Key("self_protect_binary").MustBool(true),
	}

	seen := map[string]bool{}
	for _, k := range f.Section("paths").Key("path").ValueWithShadows() {
		if k == "" || seen[k] {
			continue
		}
		seen[k] = true
		c.Paths = append(c.Paths, k)
	}
	return c, nil
}

// Save writes the configuration back to its ini file, preserving structure.
func (c *Config) Save() error {
	f := ini.Empty(ini.LoadOptions{AllowShadows: true})

	main, err := f.NewSection("main")
	if err != nil {
		return err
	}
	main.NewKey("password_hash", c.PasswordHash)
	main.NewKey("socket_path", c.SocketPath)
	main.NewKey("service_path", c.ServicePath)
	main.NewKey("self_protect_binary", fmt.Sprintf("%t", c.SelfProtectBinary))

	paths, err := f.NewSection("paths")
	if err != nil {
		return err
	}
	sorted := append([]string(nil), c.Paths...)
	sort.Strings(sorted)
	key, err := paths.NewKey("path", "")
	if err != nil {
		return err
	}
	first := true
	for _, p := range sorted {
		if first {
			key.SetValue(p)
			first = false
			continue
		}
		if err := key.AddShadow(p); err != nil {
			return err
		}
	}

	// Prefer an atomic temp-file + rename. Under a hardened sandbox
	// (ProtectSystem=strict) the config's directory may be read-only while the
	// config file itself is writable via ReadWritePaths, so fall back to writing
	// in place when the temp file cannot be created or renamed.
	tmp := c.Path + ".tmp"
	if err := f.SaveTo(tmp); err != nil {
		if isReadOnly(err) {
			return saveInPlace(f, c.Path)
		}
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, c.Path); err != nil {
		_ = os.Remove(tmp)
		if isReadOnly(err) {
			return saveInPlace(f, c.Path)
		}
		return err
	}
	return nil
}

// saveInPlace writes the ini directly to path. It is not atomic, but it is the
// only option when the containing directory is read-only.
func saveInPlace(f *ini.File, path string) error {
	if err := f.SaveTo(path); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

// isReadOnly reports whether err indicates the target could not be created or
// renamed because of a read-only filesystem or missing write permission.
func isReadOnly(err error) bool {
	return errors.Is(err, unix.EROFS) ||
		errors.Is(err, unix.EACCES) ||
		errors.Is(err, unix.EPERM)
}

// AddPath adds a path if it is not already present. Returns false if it existed.
func (c *Config) AddPath(p string) bool {
	for _, existing := range c.Paths {
		if existing == p {
			return false
		}
	}
	c.Paths = append(c.Paths, p)
	return true
}

// RemovePath removes a path if present. Returns false if it was not found.
func (c *Config) RemovePath(p string) bool {
	for i, existing := range c.Paths {
		if existing == p {
			c.Paths = append(c.Paths[:i], c.Paths[i+1:]...)
			return true
		}
	}
	return false
}

// InodeKey is a device+inode pair identifying a file to the kernel.
type InodeKey struct {
	Dev uint32
	Ino uint64
}

// encodeDev reproduces the kernel's new_encode_dev() so that user-space keys
// match the s_dev value observed by the eBPF programs.
func encodeDev(dev uint64) uint32 {
	major := unix.Major(dev)
	minor := unix.Minor(dev)
	return (minor & 0xff) | (major << 8) | ((minor &^ 0xff) << 12)
}

// ResolveInode stats path and returns its kernel-encoded device+inode key.
func ResolveInode(path string) (InodeKey, error) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return InodeKey{}, fmt.Errorf("stat %q: %w", path, err)
	}
	return InodeKey{Dev: encodeDev(st.Dev), Ino: st.Ino}, nil
}
