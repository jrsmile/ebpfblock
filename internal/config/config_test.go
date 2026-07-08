package config

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestPasswordRoundTrip(t *testing.T) {
	hash, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	ok, err := VerifyPassword(hash, "correct horse battery staple")
	if err != nil || !ok {
		t.Fatalf("verify correct: ok=%v err=%v", ok, err)
	}
	ok, err = VerifyPassword(hash, "wrong")
	if err != nil {
		t.Fatalf("verify wrong err: %v", err)
	}
	if ok {
		t.Fatal("wrong password accepted")
	}
}

func TestVerifyBadFormat(t *testing.T) {
	if _, err := VerifyPassword("not-a-hash", "x"); err == nil {
		t.Fatal("expected error for malformed hash")
	}
}

func TestLoadSaveRoundTrip(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "ebpfblock.ini")

	c := &Config{
		Path:              p,
		PasswordHash:      "argon2id$v=19$m=1,t=1,p=1$AAAA$BBBB",
		SocketPath:        "/run/ebpfblock/x.sock",
		ServicePath:       "/etc/systemd/system/ebpfblock.service",
		SelfProtectBinary: true,
		Paths:             []string{"/etc/b.conf", "/etc/a.conf", "/etc/a.conf"},
	}
	if err := c.Save(); err != nil {
		t.Fatalf("save: %v", err)
	}

	got, err := Load(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got.PasswordHash != c.PasswordHash || got.SocketPath != c.SocketPath ||
		got.ServicePath != c.ServicePath || !got.SelfProtectBinary {
		t.Fatalf("scalar mismatch: %+v", got)
	}
	// duplicate should be collapsed, order sorted on save.
	if len(got.Paths) != 2 || got.Paths[0] != "/etc/a.conf" || got.Paths[1] != "/etc/b.conf" {
		t.Fatalf("paths mismatch: %v", got.Paths)
	}
}

func TestAddRemovePath(t *testing.T) {
	c := &Config{}
	if !c.AddPath("/a") || c.AddPath("/a") {
		t.Fatal("AddPath dedup failed")
	}
	if !c.RemovePath("/a") || c.RemovePath("/a") {
		t.Fatal("RemovePath failed")
	}
}

func TestResolveInode(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	key, err := ResolveInode(p)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	var st unix.Stat_t
	if err := unix.Stat(p, &st); err != nil {
		t.Fatal(err)
	}
	if key.Ino != st.Ino {
		t.Fatalf("ino mismatch got %d want %d", key.Ino, st.Ino)
	}
	if key.Dev != encodeDev(st.Dev) {
		t.Fatalf("dev encode mismatch")
	}
}
