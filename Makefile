# ebpfblock build and install
BIN        := ebpfblock
PKG        := ./cmd/ebpfblock
PREFIX     ?= /usr/local
DESTDIR    ?=
BINDIR     := $(DESTDIR)$(PREFIX)/bin
CONFDIR    := $(DESTDIR)/etc
UNITDIR    := $(DESTDIR)/etc/systemd/system
TMPFILESDIR:= $(DESTDIR)/etc/tmpfiles.d

.PHONY: all generate build test test-fs vmlinux clean install uninstall

all: build

## Regenerate vmlinux.h and the bpf2go bindings.
generate:
	cd internal/bpf && go generate ./...

## Build the binary (runs go generate first).
build: generate
	CGO_ENABLED=0 go build -o bin/$(BIN) $(PKG)

## Run unit tests.
test:
	go test ./...

## Run the ext4+btrfs loopback functional test (root; stop the service first).
test-fs: build
	sudo bash scripts/fs_loopback_test.sh

## Regenerate only vmlinux.h from the running kernel.
vmlinux:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > internal/bpf/vmlinux.h

clean:
	rm -rf bin internal/bpf/block_bpf*.go internal/bpf/block_bpf*.o

## Install binary, unit, tmpfiles and a default config (config is not clobbered).
install: build
	install -d $(BINDIR) $(UNITDIR) $(TMPFILESDIR) $(CONFDIR)
	install -m 0755 bin/$(BIN) $(BINDIR)/$(BIN)
	install -m 0644 packaging/systemd/ebpfblock.service $(UNITDIR)/ebpfblock.service
	install -m 0644 packaging/tmpfiles/ebpfblock.conf $(TMPFILESDIR)/ebpfblock.conf
	@if [ -f $(CONFDIR)/ebpfblock.ini ]; then \
		echo "keeping existing $(CONFDIR)/ebpfblock.ini"; \
	else \
		install -m 0600 packaging/ebpfblock.ini $(CONFDIR)/ebpfblock.ini; \
		echo "installed default $(CONFDIR)/ebpfblock.ini (set password_hash before enabling)"; \
	fi
ifeq ($(DESTDIR),)
	-systemd-tmpfiles --create /etc/tmpfiles.d/ebpfblock.conf
	systemctl daemon-reload
	systemctl enable ebpfblock
	@echo "Set password_hash in /etc/ebpfblock.ini, then: systemctl start ebpfblock"
endif

## Remove installed files. The daemon must be UNLOCKED first, or it cannot stop.
## Use PURGE=1 to also delete /etc/ebpfblock.ini.
uninstall:
ifeq ($(DESTDIR),)
	@echo "NOTE: run 'ebpfblock unlock' first; a locked daemon refuses to stop."
	-systemctl disable --now ebpfblock
	-systemctl daemon-reload
endif
	rm -f $(BINDIR)/$(BIN)
	rm -f $(UNITDIR)/ebpfblock.service
	rm -f $(TMPFILESDIR)/ebpfblock.conf
ifeq ($(PURGE),1)
	rm -f $(CONFDIR)/ebpfblock.ini
endif
