// Package bpf contains the eBPF LSM programs and the generated loader.
package bpf

// Regenerate vmlinux.h (CO-RE type definitions) from the running kernel's BTF.
//go:generate bash -c "bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h"

// Compile block.c and generate Go bindings (block_bpfel.go / block_bpfeb.go).
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Wno-missing-declarations -I/usr/include" Block block.c
