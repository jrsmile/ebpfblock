// Command ebpfblock blocks file changes using eBPF LSM until unlocked.
package main

import (
	"fmt"
	"os"

	"github.com/ebpfblock/ebpfblock/internal/cli"
)

func main() {
	if err := cli.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
