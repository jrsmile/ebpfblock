// Package cli defines the ebpfblock command-line interface.
package cli

import (
	"fmt"
	"os"
	"strings"

	sddaemon "github.com/coreos/go-systemd/v22/daemon"
	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/ebpfblock/ebpfblock/internal/config"
	"github.com/ebpfblock/ebpfblock/internal/daemon"
	"github.com/ebpfblock/ebpfblock/internal/ipc"
)

var configPath string

// Execute runs the root command.
func Execute() error {
	root := &cobra.Command{
		Use:           "ebpfblock",
		Short:         "Block file changes with eBPF LSM until unlocked with a password",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.PersistentFlags().StringVarP(&configPath, "config", "c", config.DefaultPath, "path to the ini configuration file")

	root.AddCommand(
		startCmd(),
		addCmd(),
		removeCmd(),
		statusCmd(),
		reloadCmd(),
		unlockCmd(),
		hashPasswordCmd(),
	)
	return root.Execute()
}

func startCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "start",
		Short: "Run the protection daemon in the foreground",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := daemon.Preflight(); err != nil {
				return err
			}
			d, err := daemon.New(configPath)
			if err != nil {
				return err
			}
			if err := d.Start(); err != nil {
				return err
			}
			go d.WatchConfig()
			_, _ = sddaemon.SdNotify(false, sddaemon.SdNotifyReady)
			d.Wait()
			return nil
		},
	}
}

func addCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "add <path>",
		Short: "Start protecting a file (persisted to the config)",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			return clientCmd(ipc.Request{Cmd: ipc.CmdAdd, Path: args[0]})
		},
	}
}

func removeCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "remove <path>",
		Short: "Stop protecting a file (persisted to the config)",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			return clientCmd(ipc.Request{Cmd: ipc.CmdRemove, Path: args[0]})
		},
	}
}

func statusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "List currently protected paths",
		Args:  cobra.NoArgs,
		RunE:  func(_ *cobra.Command, _ []string) error { return clientCmd(ipc.Request{Cmd: ipc.CmdStatus}) },
	}
}

func reloadCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "reload",
		Short: "Force the daemon to re-read the config file",
		Args:  cobra.NoArgs,
		RunE:  func(_ *cobra.Command, _ []string) error { return clientCmd(ipc.Request{Cmd: ipc.CmdReload}) },
	}
}

func unlockCmd() *cobra.Command {
	var password string
	cmd := &cobra.Command{
		Use:   "unlock",
		Short: "Remove all protections and stop the daemon (requires password)",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			pw, err := resolvePassword(password, "Unlock password: ")
			if err != nil {
				return err
			}
			return clientCmd(ipc.Request{Cmd: ipc.CmdUnlock, Password: pw})
		},
	}
	cmd.Flags().StringVar(&password, "password", "", "unlock password (else $EBPFBLOCK_PASSWORD or an interactive prompt)")
	return cmd
}

func hashPasswordCmd() *cobra.Command {
	var password string
	cmd := &cobra.Command{
		Use:   "hash-password",
		Short: "Generate a password_hash value for the config file",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			pw, err := resolvePassword(password, "New password: ")
			if err != nil {
				return err
			}
			hash, err := config.HashPassword(pw)
			if err != nil {
				return err
			}
			fmt.Println(hash)
			return nil
		},
	}
	cmd.Flags().StringVar(&password, "password", "", "password to hash (else $EBPFBLOCK_PASSWORD or an interactive prompt)")
	return cmd
}

// resolvePassword picks the password from flag, env, or an interactive prompt.
func resolvePassword(flagVal, prompt string) (string, error) {
	if flagVal != "" {
		return flagVal, nil
	}
	if env := os.Getenv("EBPFBLOCK_PASSWORD"); env != "" {
		return env, nil
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return "", fmt.Errorf("no password provided (use --password, $EBPFBLOCK_PASSWORD, or run interactively)")
	}
	fmt.Fprint(os.Stderr, prompt)
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// socketPath reads the control socket location from the config file.
func socketPath() string {
	cfg, err := config.Load(configPath)
	if err != nil || cfg.SocketPath == "" {
		return config.DefaultSocket
	}
	return cfg.SocketPath
}

// clientCmd sends a request to the daemon and prints the result.
func clientCmd(req ipc.Request) error {
	resp, err := ipc.Do(socketPath(), req)
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("%s", resp.Error)
	}
	if len(resp.Paths) > 0 {
		for _, p := range resp.Paths {
			fmt.Println(p)
		}
		return nil
	}
	if resp.Message != "" {
		fmt.Println(resp.Message)
	}
	return nil
}
