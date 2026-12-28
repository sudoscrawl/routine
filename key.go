package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/sudoscrawl/routine/internal/audit"
	"github.com/sudoscrawl/routine/internal/report"
)

const keyFile = "/etc/routine/key"

var errNotRoot = errors.New("This needs root. Run it again with sudo.")

func keyCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "key",
		Short: "Show this machine's key fingerprint, creating the key if needed",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if os.Geteuid() != 0 {
				return errNotRoot
			}
			machine, err := os.Hostname()
			if err != nil {
				return err
			}
			key, created, err := report.LoadOrCreateKey(keyFile)
			if err != nil {
				return err
			}
			if created {
				fmt.Printf("Created this machine's key in %s. Only root can read it.\n", keyFile)
			}
			_, err = fmt.Printf("Add this line to machines.yaml:\n\n%s: %s\n", audit.Clean(machine), report.Fingerprint(report.Public(key)))
			return err
		},
	}
}
