package main

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/sudoscrawl/routine/internal/audit"
	"github.com/sudoscrawl/routine/internal/report"
)

const (
	exitChanged        = 1
	exitUnknownMachine = 2
)

func verifyCommand(code *int) *cobra.Command {
	var machinesFile string
	verify := &cobra.Command{
		Use:   "verify <report>",
		Short: "Check that a signed report is genuine",
		Long: `Check that a signed report comes from a machine you know, and wasn't changed.

Exit codes:
  0  genuine, even if some of its checks failed
  1  changed after signing
  2  signed by a machine that isn't in your list
  3  nothing was verified`,
		Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if machinesFile == "" {
				return errors.New("Say which machines you trust: --machines machines.yaml")
			}
			machines, err := report.LoadMachines(machinesFile)
			if err != nil {
				return err
			}
			data, err := audit.ReadFile(args[0])
			if err != nil {
				return err
			}
			var output string
			r, key, err := report.Verify(data)
			name, known := machines.Name(key)
			switch {
			case errors.Is(err, report.ErrNotReport):
				return fmt.Errorf("%s isn't a routine report.", args[0])
			case errors.Is(err, report.ErrChanged):
				*code = exitChanged
				output = "CHANGED  Don't trust this report. It was edited or damaged after signing.\n"
			case err != nil:
				return err
			case !known:
				*code = exitUnknownMachine
				output = fmt.Sprintf("UNKNOWN MACHINE  This key isn't in %s: %s\n", audit.Clean(machinesFile), report.Fingerprint(key))
			default:
				output = fmt.Sprintf("GENUINE  Signed by %s. Not changed since.\nChecked %s with %s\n%d passed, %d failed, %d couldn't check\n",
					audit.Clean(name), r.Time.UTC().Format("2006-01-02 15:04 UTC"), audit.Clean(r.Benchmark.String()),
					r.Summary.Passed, r.Summary.Failed, r.Summary.Unknown)
			}
			_, err = fmt.Print(output)
			return err
		},
	}
	verify.Flags().StringVar(&machinesFile, "machines", "", "YAML `file` listing the machines you trust")
	return verify
}
