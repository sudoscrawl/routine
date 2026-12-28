package main

import (
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/sudoscrawl/routine/internal/audit"
	"github.com/sudoscrawl/routine/internal/report"
)

const (
	exitChanged        = 1
	exitUnknownMachine = 2
)

func verifyCommand(code *int) *cobra.Command {
	var machinesFile, pdfFile string
	verify := &cobra.Command{
		Use:   "verify <report>",
		Short: "Check that a signed report is genuine",
		Long: `Check that a signed report comes from a machine you know, and wasn't changed.

Exit codes:
  0  genuine, even if some of its checks failed
  1  changed after signing, or made with altered checks
  2  signed by a machine that isn't in your list
  3  nothing was verified, or the PDF couldn't be saved`,
		Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if machinesFile == "" {
				return errors.New("Say which machines you trust: --machines machines.yaml")
			}
			if pdfFile != "" {
				if _, err := os.Lstat(pdfFile); err == nil {
					return fmt.Errorf("%s already exists", pdfFile)
				}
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
			case !r.Benchmark.Custom && !r.Benchmark.Released():
				if audit.CompareVersions(r.Routine, version) > 0 {
					made := audit.Clean(r.Routine)
					return fmt.Errorf("This report was made by routine %s. Verify it with that version or later.", made)
				}
				*code = exitChanged
				output = fmt.Sprintf("ALTERED CHECKS  Don't trust this report. %s signed it, but its checks aren't the released ones.\n", audit.Clean(name))
			default:
				output = fmt.Sprintf("GENUINE  Signed by %s. Not changed since.\nChecked %s with %s\n%d passed, %d failed, %d couldn't check\n",
					audit.Clean(name), r.Time.UTC().Format("2006-01-02 15:04 UTC"), audit.Clean(r.Benchmark.String()),
					r.Summary.Passed, r.Summary.Failed, r.Summary.Unknown)
			}
			if *code != 0 && pdfFile != "" {
				output += "No PDF was made.\n"
			}
			if _, err := fmt.Print(output); err != nil || *code != 0 || pdfFile == "" {
				return err
			}
			pdf, err := report.PDF(r, name, key, time.Now())
			if err != nil {
				return err
			}
			if err := report.Save(pdfFile, pdf); err != nil {
				return err
			}
			_, err = fmt.Printf("Saved PDF: %s\n", audit.Clean(pdfFile))
			return err
		},
	}
	verify.Flags().StringVar(&machinesFile, "machines", "", "YAML `file` listing the machines you trust")
	verify.Flags().StringVar(&pdfFile, "pdf", "", "also save a genuine report as a PDF, in this new `file`")
	return verify
}
