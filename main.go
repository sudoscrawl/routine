package main

import (
	"fmt"
	"os"
	"strings"
	"unicode"

	"github.com/spf13/cobra"

	"github.com/sudoscrawl/routine/internal/audit"
)

const (
	exitFailed     = 1
	exitIncomplete = 2
	exitNotRun     = 3
)

func main() {
	code := 0
	root := &cobra.Command{
		Use:               "routine",
		Short:             "Find what's insecure on an offline Linux machine, and how to fix it",
		Version:           "0.1.0",
		SilenceUsage:      true,
		SilenceErrors:     true,
		CompletionOptions: cobra.CompletionOptions{HiddenDefaultCmd: true},
	}
	var custom string
	check := &cobra.Command{
		Use:   "check",
		Short: "Check this machine",
		Long: `Check this machine by reading its files. Nothing is changed.

Exit codes:
  0  all checks passed
  1  at least one check failed
  2  nothing failed, but some checks couldn't be done
  3  the audit didn't run`,
		Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			benchmark, err := audit.Builtin()
			if custom != "" {
				benchmark, err = audit.Load(custom)
			}
			if err != nil {
				return err
			}
			var report string
			report, code = render(benchmark, audit.Run(benchmark), os.Geteuid() == 0)
			_, err = os.Stdout.WriteString(report)
			return err
		},
	}
	check.Flags().StringVar(&custom, "benchmark", "", "use the checks in this YAML `file` instead of the built-in ones")
	root.AddCommand(check)

	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(exitNotRun)
	}
	os.Exit(code)
}

func render(b audit.Benchmark, results []audit.Result, isRoot bool) (string, int) {
	var failed, unknown strings.Builder
	var passes, failures, unknowns, needRoot int
	for _, r := range results {
		switch r.Status {
		case audit.Pass:
			passes++
		case audit.Fail:
			failures++
			fmt.Fprintf(&failed, "FAIL  %s\n      Found  %s\n      Why    %s\n      Fix    %s\n\n",
				clean(r.Check.Title), clean(r.Detail), clean(r.Check.Why), clean(r.Check.Fix))
		case audit.Unknown:
			unknowns++
			if r.NeedsRoot && !isRoot {
				needRoot++
			}
			fmt.Fprintf(&unknown, "COULDN'T CHECK  %s\n      Reason  %s\n\n", clean(r.Check.Title), clean(r.Detail))
		}
	}
	report := fmt.Sprintf("Benchmark: %s\n\n%s%s%d passed, %d failed, %d couldn't check\n",
		clean(b.Source), failed.String(), unknown.String(), passes, failures, unknowns)
	if needRoot == 1 {
		report += "1 check needs root. Run: sudo routine check\n"
	} else if needRoot > 1 {
		report += fmt.Sprintf("%d checks need root. Run: sudo routine check\n", needRoot)
	}
	switch {
	case failures > 0:
		return report, exitFailed
	case unknowns > 0:
		return report, exitIncomplete
	}
	return report, 0
}

// clean keeps text from the machine on one line and free of terminal codes,
// so a crafted file can't fake a line of the report.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return ' '
		}
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)
}
