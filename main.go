package main

import (
	"cmp"
	"fmt"
	"os"
	"slices"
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
		Use:   "check [name]",
		Short: "Check this machine",
		Long: `Check this machine by reading its files. Nothing is changed.
Add the name of a check to see only that one, with its fix.

Exit codes:
  0  all checks passed
  1  at least one check failed
  2  nothing failed, but some checks couldn't be done
  3  the audit didn't run`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			benchmark, err := audit.Builtin()
			if custom != "" {
				benchmark, err = audit.Load(custom)
			}
			if err != nil {
				return err
			}
			var report string
			if len(args) == 1 {
				i := slices.IndexFunc(benchmark.Checks, func(c audit.Check) bool { return c.ID == args[0] })
				if i < 0 {
					return fmt.Errorf("No check is called %q", args[0])
				}
				benchmark.Checks = benchmark.Checks[i : i+1]
				report, code = explain(audit.Run(benchmark)[0])
			} else {
				isRoot := os.Geteuid() == 0
				command := "routine check"
				if isRoot {
					command = "sudo " + command
				}
				if custom != "" {
					command += " --benchmark " + clean(custom)
				}
				report, code = render(benchmark, audit.Run(benchmark), isRoot, command)
			}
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

// render lists one line per problem. The why and fix are left to explain.
func render(b audit.Benchmark, results []audit.Result, isRoot bool, command string) (string, int) {
	var failed strings.Builder
	var unknown []string // "area\treason", in order of appearance
	count := map[string]int{}
	var passes, failures, unknowns, needRoot int
	firstFailed := ""
	for _, r := range results {
		switch r.Status {
		case audit.Pass:
			passes++
		case audit.Fail:
			failures++
			firstFailed = cmp.Or(firstFailed, clean(r.Check.ID))
			fmt.Fprintf(&failed, "  %-26s %s\n", clean(r.Check.ID), clean(r.Detail))
		case audit.Unknown:
			unknowns++
			if r.NeedsRoot && !isRoot {
				needRoot++
			}
			group := clean(r.Check.Area) + "\t" + clean(r.Detail)
			if count[group] == 0 {
				unknown = append(unknown, group)
			}
			count[group]++
		}
	}

	report := "Benchmark: " + clean(b.Source) + "\n\n"
	if failures > 0 {
		report += "Failed\n" + failed.String() + "\n"
	}
	if unknowns > 0 {
		report += "Couldn't check\n"
		for _, group := range unknown {
			area, reason, _ := strings.Cut(group, "\t")
			report += fmt.Sprintf("  %-26s %s\n", fmt.Sprintf("%s (%d)", area, count[group]), reason)
		}
		report += "\n"
	}
	report += fmt.Sprintf("%d passed, %d failed, %d couldn't check\n", passes, failures, unknowns)
	if failures > 0 {
		report += fmt.Sprintf("To see why one matters and how to fix it: %s %s\n", command, firstFailed)
	}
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

// explain shows everything about one check.
func explain(r audit.Result) (string, int) {
	id, goal := clean(r.Check.ID), clean(r.Check.Title)
	switch r.Status {
	case audit.Fail:
		return fmt.Sprintf("%s: failed\n\n  Goal   %s\n  Found  %s\n  Why    %s\n  Fix    %s\n",
			id, goal, clean(r.Detail), clean(r.Check.Why), clean(r.Check.Fix)), exitFailed
	case audit.Unknown:
		return fmt.Sprintf("%s: couldn't check\n\n  Goal    %s\n  Reason  %s\n", id, goal, clean(r.Detail)), exitIncomplete
	}
	return fmt.Sprintf("%s: passed\n\n  Goal  %s\n", id, goal), 0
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
