package main

import (
	"cmp"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/sudoscrawl/routine/internal/audit"
	"github.com/sudoscrawl/routine/internal/report"
)

const version = "0.2.0"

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
		Version:           version,
		SilenceUsage:      true,
		SilenceErrors:     true,
		CompletionOptions: cobra.CompletionOptions{HiddenDefaultCmd: true},
	}
	var custom, jsonFile string
	check := &cobra.Command{
		Use:   "check [name]",
		Short: "Check this machine",
		Long: `Check this machine by reading its files. Nothing is changed.
Add the name of a check to see only that one, with its fix.

Exit codes:
  0  all checks passed
  1  at least one check failed
  2  nothing failed, but some checks couldn't be done
  3  the audit didn't run, or its report couldn't be saved`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			var key ed25519.PrivateKey
			if jsonFile != "" {
				if len(args) > 0 {
					return errors.New("Only a full check can be exported.")
				}
				if os.Geteuid() != 0 {
					return errNotRoot
				}
				if _, err := os.Lstat(jsonFile); err == nil {
					return fmt.Errorf("%s already exists", jsonFile)
				}
				var err error
				if key, err = report.LoadKey(keyFile); errors.Is(err, fs.ErrNotExist) {
					return errors.New("This machine has no key yet. Run: sudo routine key")
				} else if err != nil {
					return err
				}
			}
			benchmark, err := audit.Builtin()
			if custom != "" {
				benchmark, err = audit.Load(custom)
			}
			if err != nil {
				return err
			}
			var output string
			var results []audit.Result
			if len(args) == 1 {
				i := slices.IndexFunc(benchmark.Checks, func(c audit.Check) bool { return c.ID == args[0] })
				if i < 0 {
					return fmt.Errorf("No check is called %q", args[0])
				}
				benchmark.Checks = benchmark.Checks[i : i+1]
				output, code = explain(audit.Run(benchmark)[0])
			} else {
				isRoot := os.Geteuid() == 0
				command := "routine check"
				if isRoot {
					command = "sudo " + command
				}
				if custom != "" {
					command += " --benchmark " + audit.Clean(custom)
				}
				results = audit.Run(benchmark)
				output, code = render(benchmark, results, isRoot, command)
			}
			if _, err = os.Stdout.WriteString(output); err != nil || jsonFile == "" {
				return err
			}
			machine, err := os.Hostname()
			if err != nil {
				return err
			}
			signed, err := report.Sign(report.New(machine, version, time.Now(), benchmark, results), key)
			if err != nil {
				return err
			}
			if err := report.Save(jsonFile, signed); err != nil {
				return err
			}
			_, err = fmt.Printf("Saved signed report: %s\n", audit.Clean(jsonFile))
			return err
		},
	}
	check.Flags().StringVar(&custom, "benchmark", "", "use the checks in this YAML `file` instead of the built-in ones")
	check.Flags().StringVar(&jsonFile, "json", "", "also save a signed report to this new `file`")
	root.AddCommand(check, keyCommand(), verifyCommand(&code))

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
			firstFailed = cmp.Or(firstFailed, audit.Clean(r.Check.ID))
			fmt.Fprintf(&failed, "  %-26s %s\n", audit.Clean(r.Check.ID), audit.Clean(r.Detail))
		case audit.Unknown:
			unknowns++
			if r.NeedsRoot && !isRoot {
				needRoot++
			}
			group := audit.Clean(r.Check.Area) + "\t" + audit.Clean(r.Detail)
			if count[group] == 0 {
				unknown = append(unknown, group)
			}
			count[group]++
		}
	}

	report := "Benchmark: " + audit.Clean(b.String()) + "\n\n"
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
	id, goal := audit.Clean(r.Check.ID), audit.Clean(r.Check.Title)
	switch r.Status {
	case audit.Fail:
		return fmt.Sprintf("%s: failed\n\n  Goal   %s\n  Found  %s\n  Why    %s\n  Fix    %s\n",
			id, goal, audit.Clean(r.Detail), audit.Clean(r.Check.Why), audit.Clean(r.Check.Fix)), exitFailed
	case audit.Unknown:
		return fmt.Sprintf("%s: couldn't check\n\n  Goal    %s\n  Reason  %s\n", id, goal, audit.Clean(r.Detail)), exitIncomplete
	}
	return fmt.Sprintf("%s: passed\n\n  Goal  %s\n", id, goal), 0
}
