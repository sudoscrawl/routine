//go:build ignore

// Writes the checks reference page from the built-in benchmark, so it can't
// drift from the real checks.
//
//	go run docs/gen_checks.go internal/audit/benchmark.yaml docs/site/checks.md
package main

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

type check struct {
	ID    string `yaml:"id"`
	Area  string `yaml:"area"`
	Title string `yaml:"title"`
	Type  string `yaml:"type"`
	Why   string `yaml:"why"`
	Fix   string `yaml:"fix"`
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: go run docs/gen_checks.go <benchmark.yaml> <out.md>")
		os.Exit(2)
	}
	data, err := os.ReadFile(os.Args[1])
	check0(err)
	var checks []check
	check0(yaml.Unmarshal(data, &checks))

	byArea := map[string][]check{}
	var areas []string
	for _, c := range checks {
		if byArea[c.Area] == nil {
			areas = append(areas, c.Area)
		}
		byArea[c.Area] = append(byArea[c.Area], c)
	}
	sort.Strings(areas)

	var b strings.Builder
	b.WriteString("# The checks\n\n")
	fmt.Fprintf(&b, "`routine` has %d built-in checks. This page is generated from the benchmark, so it always matches the tool.\n\n", len(checks))
	b.WriteString("Run one on its own to see its fix:\n\n```\nroutine check " + checks[0].ID + "\n```\n")
	for _, area := range areas {
		fmt.Fprintf(&b, "\n## %s\n\n", areaName(area))
		for _, c := range byArea[area] {
			fmt.Fprintf(&b, "### %s\n\n", md(c.Title))
			fmt.Fprintf(&b, "`%s`\n\n", c.ID)
			fmt.Fprintf(&b, "**Why** %s\n\n", md(c.Why))
			fmt.Fprintf(&b, "**Fix** %s\n\n", md(c.Fix))
		}
	}
	check0(os.WriteFile(os.Args[2], []byte(b.String()), 0o644))
	fmt.Printf("Wrote %s with %d checks\n", os.Args[2], len(checks))
}

func areaName(a string) string {
	if a == "usb" {
		return "USB"
	}
	return strings.ToUpper(a[:1]) + a[1:]
}

// md escapes the few characters that would break Markdown mid-line.
func md(s string) string {
	for _, c := range []string{"*", "_", "`"} {
		s = strings.ReplaceAll(s, c, `\`+c)
	}
	return s
}

func check0(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
