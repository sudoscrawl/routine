package main

import (
	"strings"
	"testing"

	"github.com/sudoscrawl/routine/internal/audit"
)

func TestRender(t *testing.T) {
	pass := audit.Result{Status: audit.Pass}
	fail := audit.Result{Status: audit.Fail, Check: audit.Check{ID: "a-b", Title: "T", Why: "W", Fix: "F"}, Detail: "bad\n\x1b[2Jvalue"}
	unknown := audit.Result{Status: audit.Unknown, NeedsRoot: true, Check: audit.Check{Area: "usb"}, Detail: "R"}

	for _, test := range []struct {
		results []audit.Result
		isRoot  bool
		code    int
		want    string
	}{
		{[]audit.Result{pass}, false, 0, "Benchmark: x (built in)\n\n1 passed, 0 failed, 0 couldn't check\n"},
		{[]audit.Result{unknown, fail, unknown}, true, 1, `Benchmark: x (built in)

Failed
  a-b                        bad [2Jvalue

Couldn't check
  usb (2)                    R

0 passed, 1 failed, 2 couldn't check
To see why one matters and how to fix it: routine check a-b
`},
		{[]audit.Result{pass, unknown}, false, 2, `Benchmark: x (built in)

Couldn't check
  usb (1)                    R

1 passed, 0 failed, 1 couldn't check
1 check needs root. Run: sudo routine check
`},
	} {
		report, code := render(audit.Benchmark{Name: "x"}, test.results, test.isRoot, "routine check")
		if code != test.code || report != test.want {
			t.Errorf("got exit %d and:\n%s\nwant exit %d and:\n%s", code, report, test.code, test.want)
		}
	}

	for _, test := range []struct {
		result audit.Result
		code   int
		want   string
	}{
		{pass, 0, "passed"},
		{fail, 1, "Fix    F\n"},
		{unknown, 2, "Reason  R\n"},
	} {
		if text, code := explain(test.result); code != test.code || !strings.Contains(text, test.want) {
			t.Errorf("got exit %d and:\n%s\nwant exit %d and %q", code, text, test.code, test.want)
		}
	}
}
