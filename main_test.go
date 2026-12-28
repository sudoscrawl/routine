package main

import (
	"strings"
	"testing"

	"github.com/sudoscrawl/routine/internal/audit"
)

func TestRender(t *testing.T) {
	pass := audit.Result{Status: audit.Pass}
	fail := audit.Result{Status: audit.Fail, Check: audit.Check{Title: "T", Why: "W", Fix: "F"}, Detail: "bad\n\x1b[2Jvalue"}
	unknown := audit.Result{Status: audit.Unknown, NeedsRoot: true}

	for _, test := range []struct {
		results []audit.Result
		isRoot  bool
		code    int
		end     string
	}{
		{[]audit.Result{pass}, false, 0, "1 passed, 0 failed, 0 couldn't check\n"},
		{[]audit.Result{unknown, fail}, true, 1, "0 passed, 1 failed, 1 couldn't check\n"},
		{[]audit.Result{pass, unknown}, false, 2, "1 check needs root. Run: sudo routine check\n"},
		{[]audit.Result{unknown, unknown}, false, 2, "2 checks need root. Run: sudo routine check\n"},
	} {
		report, code := render(audit.Benchmark{Source: "x"}, test.results, test.isRoot)
		if code != test.code || !strings.HasSuffix(report, test.end) {
			t.Errorf("got exit %d and:\n%s\nwant exit %d and %q", code, report, test.code, test.end)
		}
	}

	report, _ := render(audit.Benchmark{Source: "x"}, []audit.Result{unknown, fail}, true)
	if !strings.Contains(report, "Found  bad [2Jvalue\n") {
		t.Errorf("control characters were kept: %q", report)
	}
	if strings.Index(report, "FAIL") > strings.Index(report, "COULDN'T") {
		t.Error("failures must come first")
	}
}
