package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sudoscrawl/routine/internal/audit"
	"github.com/sudoscrawl/routine/internal/report"
)

func TestVerifyComparesChecks(t *testing.T) {
	builtin, err := audit.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	altered := builtin
	altered.SHA256 = "x"
	custom := altered
	custom.Custom = true

	dir := t.TempDir()
	key, _, err := report.LoadOrCreateKey(filepath.Join(dir, "key"))
	if err != nil {
		t.Fatal(err)
	}
	machines := filepath.Join(dir, "machines.yaml")
	if err := os.WriteFile(machines, []byte("pump: "+report.Fingerprint(report.Public(key))), 0o600); err != nil {
		t.Fatal(err)
	}

	for name, test := range map[string]struct {
		benchmark audit.Benchmark
		version   string
		code      int
		fails     bool
	}{
		"released":      {builtin, version, 0, false},
		"custom":        {custom, version, 0, false},
		"altered":       {altered, version, exitChanged, false},
		"altered, old":  {altered, "0.1.0", exitChanged, false},
		"newer version": {altered, "99.0.0", 0, true},
	} {
		signed, err := report.Sign(report.New("host", test.version, time.Now(), test.benchmark, nil), key)
		if err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(dir, name+".json")
		if err := report.Save(file, signed); err != nil {
			t.Fatal(err)
		}
		code, pdf := 0, file+".pdf"
		command := verifyCommand(&code)
		command.SetArgs([]string{file, "--machines", machines, "--pdf", pdf})
		command.SilenceErrors, command.SilenceUsage = true, true
		if err := command.Execute(); (err != nil) != test.fails || code != test.code {
			t.Errorf("%s: got exit %d, %v", name, code, err)
		}
		if _, err := os.Stat(pdf); (err == nil) != (test.code == 0 && !test.fails) {
			t.Errorf("%s: PDF made: %v", name, err == nil)
		}
	}
}
