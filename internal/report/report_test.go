package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sudoscrawl/routine/internal/audit"
)

func signed(t *testing.T, keyFile string) (file []byte, fingerprint string) {
	t.Helper()
	key, _, err := LoadOrCreateKey(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	r := New("pump", "0", time.Unix(0, 0), audit.Benchmark{Name: "b"}, []audit.Result{
		{Status: audit.Pass},
		{Status: audit.Fail, Detail: "<a> & \"b\"\u2028\x7f\xff é"},
	})
	file, err = Sign(r, key)
	if err != nil {
		t.Fatal(err)
	}
	return file, Fingerprint(Public(key))
}

func TestKeyIsNeverReplaced(t *testing.T) {
	file := filepath.Join(t.TempDir(), "routine", "key")
	first, created, err := LoadOrCreateKey(file)
	if err != nil || !created {
		t.Fatal(created, err)
	}
	second, created, err := LoadOrCreateKey(file)
	if err != nil || created || !first.Equal(second) {
		t.Fatal("the key changed", created, err)
	}
	if info, _ := os.Stat(file); info.Mode().Perm() != 0o600 {
		t.Errorf("mode is %v", info.Mode())
	}
	if left, _ := os.ReadDir(filepath.Dir(file)); len(left) != 1 {
		t.Errorf("temporary files were left: %v", left)
	}
	os.WriteFile(file, []byte("oops"), 0o600)
	if _, _, err := LoadOrCreateKey(file); err == nil || !strings.Contains(err.Error(), "it is damaged") {
		t.Errorf("damaged key gave %v", err)
	}
	if data, _ := os.ReadFile(file); string(data) != "oops" {
		t.Error("the damaged key was replaced")
	}
}

func TestSaveNeverOverwrites(t *testing.T) {
	file := filepath.Join(t.TempDir(), "r.json")
	if err := Save(file, []byte("a")); err != nil {
		t.Fatal(err)
	}
	if err := Save(file, []byte("b")); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("got %v", err)
	}
	if data, _ := os.ReadFile(file); string(data) != "a" {
		t.Error("the report was overwritten")
	}
}

func TestVerify(t *testing.T) {
	file, fingerprint := signed(t, filepath.Join(t.TempDir(), "key"))
	var compact bytes.Buffer
	if err := json.Compact(&compact, file); err != nil {
		t.Fatal(err)
	}
	for _, data := range [][]byte{file, compact.Bytes()} {
		r, key, err := Verify(data)
		if err != nil || Fingerprint(key) != fingerprint || r.Summary != (Summary{1, 1, 0}) || r.Machine != "pump" {
			t.Errorf("got %+v, %v", r, err)
		}
	}

	text := compact.String()
	replace := func(old, new string) string {
		if !strings.Contains(text, old) {
			t.Fatalf("%q isn't in the report", old)
		}
		return strings.Replace(text, old, new, 1)
	}
	for name, test := range map[string]struct {
		data string
		want error
	}{
		"status":           {replace(`"failed","detail"`, `"passed","detail"`), ErrChanged},
		"time":             {replace("1970", "2026"), ErrChanged},
		"public key":       {replace(`"public":"`, `"public":"AAAA`), ErrChanged},
		"signature":        {replace(`"signature":"`, `"signature":"AAAA`), ErrChanged},
		"signature breaks": {replace(`"signature":"`, `"signature":"\n`), ErrChanged},
		"empty signature":  {text[:strings.Index(text, `"signature"`)] + `"signature":""}`, ErrChanged},
		"extra field":      {replace(`{"report"`, `{"note":"ok","report"`), ErrChanged},
		"second report":    {replace(`{"report"`, `{"report":{},"report"`), ErrChanged},
		"other case":       {replace(`{"report"`, `{"Report":{},"report"`), ErrChanged},
		"empty report":     {`{"report":{},"signature":""}`, ErrChanged},
		"no signature":     {`{"report":{}}`, ErrNotReport},
		"list":             {"[]", ErrNotReport},
		"cut short":        {text[:len(text)-9], ErrNotReport},
		"empty file":       {"", ErrNotReport},
	} {
		if _, _, err := Verify([]byte(test.data)); !errors.Is(err, test.want) {
			t.Errorf("%s: got %v, want %v", name, err, test.want)
		}
	}
}

func TestMachines(t *testing.T) {
	file := filepath.Join(t.TempDir(), "machines.yaml")
	const fp = "7f3a 91c4 0be2 55d0 a81e 3c69 f702 4b1d"
	load := func(content string) (Machines, error) {
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return LoadMachines(file)
	}
	for _, written := range []string{fp, strings.ToUpper(fp), strings.ReplaceAll(fp, " ", "")} {
		if m, err := load("pump: " + written); err != nil || m[plain(fp)] != "pump" {
			t.Errorf("%s: got %v, %v", written, m, err)
		}
	}
	// All digits must not be read as a number.
	digits := strings.Repeat("0123", 8)
	if m, err := load("pump: " + digits); err != nil || m[digits] != "pump" {
		t.Errorf("got %v, %v", m, err)
	}
	for content, want := range map[string]string{
		"":                            "lists no machines",
		"pump: 7f3a":                  "must be 32 characters",
		"a: " + fp + "\nb: " + fp:     `"a" and "b" have the same fingerprint`,
		"a: " + fp + "\na: " + digits: "already defined",
	} {
		if _, err := load(content); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want %q", content, err, want)
		}
	}
}
