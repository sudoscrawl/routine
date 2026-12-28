package report

import (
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
