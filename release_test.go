package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckRelease(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("needs ssh-keygen")
	}
	repo := t.TempDir()
	write := func(file, content string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(content), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	keygen := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ssh-keygen", args...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	script, err := os.ReadFile("check-release.sh")
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(repo, "check-release.sh"), string(script))
	ours, theirs := filepath.Join(repo, "release-key"), filepath.Join(repo, "other-key")
	keygen("-q", "-t", "ed25519", "-N", "", "-f", ours)
	keygen("-q", "-t", "ed25519", "-N", "", "-f", theirs)

	release := func(key, program, listed string) string {
		dir := t.TempDir()
		write(filepath.Join(dir, "routine"), program)
		sums := filepath.Join(dir, "SHA256SUMS")
		write(sums, fmt.Sprintf("# routine 1.2.3\n%x  %s\n", sha256.Sum256([]byte(program)), listed))
		keygen("-q", "-Y", "sign", "-f", key, "-n", "routine-release", sums)
		return dir
	}
	good := release(ours, "program", "routine")
	edited := release(ours, "program", "routine")
	write(filepath.Join(edited, "routine"), "Program")
	relisted := release(ours, "program", "routine")
	write(filepath.Join(relisted, "SHA256SUMS"), "# routine 9\n")
	resigned := release(theirs, "Program", "routine")
	write(filepath.Join(resigned, "release-key.pub"), "planted")
	unlisted := release(ours, "program", "notes")
	incomplete := release(ours, "program", "routine")
	os.Remove(filepath.Join(incomplete, "SHA256SUMS.sig"))

	for _, test := range []struct {
		name, dir string
		code      int
		want      string
	}{
		{"good", good, 0, "OK  routine is the released version 1.2.3.\n"},
		{"edited program", edited, 1, "ALTERED"},
		{"edited list", relisted, 1, "ALTERED"},
		{"signed with another key", resigned, 1, "ALTERED"},
		{"not in the list", unlisted, 1, "ALTERED"},
		{"no signature", incomplete, 3, "has no SHA256SUMS.sig"},
	} {
		command := exec.Command(filepath.Join(repo, "check-release.sh"), test.dir)
		out, _ := command.CombinedOutput()
		if code := command.ProcessState.ExitCode(); code != test.code || !strings.Contains(string(out), test.want) {
			t.Errorf("%s: got exit %d, %s", test.name, code, out)
		}
	}
}
