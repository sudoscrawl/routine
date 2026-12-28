package report

import (
	"bytes"
	"compress/zlib"
	"crypto/ed25519"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/sudoscrawl/routine/internal/audit"
)

func TestEncode(t *testing.T) {
	if got := encode("é – “€” ž\nहि"); got != "\xe9 \x96 \x93\x80\x94 \x9e ??" {
		t.Errorf("got %q", got)
	}
}

func makePDF(t *testing.T, results []audit.Result) string {
	t.Helper()
	r := New("host", "0", time.Unix(0, 0), audit.Benchmark{Name: "b"}, results)
	data, err := PDF(r, "pump", make(ed25519.PublicKey, ed25519.PublicKeySize), time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	// Join the pages' compressed contents.
	var text strings.Builder
	for _, part := range bytes.Split(data, []byte("stream\n"))[1:] {
		if z, err := zlib.NewReader(bytes.NewReader(part)); err == nil {
			io.Copy(&text, z)
		}
	}
	return text.String()
}

func TestPDF(t *testing.T) {
	text := makePDF(t, []audit.Result{
		{Status: audit.Pass, Check: audit.Check{Area: "usb", Title: "goal1"}},
		{Status: audit.Fail, Detail: "found2", Check: audit.Check{Title: "goal2", Why: "why2", Fix: "fix2"}},
	})
	for _, want := range []string{"Security report: pump", "1 passed, 1 failed", "USB", "goal1", "goal2", "found2", "why2", "fix2", "This PDF is not"} {
		if !strings.Contains(text, want) {
			t.Errorf("the PDF doesn't say %q", want)
		}
	}
	// The totals say "couldn't check" too, but only a heading starts with a capital.
	if strings.Contains(text, "Couldn't check") {
		t.Error("an empty section was kept")
	}
}

func TestPDFKeepsLongText(t *testing.T) {
	var results []audit.Result
	for range 40 {
		results = append(results, audit.Result{Status: audit.Fail, Detail: strings.Repeat("Z", 3000),
			Check: audit.Check{Title: "t", Why: "w", Fix: strings.Repeat("fix ", 200)}})
	}
	if got := strings.Count(makePDF(t, results), "Z"); got != 40*3000 {
		t.Errorf("kept %d of %d characters", got, 40*3000)
	}
}
