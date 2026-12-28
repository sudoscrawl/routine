// Package report signs the result of an audit and verifies it elsewhere.
package report

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	"github.com/sudoscrawl/routine/internal/audit"
)

const format = 1

type Report struct {
	Format    int             `json:"format"`
	Machine   string          `json:"machine"`
	Time      time.Time       `json:"time"`
	Routine   string          `json:"routine"`
	Benchmark audit.Benchmark `json:"benchmark"`
	Summary   Summary         `json:"summary"`
	Checks    []Check         `json:"checks"`
	Key       Key             `json:"key"`
}

type Summary struct {
	Passed  int `json:"passed"`
	Failed  int `json:"failed"`
	Unknown int `json:"unknown"`
}

type Check struct {
	ID     string `json:"id"`
	Area   string `json:"area"`
	Title  string `json:"title"`
	Status string `json:"status"`
	Detail string `json:"detail"`
	Why    string `json:"why"`
	Fix    string `json:"fix"`
}

type Key struct {
	Type      string `json:"type"`
	Algorithm string `json:"algorithm"`
	Public    []byte `json:"public"`
}

// New cleans all text, which also leaves nothing that tools such as jq would
// write differently and so break the signature.
func New(machine, version string, now time.Time, b audit.Benchmark, results []audit.Result) Report {
	b.Name = audit.Clean(b.Name)
	r := Report{Format: format, Machine: audit.Clean(machine), Time: now.UTC().Truncate(time.Second), Routine: version, Benchmark: b}
	for _, result := range results {
		switch result.Status {
		case audit.Pass:
			r.Summary.Passed++
		case audit.Fail:
			r.Summary.Failed++
		case audit.Unknown:
			r.Summary.Unknown++
		}
		c := result.Check
		r.Checks = append(r.Checks, Check{audit.Clean(c.ID), audit.Clean(c.Area), audit.Clean(c.Title), result.Status.String(),
			audit.Clean(result.Detail), audit.Clean(c.Why), audit.Clean(c.Fix)})
	}
	return r
}

// Sign returns the signed file. The signature covers the report without any
// spacing, so the file can be reformatted.
func Sign(r Report, key ed25519.PrivateKey) ([]byte, error) {
	r.Key = Key{"file", "ed25519", Public(key)}
	var body bytes.Buffer
	encoder := json.NewEncoder(&body)
	encoder.SetEscapeHTML(false) // jq would undo the escapes
	if err := encoder.Encode(r); err != nil {
		return nil, err
	}
	raw := bytes.TrimSpace(body.Bytes())
	var out bytes.Buffer
	if err := json.Indent(&out, envelope(raw, ed25519.Sign(key, raw)), "", "  "); err != nil {
		return nil, err
	}
	out.WriteByte('\n')
	return out.Bytes(), nil
}

func decode(s string) ([]byte, error) { return base64.StdEncoding.Strict().DecodeString(s) }

func envelope(report, signature []byte) []byte {
	return fmt.Appendf(nil, `{"report":%s,"signature":"%s"}`, report, base64.StdEncoding.EncodeToString(signature))
}

// Save never overwrites. Only the owner can read the file, because it lists
// the machine's weaknesses.
func Save(file string, data []byte) error {
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%s already exists", file)
	}
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	// Sync, because the next step is often pulling out the USB stick.
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		os.Remove(file)
		return err
	}
	return nil
}
