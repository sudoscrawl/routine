package report

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/sudoscrawl/routine/internal/audit"
)

var (
	ErrNotReport = errors.New("not a routine report")
	ErrChanged   = errors.New("changed after signing")
)

// Verify returns the report and its signing key. The key still has to be
// looked up in the list of known machines: anyone can sign with their own.
func Verify(data []byte) (Report, ed25519.PublicKey, error) {
	var file struct {
		Report    json.RawMessage `json:"report"`
		Signature *string         `json:"signature"`
	}
	if json.Unmarshal(data, &file) != nil || file.Report == nil || file.Signature == nil {
		return Report{}, nil, ErrNotReport
	}
	var raw, whole bytes.Buffer
	if err := errors.Join(json.Compact(&raw, file.Report), json.Compact(&whole, data)); err != nil {
		return Report{}, nil, err
	}
	signature, err := decode(*file.Signature)
	// Rebuilding the file catches anything added outside the signed part, such
	// as a second "report" that another program might read instead.
	if err != nil || !bytes.Equal(whole.Bytes(), envelope(raw.Bytes(), signature)) {
		return Report{}, nil, ErrChanged
	}
	var r Report
	if json.Unmarshal(raw.Bytes(), &r) != nil || len(r.Key.Public) != ed25519.PublicKeySize {
		return Report{}, nil, ErrChanged
	}
	if !ed25519.Verify(r.Key.Public, raw.Bytes(), signature) {
		return Report{}, nil, ErrChanged
	}
	if r.Format != format {
		return Report{}, nil, fmt.Errorf("This report uses format %d, which this version of routine can't read.", r.Format)
	}
	return r, r.Key.Public, nil
}

var fingerprintForm = regexp.MustCompile(`^[0-9a-f]{32}$`)

func plain(fingerprint string) string {
	return strings.ToLower(strings.Join(strings.Fields(fingerprint), ""))
}

// Machines maps the fingerprints someone recorded to machine names.
type Machines map[string]string

func LoadMachines(file string) (Machines, error) {
	data, err := audit.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var listed map[string]string
	if err := yaml.Unmarshal(data, &listed); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	if len(listed) == 0 {
		return nil, fmt.Errorf("%s lists no machines", file)
	}
	machines := Machines{}
	for name, fingerprint := range listed {
		key := plain(fingerprint)
		if !fingerprintForm.MatchString(key) {
			return nil, fmt.Errorf("%s: the fingerprint of %q must be 32 characters, using only 0-9 and a-f", file, name)
		}
		if other, ok := machines[key]; ok {
			return nil, fmt.Errorf("%s: %q and %q have the same fingerprint", file, min(name, other), max(name, other))
		}
		machines[key] = name
	}
	return machines, nil
}

func (m Machines) Name(key ed25519.PublicKey) (string, bool) {
	name, ok := m[plain(Fingerprint(key))]
	return name, ok
}
