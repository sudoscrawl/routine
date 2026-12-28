package audit

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strconv"

	"go.yaml.in/yaml/v3"
)

//go:embed benchmark.yaml
var builtin []byte

// Check says what to read and what to expect. It can't hold commands.
type Check struct {
	ID     string `yaml:"id"`
	Area   string `yaml:"area"`
	Title  string `yaml:"title"`
	Type   string `yaml:"type"`
	Expect string `yaml:"expect"`
	Why    string `yaml:"why"`
	Fix    string `yaml:"fix"`

	Option string   `yaml:"option"`
	Units  []string `yaml:"units"`
	Inetd  []string `yaml:"inetd"`
	Module string   `yaml:"module"`
	Port   uint16   `yaml:"port"`
}

type Benchmark struct {
	Name   string  `json:"name"`
	Custom bool    `json:"custom"`
	SHA256 string  `json:"sha256"`
	Checks []Check `json:"-"`
}

// releasedChecks holds the fingerprint of every built-in set ever released, so
// old reports still verify. Add to it when benchmark.yaml changes.
var releasedChecks = []string{
	"fc7127439ccaab05038c88a5e923a321589d584eea3b288c041e33ba305ae0bf", // routine-linux v1
}

func (b Benchmark) Released() bool { return slices.Contains(releasedChecks, b.SHA256) }

func (b Benchmark) String() string {
	if b.Custom {
		return fmt.Sprintf("%s (custom, sha256 %s)", b.Name, b.SHA256)
	}
	return b.Name + " (built in)"
}

func Builtin() (Benchmark, error) {
	checks, err := parse(builtin)
	return Benchmark{"routine-linux v1", false, hash(builtin), checks}, err
}

func Load(path string) (Benchmark, error) {
	data, err := ReadFile(path)
	if err != nil {
		return Benchmark{}, err
	}
	checks, err := parse(data)
	if err != nil {
		return Benchmark{}, fmt.Errorf("%s: %w", path, err)
	}
	return Benchmark{path, true, hash(data), checks}, nil
}

func hash(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

// ReadFile is os.ReadFile with errors a person can act on.
func ReadFile(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("Can't read %s: no such file", path)
	}
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		return nil, fmt.Errorf("Can't read %s: %w", path, pathErr.Err)
	}
	return data, err
}

func parse(data []byte) ([]Check, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	var checks []Check
	if err := decoder.Decode(&checks); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(checks) == 0 {
		return nil, errors.New("no checks found")
	}
	// Without this, checks after a "---" line would be skipped silently.
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, errors.New("expected a single list of checks")
	}
	seen := map[string]bool{}
	for i, c := range checks {
		if c.ID == "" {
			return nil, fmt.Errorf("check number %d has no id", i+1)
		}
		if seen[c.ID] {
			return nil, fmt.Errorf("check %q appears twice", c.ID)
		}
		seen[c.ID] = true
		if err := c.validate(); err != nil {
			return nil, fmt.Errorf("check %q %w", c.ID, err)
		}
	}
	return checks, nil
}

func (c Check) validate() error {
	kind, ok := checkTypes[c.Type]
	if !ok {
		return fmt.Errorf("has unknown type %q", c.Type)
	}
	present := map[string]bool{
		"area": c.Area != "", "title": c.Title != "", "expect": c.Expect != "", "why": c.Why != "", "fix": c.Fix != "",
		"option": c.Option != "", "units": len(c.Units) > 0, "module": c.Module != "", "port": c.Port != 0,
	}
	for _, field := range []string{"area", "title", "expect", "why", "fix", kind.field} {
		if field != "" && !present[field] {
			return fmt.Errorf("has no %s", field)
		}
	}
	switch kind.expect {
	case yesNo:
		if c.Expect != "yes" && c.Expect != "no" {
			return fmt.Errorf("expects %q, but must expect yes or no", c.Expect)
		}
	case days:
		if n, err := strconv.Atoi(c.Expect); err != nil || n < 1 {
			return fmt.Errorf("expects %q, but must expect a number of days", c.Expect)
		}
	}
	return nil
}
