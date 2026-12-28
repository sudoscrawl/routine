// Package audit checks a Linux machine by reading its files. It never runs
// programs, uses the network or changes anything.
package audit

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
)

type Status int

const (
	Pass Status = iota
	Fail
	Unknown
)

func (s Status) String() string { return [...]string{"passed", "failed", "unknown"}[s] }

type Result struct {
	Check  Check
	Status Status
	// Detail is what was found, or the reason the check couldn't be done.
	Detail    string
	NeedsRoot bool
}

type expectation int

const (
	text expectation = iota
	yesNo
	days
)

// checkType answers a yes/no question with ask, or judges a value with judge.
type checkType struct {
	field  string // the extra field this type requires
	expect expectation
	ask    func(system, Check) (yes bool, found string, err error)
	judge  func(system, Check) (pass bool, found string, err error)
}

var checkTypes map[string]checkType

func init() {
	checkTypes = map[string]checkType{
		"extra_uid0_users":           {expect: yesNo, ask: extraUID0Users},
		"empty_passwords":            {expect: yesNo, ask: emptyPasswords},
		"login_defs_max_days":        {expect: days, field: "option", judge: loginDefsMaxDays},
		"sshd_option":                {expect: text, field: "option", judge: sshdOption},
		"service_enabled":            {expect: yesNo, field: "units", ask: serviceEnabled},
		"listening_port":             {expect: yesNo, field: "port", ask: listeningPort},
		"module_blocked":             {expect: yesNo, field: "module", ask: moduleBlocked},
		"module_loaded":              {expect: yesNo, field: "module", ask: moduleLoaded},
		"usb_authorized_by_default":  {expect: yesNo, ask: usbAuthorizedByDefault},
		"package_lists_max_age_days": {expect: days, judge: patch(packageListsMaxAge)},
		"outdated_packages":          {expect: yesNo, ask: patch(outdatedPackages)},
		"half_installed_packages":    {expect: yesNo, ask: patch(halfInstalledPackages)},
		"restart_pending":            {expect: yesNo, ask: patch(restartPending)},
		"package_signatures_ignored": {expect: yesNo, ask: patch(packageSignaturesIgnored)},
	}
}

func Run(b Benchmark) []Result {
	return run(system{"/", time.Now()}, b.Checks)
}

func run(s system, checks []Check) []Result {
	var results []Result
	for _, c := range checks {
		kind := checkTypes[c.Type]
		var ok bool
		var detail string
		var err error
		if kind.ask != nil {
			var yes bool
			yes, detail, err = kind.ask(s, c)
			ok = yes == (c.Expect == "yes")
		} else {
			ok, detail, err = kind.judge(s, c)
		}
		r := Result{Check: c, Status: Fail, Detail: detail}
		if err != nil {
			r.Status, r.Detail = Unknown, reason(err)
			r.NeedsRoot = errors.Is(err, fs.ErrPermission)
		} else if ok {
			r.Status = Pass
		}
		results = append(results, r)
	}
	return results
}

func reason(err error) string {
	var pathErr *fs.PathError
	if !errors.As(err, &pathErr) {
		return err.Error()
	}
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Sprintf("Can't read %s: no such file.", pathErr.Path)
	}
	return fmt.Sprintf("Can't read %s: %s.", pathErr.Path, pathErr.Err)
}

// system is the machine being checked. Tests point root at a folder.
type system struct {
	root string
	now  time.Time
}

func (s system) path(p string) string { return filepath.Join(s.root, p) }

func (s system) read(p string) (string, error) {
	data, err := os.ReadFile(s.path(p))
	return string(data), err
}

// readOptional treats a missing file as an empty one.
func (s system) readOptional(p string) (string, error) {
	data, err := s.read(p)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	return data, err
}

// list returns sorted names, and none for a missing folder. filepath.Glob is
// not used because it hides folders that can't be read.
func (s system) list(dir string) ([]string, error) {
	entries, err := os.ReadDir(s.path(dir))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names, err
}

func (s system) exists(p string) (bool, error) {
	_, err := os.Lstat(s.path(p))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

func parseDays(value string) int {
	n, _ := strconv.Atoi(value) // validated when the benchmark was loaded
	return n
}

// Clean keeps text from the machine on one line and free of terminal codes,
// so a crafted file can't fake a line of the report.
func Clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return ' '
		}
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)
}
