package audit

import (
	"bufio"
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const aptLists = "/var/lib/apt/lists"

var errNoLists = errors.New("No package lists found on this machine.")

type question = func(system, Check) (bool, string, error)

// patch limits a check to the systems whose package files routine can read.
func patch(next question) question {
	return func(s system, c Check) (bool, string, error) {
		data, err := s.read("/etc/os-release")
		if err != nil {
			return false, "", err
		}
		for line := range strings.Lines(data) {
			if id, ok := strings.CutPrefix(strings.TrimSpace(line), "ID="); ok {
				if id = strings.Trim(id, `"'`); id == "debian" || id == "ubuntu" {
					return next(s, c)
				}
			}
		}
		return false, "", errors.New("Patch checks support only Debian and Ubuntu.")
	}
}

// stanzas reads the "Key: value" blocks used by dpkg and apt. Keys are lower
// case. The map is reused, so fn must not keep it.
func stanzas(r io.Reader, fn func(map[string]string)) error {
	fields := map[string]string{}
	flush := func() {
		if len(fields) > 0 {
			fn(fields)
			clear(fields)
		}
	}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(nil, 16<<20)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			flush()
		} else if line[0] != ' ' && line[0] != '\t' && line[0] != '#' {
			if key, value, ok := strings.Cut(line, ":"); ok {
				fields[strings.ToLower(key)] = strings.TrimSpace(value)
			}
		}
	}
	flush()
	return scanner.Err()
}

func (s system) stanzas(file string, fn func(map[string]string)) error {
	f, err := os.Open(s.path(file))
	if err != nil {
		return err
	}
	defer f.Close()
	return stanzas(f, fn)
}

type release struct {
	prefix    string // shared by the names of the package lists it describes
	official  bool
	automatic bool // false for backports, which apt doesn't offer by default
	date      time.Time
}

func (s system) releases() ([]release, error) {
	names, err := s.list(aptLists)
	if err != nil {
		return nil, err
	}
	var all []release
	for _, name := range names {
		prefix, ok := strings.CutSuffix(name, "_InRelease")
		if !ok {
			if prefix, ok = strings.CutSuffix(name, "_Release"); !ok {
				continue
			}
		}
		r := release{prefix: prefix + "_", automatic: true}
		var dateErr error
		err := s.stanzas(path.Join(aptLists, name), func(f map[string]string) {
			if f["date"] == "" {
				return // a signature block
			}
			r.official = f["origin"] == "Debian" || f["origin"] == "Ubuntu"
			r.automatic = f["notautomatic"] != "yes"
			r.date, dateErr = time.Parse("Mon, 2 Jan 2006 15:04:05 MST", f["date"])
		})
		if err != nil {
			return nil, err
		}
		if dateErr != nil || r.date.IsZero() {
			return nil, fmt.Errorf("Can't find the date in %s.", path.Join(aptLists, name))
		}
		all = append(all, r)
	}
	if !slices.ContainsFunc(all, func(r release) bool { return r.official }) {
		return nil, errNoLists
	}
	return all, nil
}

func packageListsMaxAge(s system, c Check) (bool, string, error) {
	releases, err := s.releases()
	if err != nil {
		return false, "", err
	}
	// Main archives are rarely republished, so the newest list shows the age.
	var newest time.Time
	for _, r := range releases {
		if r.official && r.date.After(newest) {
			newest = r.date
		}
	}
	age := int(s.now.Sub(newest).Hours() / 24)
	if s.now.Before(newest.Add(-24 * time.Hour)) {
		return false, "", fmt.Errorf("Package information is dated %s, so this machine's clock is wrong.", newest.Format(time.DateOnly))
	}
	return age < parseDays(c.Expect), fmt.Sprintf("Package information is %d days old (%s)", age, newest.Format(time.DateOnly)), nil
}

type installedPackage struct{ name, version, arch string }

// packages returns installed packages, and the names of half-installed ones.
func (s system) packages() (installed []installedPackage, broken []string, err error) {
	const file = "/var/lib/dpkg/status"
	err = s.stanzas(file, func(f map[string]string) {
		status := strings.Fields(f["status"])
		if len(status) != 3 {
			broken = append(broken, f["package"])
			return
		}
		switch status[2] {
		case "not-installed", "config-files":
			return
		case "installed":
			if status[1] == "ok" {
				break
			}
			fallthrough
		default:
			broken = append(broken, f["package"])
		}
		installed = append(installed, installedPackage{f["package"], f["version"], f["architecture"]})
	})
	if err == nil && len(installed) == 0 {
		err = fmt.Errorf("No installed packages found in %s.", file)
	}
	return installed, broken, err
}

func outdatedPackages(s system, _ Check) (bool, string, error) {
	installed, _, err := s.packages()
	if err != nil {
		return false, "", err
	}
	releases, err := s.releases()
	if err != nil {
		return false, "", err
	}
	names, err := s.list(aptLists)
	if err != nil {
		return false, "", err
	}
	byName := map[string][]int{}
	for i, p := range installed {
		byName[p.name] = append(byName[p.name], i)
	}
	newest := make([]string, len(installed))
	official := false
	for _, name := range names {
		if _, ext, ok := strings.Cut(name, "_Packages."); ok && slices.Contains([]string{"gz", "xz", "lz4", "bz2", "zst", "lzma"}, ext) {
			return false, "", errors.New("The package lists are compressed, and routine can't read them.")
		}
		if !strings.HasSuffix(name, "_Packages") {
			continue
		}
		from := release{automatic: true}
		for _, r := range releases {
			if strings.HasPrefix(name, r.prefix) && len(r.prefix) > len(from.prefix) {
				from = r
			}
		}
		if !from.automatic {
			continue
		}
		official = official || from.official
		err := s.stanzas(path.Join(aptLists, name), func(f map[string]string) {
			for _, i := range byName[f["package"]] {
				arch := f["architecture"]
				if arch != installed[i].arch && arch != "all" && installed[i].arch != "all" {
					continue
				}
				if compareVersions(f["version"], cmp.Or(newest[i], installed[i].version)) > 0 {
					newest[i] = f["version"]
				}
			}
		})
		if err != nil {
			return false, "", err
		}
	}
	if !official {
		return false, "", errNoLists
	}
	var outdated []string
	for i, p := range installed {
		if newest[i] != "" {
			outdated = append(outdated, fmt.Sprintf("%s (%s, newest is %s)", p.name, p.version, newest[i]))
		}
	}
	return len(outdated) > 0, summarize("Outdated", outdated), nil
}

func halfInstalledPackages(s system, _ Check) (bool, string, error) {
	_, broken, err := s.packages()
	return len(broken) > 0, summarize("Not fully installed", broken), err
}

func summarize(label string, items []string) string {
	const shown = 3
	if len(items) <= shown {
		return fmt.Sprintf("%s: %s", label, strings.Join(items, ", "))
	}
	return fmt.Sprintf("%s: %s and %d more", label, strings.Join(items[:shown], ", "), len(items)-shown)
}

func restartPending(s system, _ Check) (bool, string, error) {
	for _, file := range []string{"/run/reboot-required", "/var/run/reboot-required"} {
		if ok, err := s.exists(file); ok || err != nil {
			return ok, file + " exists", err
		}
	}
	// Not every system writes that file, so look for a newer kernel too.
	data, err := s.read("/proc/sys/kernel/osrelease")
	if err != nil {
		return false, "", err
	}
	running := strings.TrimSpace(data)
	flavor := running[strings.LastIndex(running, "-")+1:]
	names, err := s.list("/boot")
	if err != nil {
		return false, "", err
	}
	for _, name := range names {
		kernel, ok := strings.CutPrefix(name, "vmlinuz-")
		if ok && strings.HasSuffix(kernel, "-"+flavor) && compareVersions(kernel, running) > 0 {
			return true, fmt.Sprintf("Running kernel %s, but %s is installed", running, kernel), nil
		}
	}
	return false, "No restart pending", nil
}

var (
	aptBlockComment = regexp.MustCompile(`(?s)/\*.*?\*/`)
	aptLineComment  = regexp.MustCompile(`(?m)^\s*(//|#).*$`)
	aptInsecure     = regexp.MustCompile(`(?i)\b(AllowUnauthenticated|AllowInsecureRepositories|AllowWeakRepositories)\s+"?(true|yes|on|1|with|enable)\b`)
	trustedSource   = regexp.MustCompile(`(?mi)^\s*deb(-src)?\s+\[[^\]]*\btrusted\s*=\s*(yes|true|1)\b`)
)

func packageSignaturesIgnored(s system, _ Check) (bool, string, error) {
	const conf, sources = "/etc/apt/apt.conf.d", "/etc/apt/sources.list.d"
	files := []string{"/etc/apt/apt.conf", "/etc/apt/sources.list"}
	for _, dir := range []string{conf, sources} {
		names, err := s.list(dir)
		if err != nil {
			return false, "", err
		}
		for _, name := range names {
			files = append(files, path.Join(dir, name))
		}
	}
	for _, file := range files {
		ext := path.Ext(file)
		inConf := path.Dir(file) == conf || file == "/etc/apt/apt.conf"
		if inConf && ext != "" && ext != ".conf" || !inConf && ext != ".list" && ext != ".sources" {
			continue // apt skips these too
		}
		data, err := s.readOptional(file)
		if err != nil {
			return false, "", err
		}
		ignored := ""
		switch {
		case inConf:
			data = aptLineComment.ReplaceAllString(aptBlockComment.ReplaceAllString(data, ""), "")
			if m := aptInsecure.FindStringSubmatch(data); m != nil {
				ignored = m[1]
			}
		case ext == ".list":
			if trustedSource.MatchString(data) {
				ignored = "trusted=yes"
			}
		default:
			err = stanzas(strings.NewReader(data), func(f map[string]string) {
				if slices.Contains([]string{"yes", "true", "1"}, strings.ToLower(f["trusted"])) && !strings.EqualFold(f["enabled"], "no") {
					ignored = "Trusted: " + f["trusted"]
				}
			})
			if err != nil {
				return false, "", err
			}
		}
		if ignored != "" {
			return true, fmt.Sprintf("%s (%s)", ignored, file), nil
		}
	}
	return false, "Package signatures are checked", nil
}

// compareVersions follows dpkg's ordering rules.
func compareVersions(a, b string) int {
	epochA, upstreamA, revisionA := splitVersion(a)
	epochB, upstreamB, revisionB := splitVersion(b)
	return cmp.Or(cmp.Compare(epochA, epochB), compareParts(upstreamA, upstreamB), compareParts(revisionA, revisionB))
}

func splitVersion(v string) (epoch int, upstream, revision string) {
	if before, after, ok := strings.Cut(v, ":"); ok {
		epoch, _ = strconv.Atoi(before)
		v = after
	}
	if i := strings.LastIndex(v, "-"); i >= 0 {
		return epoch, v[:i], v[i+1:]
	}
	return epoch, v, ""
}

func compareParts(a, b string) int {
	isDigit := func(s string) bool { return s != "" && s[0] >= '0' && s[0] <= '9' }
	// "~" sorts before the end, then letters, then everything else.
	order := func(s string) int {
		switch {
		case s == "" || isDigit(s):
			return 0
		case s[0] == '~':
			return -1
		case s[0] >= 'A' && s[0] <= 'Z' || s[0] >= 'a' && s[0] <= 'z':
			return int(s[0])
		}
		return int(s[0]) + 256
	}
	digits := func(s string) (number, rest string) {
		i := 0
		for isDigit(s[i:]) {
			i++
		}
		return strings.TrimLeft(s[:i], "0"), s[i:]
	}
	for a != "" || b != "" {
		for a != "" && !isDigit(a) || b != "" && !isDigit(b) {
			if d := cmp.Compare(order(a), order(b)); d != 0 {
				return d
			}
			a, b = a[1:], b[1:] // equal order means both have a character
		}
		var numberA, numberB string
		numberA, a = digits(a)
		numberB, b = digits(b)
		if d := cmp.Or(cmp.Compare(len(numberA), len(numberB)), cmp.Compare(numberA, numberB)); d != 0 {
			return d
		}
	}
	return 0
}
