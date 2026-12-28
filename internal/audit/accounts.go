package audit

import (
	"fmt"
	"path"
	"strconv"
	"strings"
)

func (s system) passwd() ([][]string, error) {
	data, err := s.read("/etc/passwd")
	if err != nil {
		return nil, err
	}
	var users [][]string
	for line := range strings.Lines(data) {
		line = strings.TrimRight(line, "\n")
		if line == "" || line[0] == '#' {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) != 7 {
			return nil, fmt.Errorf("Can't understand this line in /etc/passwd: %s", line)
		}
		users = append(users, fields)
	}
	if len(users) == 0 {
		return nil, fmt.Errorf("/etc/passwd is empty.")
	}
	return users, nil
}

func extraUID0Users(s system, _ Check) (bool, string, error) {
	users, err := s.passwd()
	if err != nil {
		return false, "", err
	}
	var extra []string
	for _, u := range users {
		uid, err := strconv.ParseUint(u[2], 10, 32)
		if err != nil {
			return false, "", fmt.Errorf("Can't understand the user ID of %s in /etc/passwd.", u[0])
		}
		if uid == 0 && u[0] != "root" {
			extra = append(extra, u[0])
		}
	}
	return len(extra) > 0, "UID 0 is also used by: " + strings.Join(extra, ", "), nil
}

func emptyPasswords(s system, _ Check) (bool, string, error) {
	users, err := s.passwd()
	if err != nil {
		return false, "", err
	}
	var empty []string
	for _, u := range users {
		if u[1] == "" {
			empty = append(empty, u[0])
		}
	}
	shadow, err := s.read("/etc/shadow")
	if err != nil && len(empty) == 0 {
		return false, "", err
	}
	for line := range strings.Lines(shadow) {
		if f := strings.Split(line, ":"); len(f) > 1 && f[1] == "" {
			empty = append(empty, f[0])
		}
	}
	return len(empty) > 0, "No password on: " + strings.Join(empty, ", "), nil
}

func loginDefsMaxDays(s system, c Check) (bool, string, error) {
	data, err := s.read("/etc/login.defs")
	if err != nil {
		return false, "", err
	}
	value := ""
	for line := range strings.Lines(data) {
		if f := strings.Fields(line); len(f) > 1 && f[0] == c.Option {
			value = f[1]
		}
	}
	if value == "" {
		return false, c.Option + " isn't set in /etc/login.defs", nil
	}
	n, err := strconv.Atoi(value)
	if err != nil {
		return false, "", fmt.Errorf("Can't understand %s %s in /etc/login.defs.", c.Option, value)
	}
	return n >= 0 && n <= parseDays(c.Expect), fmt.Sprintf("%s %d (/etc/login.defs)", c.Option, n), nil
}

const sshdConfig = "/etc/ssh/sshd_config"

// What OpenSSH uses when an option isn't set.
var sshdDefaults = map[string]string{
	"permitrootlogin":        "prohibit-password",
	"permitemptypasswords":   "no",
	"passwordauthentication": "yes",
	"x11forwarding":          "no",
	"maxauthtries":           "6",
}

// shortcut: options passed on sshd's command line are not seen; read its unit file if sites use them.
func sshdOption(s system, c Check) (bool, string, error) {
	hasConfig, err := s.exists(sshdConfig)
	if err != nil {
		return false, "", err
	}
	if !hasConfig {
		for _, p := range []string{"/usr/sbin/sshd", "/usr/bin/sshd", "/usr/local/sbin/sshd"} {
			if installed, err := s.exists(p); err != nil {
				return false, "", err
			} else if installed {
				return false, "", fmt.Errorf("SSH is installed, but %s is missing.", sshdConfig)
			}
		}
		return true, "SSH isn't installed", nil
	}
	scan := sshdScan{system: s, option: c.Option}
	if err := scan.file(sshdConfig, false, 0); err != nil {
		return false, "", err
	}
	if scan.matchFile != "" {
		return false, "", fmt.Errorf("A Match block in %s sets %s for some connections.", scan.matchFile, c.Option)
	}
	if scan.foundIn == "" {
		value, ok := sshdDefaults[strings.ToLower(c.Option)]
		if !ok {
			return false, "", fmt.Errorf("%s isn't set, and routine doesn't know its default.", c.Option)
		}
		return strings.EqualFold(value, c.Expect), fmt.Sprintf("%s isn't set, so SSH uses %q", c.Option, value), nil
	}
	return strings.EqualFold(scan.value, c.Expect), fmt.Sprintf("%s %s (%s)", c.Option, scan.value, scan.foundIn), nil
}

type sshdScan struct {
	system
	option    string
	value     string
	foundIn   string // SSH keeps the first value it reads
	matchFile string
}

func (s *sshdScan) file(name string, inMatch bool, depth int) error {
	if depth > 16 {
		return fmt.Errorf("Too many nested Include lines in %s.", name)
	}
	data, err := s.read(name)
	if err != nil {
		return err
	}
	for line := range strings.Lines(data) {
		words := sshdWords(line)
		if len(words) == 0 {
			continue
		}
		switch {
		case strings.EqualFold(words[0], "Match"):
			inMatch = true
		case strings.EqualFold(words[0], "Include"):
			for _, pattern := range words[1:] {
				if err := s.include(pattern, inMatch, depth); err != nil {
					return err
				}
			}
		case strings.EqualFold(words[0], s.option):
			if len(words) < 2 {
				return fmt.Errorf("%s has no value in %s.", s.option, name)
			}
			if inMatch {
				s.matchFile = name
			} else if s.foundIn == "" {
				s.value, s.foundIn = words[1], name
			}
		}
	}
	return nil
}

func (s *sshdScan) include(pattern string, inMatch bool, depth int) error {
	if !path.IsAbs(pattern) {
		pattern = path.Join("/etc/ssh", pattern)
	}
	dir, base := path.Split(pattern)
	if strings.ContainsAny(dir, "*?[") {
		return fmt.Errorf("Can't follow this SSH Include: %s", pattern)
	}
	names, err := s.list(dir)
	if err != nil {
		return err
	}
	for _, name := range names {
		if name[0] == '.' && base[0] != '.' {
			continue
		}
		matched, err := path.Match(base, name)
		if err != nil {
			return fmt.Errorf("Can't follow this SSH Include: %s", pattern)
		}
		if matched {
			if err := s.file(path.Join(dir, name), inMatch, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// sshdWords splits "Keyword value", "Keyword=value" and quoted values.
func sshdWords(line string) []string {
	line = strings.TrimSpace(line)
	if i := strings.IndexAny(line, " \t="); i > 0 {
		line = line[:i] + " " + strings.TrimLeft(line[i:], " \t=")
	}
	words := strings.Fields(strings.ReplaceAll(line, `"`, ""))
	for i, w := range words {
		if w[0] == '#' {
			return words[:i]
		}
	}
	return words
}
