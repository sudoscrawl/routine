package audit

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Folders systemd loads units from, in order of precedence.
var unitDirs = []string{
	"/etc/systemd/system", "/run/systemd/system", "/run/systemd/generator",
	"/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system",
	"/run/systemd/generator.late",
}

func serviceEnabled(s system, c Check) (bool, string, error) {
	if ok, err := s.exists("/run/systemd/system"); err != nil {
		return false, "", err
	} else if !ok {
		return false, "", errors.New("This machine isn't running systemd.")
	}
	for _, unit := range c.Units {
		if on, err := s.unitEnabled(unit); on || err != nil {
			return on, unit + " starts at boot", err
		}
	}
	for _, service := range c.Inetd {
		if file, err := s.inetdFile(service); file != "" || err != nil {
			return file != "", fmt.Sprintf("%s is turned on in %s", service, file), err
		}
	}
	return false, strings.Join(c.Units, ", ") + " not set to start at boot", nil
}

func (s system) unitEnabled(unit string) (bool, error) {
	installed := false
	for _, dir := range unitDirs {
		file := path.Join(dir, unit)
		ok, err := s.exists(file)
		if err != nil {
			return false, err
		}
		if ok {
			target, _ := os.Readlink(s.path(file)) // fails when it isn't a link
			if target == "/dev/null" {
				return false, nil // masked
			}
			installed = true
			break
		}
	}
	if !installed {
		return false, nil // a link can outlive the service it points to
	}
	for _, dir := range unitDirs {
		names, err := s.list(dir)
		if err != nil {
			return false, err
		}
		for _, name := range names {
			if !strings.HasSuffix(name, ".wants") && !strings.HasSuffix(name, ".requires") {
				continue
			}
			if ok, err := s.exists(path.Join(dir, name, unit)); ok || err != nil {
				return ok, err
			}
		}
	}
	return false, nil
}

var (
	xinetdService  = regexp.MustCompile(`(?s)service\s+(\S+)\s*\{(.*?)\}`)
	xinetdDisabled = regexp.MustCompile(`(?m)^\s*disable\s*=\s*yes\b`)
	hashComment    = regexp.MustCompile(`(?m)^\s*#.*$`)
)

// inetdFile returns the inetd or xinetd file that turns a service on. These
// services have no systemd unit of their own.
func (s system) inetdFile(service string) (string, error) {
	files := []string{"/etc/inetd.conf", "/etc/xinetd.conf"}
	for _, dir := range []string{"/etc/inetd.d", "/etc/xinetd.d"} {
		names, err := s.list(dir)
		if err != nil {
			return "", err
		}
		for _, name := range names {
			files = append(files, path.Join(dir, name))
		}
	}
	for _, file := range files {
		data, err := s.readOptional(file)
		if err != nil {
			return "", err
		}
		data = hashComment.ReplaceAllString(data, "")
		if strings.Contains(file, "xinetd") {
			for _, m := range xinetdService.FindAllStringSubmatch(data, -1) {
				if m[1] == service && !xinetdDisabled.MatchString(m[2]) {
					return file, nil
				}
			}
			continue
		}
		for line := range strings.Lines(data) {
			if f := strings.Fields(line); len(f) > 0 && f[0] == service {
				return file, nil
			}
		}
	}
	return "", nil
}

func listeningPort(s system, c Check) (bool, string, error) {
	var open []string
	for _, table := range []struct{ name, listening string }{
		{"tcp", "0A"}, {"tcp6", "0A"}, {"udp", "07"}, {"udp6", "07"},
	} {
		file := "/proc/net/" + table.name
		data, err := s.read(file)
		if errors.Is(err, fs.ErrNotExist) && strings.HasSuffix(table.name, "6") {
			continue // IPv6 is turned off
		}
		if err != nil {
			return false, "", err
		}
		lines := strings.Split(strings.TrimSpace(data), "\n")
		for _, line := range lines[1:] {
			f := strings.Fields(line)
			if len(f) < 4 {
				return false, "", fmt.Errorf("Can't understand %s.", file)
			}
			local, err := parseSocket(f[1])
			if err != nil {
				return false, "", fmt.Errorf("Can't understand %s.", file)
			}
			if f[3] == table.listening && local.Port() == c.Port && !local.Addr().Unmap().IsLoopback() {
				open = append(open, fmt.Sprintf("%s (%s)", local, table.name[:3]))
			}
		}
	}
	slices.Sort(open)
	open = slices.Compact(open)
	if len(open) == 0 {
		return false, fmt.Sprintf("Port %d isn't open beyond this machine", c.Port), nil
	}
	return true, "Listening on " + strings.Join(open, ", "), nil
}

// parseSocket reads the kernel's "0100007F:0017" form, where each 32-bit part
// of the address is in the machine's own byte order.
func parseSocket(value string) (netip.AddrPort, error) {
	host, port, _ := strings.Cut(value, ":")
	raw, err := hex.DecodeString(host)
	if err != nil {
		return netip.AddrPort{}, err
	}
	for i := 0; i+4 <= len(raw); i += 4 {
		binary.NativeEndian.PutUint32(raw[i:], binary.BigEndian.Uint32(raw[i:]))
	}
	addr, ok := netip.AddrFromSlice(raw)
	if !ok {
		return netip.AddrPort{}, errors.New("bad address")
	}
	n, err := strconv.ParseUint(port, 16, 16)
	return netip.AddrPortFrom(addr, uint16(n)), err
}
