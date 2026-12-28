package audit

import (
	"errors"
	"fmt"
	"path"
	"strings"
)

func moduleName(name string) string { return strings.ReplaceAll(name, "-", "_") }

func moduleBlocked(s system, c Check) (bool, string, error) {
	blocked, blacklisted := false, false
	seen := map[string]bool{}
	for _, dir := range []string{"/etc/modprobe.d", "/run/modprobe.d", "/usr/local/lib/modprobe.d", "/usr/lib/modprobe.d", "/lib/modprobe.d"} {
		names, err := s.list(dir)
		if err != nil {
			return false, "", err
		}
		for _, name := range names {
			if !strings.HasSuffix(name, ".conf") || seen[name] {
				continue // an earlier folder's file replaces one with the same name
			}
			seen[name] = true
			file := path.Join(dir, name)
			data, err := s.read(file)
			if err != nil {
				return false, "", err
			}
			for line := range strings.Lines(strings.ReplaceAll(data, "\\\n", " ")) {
				f := strings.Fields(line)
				if len(f) < 2 || moduleName(f[1]) != moduleName(c.Module) {
					continue
				}
				switch f[0] {
				case "blacklist":
					blacklisted = true
				case "install":
					if len(f) != 3 || (path.Base(f[2]) != "false" && path.Base(f[2]) != "true") {
						return false, fmt.Sprintf("%s has a custom install command in %s", c.Module, file), nil
					}
					blocked = true
				}
			}
		}
	}
	if !blocked {
		if blacklisted {
			return false, c.Module + " is only blacklisted, so it can still be loaded", nil
		}
		return false, "Nothing in /etc/modprobe.d blocks " + c.Module, nil
	}
	release, err := s.read("/proc/sys/kernel/osrelease")
	if err != nil {
		return false, "", err
	}
	compiledIn, err := s.read("/lib/modules/" + strings.TrimSpace(release) + "/modules.builtin")
	if err != nil {
		return false, "", err
	}
	for line := range strings.Lines(compiledIn) {
		if moduleName(path.Base(strings.TrimSpace(line))) == moduleName(c.Module)+".ko" {
			return false, c.Module + " is part of the kernel, so modprobe can't block it", nil
		}
	}
	return true, c.Module + " is blocked", nil
}

func moduleLoaded(s system, c Check) (bool, string, error) {
	data, err := s.read("/proc/modules")
	if err != nil {
		return false, "", err
	}
	// /sys also shows modules that are part of the kernel.
	loaded, err := s.exists("/sys/module/" + moduleName(c.Module))
	if err != nil {
		return false, "", err
	}
	for line := range strings.Lines(data) {
		name, _, _ := strings.Cut(line, " ")
		loaded = loaded || name == moduleName(c.Module)
	}
	if loaded {
		return true, c.Module + " is loaded", nil
	}
	return false, c.Module + " isn't loaded", nil
}

func usbAuthorizedByDefault(s system, _ Check) (bool, string, error) {
	const dir = "/sys/bus/usb/devices"
	if ok, err := s.exists(dir); err != nil {
		return false, "", err
	} else if !ok {
		return false, "", errors.New("Can't find USB information in /sys.")
	}
	names, err := s.list(dir)
	if err != nil {
		return false, "", err
	}
	var open []string
	for _, name := range names {
		if !strings.HasPrefix(name, "usb") {
			continue
		}
		value, err := s.read(path.Join(dir, name, "authorized_default"))
		if err != nil {
			return false, "", err
		}
		// 2 authorizes only devices wired inside the machine.
		if v := strings.TrimSpace(value); v != "0" && v != "2" {
			open = append(open, name)
		}
	}
	if len(open) == 0 {
		return false, "No USB controller accepts new devices", nil
	}
	return true, "New devices are accepted on " + strings.Join(open, ", "), nil
}
