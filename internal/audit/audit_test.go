package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A file's content starting with "-> " makes a link instead.
type files map[string]string

func machine(t *testing.T, f files) system {
	t.Helper()
	root := t.TempDir()
	for name, content := range f {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		var err error
		if target, ok := strings.CutPrefix(content, "-> "); ok {
			err = os.Symlink(target, p)
		} else {
			err = os.WriteFile(p, []byte(content), 0o644)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	return system{root, time.Date(2026, 6, 30, 0, 0, 0, 0, time.UTC)}
}

func builtinCheck(t *testing.T, id string) Check {
	t.Helper()
	b, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range b.Checks {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("no built-in check %q", id)
	return Check{}
}

const (
	root    = "root:x:0:0::/root:/bin/sh\n"
	ssh     = "etc/ssh/sshd_config"
	systemd = "run/systemd/system/x"
	unit    = "usr/lib/systemd/system/cups.service"
	wants   = "etc/systemd/system/multi-user.target.wants/cups.service"
	tcpHead = "  sl  local_address rem_address   st\n"
	osr     = "proc/sys/kernel/osrelease"
	builtIn = "lib/modules/6.1-amd64/modules.builtin"
	debian  = "ID=debian\n"
	lists   = "var/lib/apt/lists/deb_dists_trixie"
	inRel   = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nOrigin: Debian\nDate: Sat, 20 Jun 2026 08:00:00 UTC\nSHA256:\n abc 1 x\n-----BEGIN PGP SIGNATURE-----\n\nabc\n"
	bash1   = "Package: bash\nStatus: install ok installed\nArchitecture: amd64\nVersion: 5.2-1\n\n"
)

func ports(tcp string) files {
	return files{"proc/net/tcp": tcpHead + tcp, "proc/net/udp": tcpHead}
}

func apt(status, packages string) files {
	return files{"etc/os-release": debian, "var/lib/dpkg/status": status,
		lists + "_InRelease": inRel, lists + "_main_binary-amd64_Packages": packages}
}

func with(f files, name, content string) files {
	f[name] = content
	return f
}

func TestChecks(t *testing.T) {
	for _, test := range []struct {
		name, id string
		files    files
		want     Status
		detail   string
	}{
		{"only root", "accounts-uid0", files{"etc/passwd": root}, Pass, ""},
		{"second root", "accounts-uid0", files{"etc/passwd": root + "toor:x:0:0::/:/bin/sh\n"}, Fail, "toor"},
		{"garbled passwd", "accounts-uid0", files{"etc/passwd": root + "???\n"}, Unknown, "???"},

		{"passwords set", "accounts-empty-passwords", files{"etc/passwd": root, "etc/shadow": "root:!:1::::::\n"}, Pass, ""},
		{"empty in shadow", "accounts-empty-passwords", files{"etc/passwd": root, "etc/shadow": "root::1::::::\n"}, Fail, "root"},
		{"empty in passwd", "accounts-empty-passwords", files{"etc/passwd": "bob::5:5::/:/bin/sh\n"}, Fail, "bob"},
		{"no shadow", "accounts-empty-passwords", files{"etc/passwd": root}, Unknown, "/etc/shadow"},

		{"age set", "accounts-password-age", files{"etc/login.defs": "#PASS_MAX_DAYS 9\nPASS_MAX_DAYS\t365\n"}, Pass, ""},
		{"age too long", "accounts-password-age", files{"etc/login.defs": "PASS_MAX_DAYS 99999\n"}, Fail, "99999"},
		{"age never", "accounts-password-age", files{"etc/login.defs": "PASS_MAX_DAYS -1\n"}, Fail, "-1"},
		{"age unset", "accounts-password-age", files{"etc/login.defs": "\n"}, Fail, "isn't set"},

		{"ssh absent", "ssh-root-login", files{}, Pass, ""},
		{"ssh without config", "ssh-root-login", files{"usr/sbin/sshd": ""}, Unknown, "missing"},
		{"ssh default", "ssh-root-login", files{ssh: "#PermitRootLogin no\n"}, Fail, "prohibit-password"},
		{"ssh safe default", "ssh-empty-passwords", files{ssh: "\n"}, Pass, ""},
		{"ssh set", "ssh-root-login", files{ssh: "permitrootlogin=no # why\n"}, Pass, ""},
		{"ssh first wins", "ssh-root-login", files{ssh: "PermitRootLogin yes\nPermitRootLogin no\n"}, Fail, "yes (/etc/ssh/sshd_config)"},
		{"ssh include", "ssh-root-login", files{ssh: "Include sshd_config.d/*.conf\nPermitRootLogin no\n", "etc/ssh/sshd_config.d/a.conf": "PermitRootLogin yes\n"}, Fail, "a.conf"},
		{"ssh match", "ssh-root-login", files{ssh: "PermitRootLogin no\nMatch User a\n PermitRootLogin yes\n"}, Unknown, "Match"},
		{"ssh match ends with include", "ssh-root-login", files{ssh: "Include /etc/ssh/a\nPermitRootLogin no\n", "etc/ssh/a": "Match all\n"}, Pass, ""},

		{"no systemd", "service-cups", files{}, Unknown, "systemd"},
		{"service absent", "service-cups", files{systemd: ""}, Pass, ""},
		{"service off", "service-cups", files{systemd: "", unit: ""}, Pass, ""},
		{"service on", "service-cups", files{systemd: "", unit: "", wants: "-> /" + unit}, Fail, "cups.service"},
		{"service masked", "service-cups", files{systemd: "", unit: "", wants: "-> /" + unit, "etc/systemd/system/cups.service": "-> /dev/null"}, Pass, ""},
		{"service removed", "service-cups", files{systemd: "", wants: "-> /" + unit}, Pass, ""},
		{"inetd on", "service-telnet", files{systemd: "", "etc/inetd.conf": "telnet stream tcp\n"}, Fail, "inetd.conf"},
		{"inetd off", "service-telnet", files{systemd: "", "etc/inetd.conf": "#telnet stream tcp\n"}, Pass, ""},
		{"xinetd on", "service-telnet", files{systemd: "", "etc/xinetd.d/t": "service telnet\n{\n disable = no\n}\n"}, Fail, "xinetd.d/t"},
		{"xinetd off", "service-telnet", files{systemd: "", "etc/xinetd.d/t": "service telnet\n{\n disable = yes\n}\n"}, Pass, ""},
		{"usbguard missing", "usb-usbguard", files{systemd: ""}, Fail, "not set to start"},

		{"port open", "port-23", ports("0: 00000000:0017 00000000:0000 0A\n"), Fail, "0.0.0.0:23 (tcp)"},
		{"port local", "port-23", ports("0: 0100007F:0017 00000000:0000 0A\n"), Pass, ""},
		{"port outgoing", "port-23", ports("0: 0A00000A:0017 0A00000A:0999 01\n"), Pass, ""},
		{"port ipv6", "port-23", with(ports(""), "proc/net/tcp6", tcpHead+"0: 00000000000000000000000000000000:0017 0:0 0A\n"), Fail, "[::]:23"},
		{"port ipv6 local", "port-23", with(ports(""), "proc/net/tcp6", tcpHead+"0: 00000000000000000000000001000000:0017 0:0 0A\n"), Pass, ""},
		{"port udp", "port-111", files{"proc/net/tcp": tcpHead, "proc/net/udp": tcpHead + "0: 00000000:006F 0:0 07\n"}, Fail, "(udp)"},
		{"no port table", "port-23", files{}, Unknown, "/proc/net/tcp"},

		{"module blocked", "usb-storage-blocked", files{"etc/modprobe.d/u.conf": "install usb_storage /bin/false\n", osr: "6.1-amd64\n", builtIn: ""}, Pass, ""},
		{"module compiled in", "usb-storage-blocked", files{"etc/modprobe.d/u.conf": "install usb-storage /bin/false\n", osr: "6.1-amd64\n", builtIn: "kernel/drivers/usb/storage/usb-storage.ko\n"}, Fail, "part of the kernel"},
		{"module blacklisted", "usb-storage-blocked", files{"etc/modprobe.d/u.conf": "blacklist usb-storage\n"}, Fail, "only blacklisted"},
		{"module free", "usb-storage-blocked", files{}, Fail, "Nothing"},
		{"module install script", "usb-storage-blocked", files{"etc/modprobe.d/u.conf": "install usb-storage /bin/true; insmod x\n"}, Fail, "custom"},
		{"module loaded", "usb-storage-loaded", files{"proc/modules": "usb_storage 1 0 - Live\n"}, Fail, "is loaded"},
		{"module not loaded", "usb-storage-loaded", files{"proc/modules": "ext4 1 0 - Live\n"}, Pass, ""},
		{"usb open", "usb-authorized-default", files{"sys/bus/usb/devices/usb1/authorized_default": "1\n"}, Fail, "usb1"},
		{"usb closed", "usb-authorized-default", files{"sys/bus/usb/devices/usb1/authorized_default": "0\n"}, Pass, ""},

		{"other distro", "patches-outdated", files{"etc/os-release": "ID=arch\n"}, Unknown, "Patch checks support only Debian and Ubuntu."},
		{"no lists", "patches-age", files{"etc/os-release": debian}, Unknown, "No package lists found on this machine."},
		{"lists recent", "patches-age", apt("", ""), Pass, ""},
		{"lists old", "patches-age", with(apt("", ""), lists+"_InRelease", strings.Replace(inRel, "Jun", "Mar", 1)), Fail, "101 days"},
		{"lists from the future", "patches-age", with(apt("", ""), lists+"_InRelease", strings.Replace(inRel, "2026", "2027", 1)), Unknown, "clock"},
		{"only a third party's lists", "patches-outdated", with(apt(bash1, ""), lists+"_InRelease", strings.Replace(inRel, "Debian", "Docker", 1)), Unknown, "No package lists"},

		{"up to date", "patches-outdated", apt(bash1, "Package: bash\nArchitecture: amd64\nVersion: 5.2-1\n"), Pass, ""},
		{"outdated", "patches-outdated", apt(bash1, "Package: bash\nArchitecture: amd64\nVersion: 5.2-1+deb13u1\n"), Fail, "1 outdated: bash"},
		{"other architecture", "patches-outdated", apt(bash1, "Package: bash\nArchitecture: i386\nVersion: 9\n"), Pass, ""},
		{"backports", "patches-outdated", with(with(apt(bash1, ""), lists+"-backports_InRelease", strings.Replace(inRel, "Date", "NotAutomatic: yes\nDate", 1)),
			lists+"-backports_main_binary-amd64_Packages", "Package: bash\nArchitecture: amd64\nVersion: 9\n"), Pass, ""},
		{"compressed lists", "patches-outdated", with(apt(bash1, ""), lists+"_main_binary-all_Packages.lz4", ""), Unknown, "compressed"},

		{"all installed", "patches-half-installed", apt(bash1+"Package: a\nStatus: deinstall ok config-files\n", ""), Pass, ""},
		{"half installed", "patches-half-installed", apt(bash1+"Package: a\nStatus: install ok unpacked\n", ""), Fail, ": a"},
		{"empty dpkg status", "patches-half-installed", apt("", ""), Unknown, "No installed packages"},

		{"restart file", "patches-restart", files{"etc/os-release": debian, "run/reboot-required": ""}, Fail, "reboot-required"},
		{"newer kernel", "patches-restart", files{"etc/os-release": debian, osr: "6.1.9-amd64\n", "boot/vmlinuz-6.1.10-amd64": ""}, Fail, "6.1.10"},
		{"same kernel", "patches-restart", files{"etc/os-release": debian, osr: "6.1.9-amd64\n", "boot/vmlinuz-6.1.9-amd64": "", "boot/vmlinuz-6.2-cloud": ""}, Pass, ""},

		{"signatures checked", "patches-signatures", files{"etc/os-release": debian, "etc/apt/sources.list": "deb [arch=amd64] http://x y z\n", "etc/apt/apt.conf.d/1": "// AllowUnauthenticated \"true\";\n"}, Pass, ""},
		{"trusted list", "patches-signatures", files{"etc/os-release": debian, "etc/apt/sources.list": "deb [arch=amd64 trusted=yes] http://x y z\n"}, Fail, "trusted=yes"},
		{"trusted source", "patches-signatures", files{"etc/os-release": debian, "etc/apt/sources.list.d/a.sources": "Types: deb\nTrusted: yes\n"}, Fail, "Trusted"},
		{"apt.conf", "patches-signatures", files{"etc/os-release": debian, "etc/apt/apt.conf.d/1": "APT { Get { AllowUnauthenticated \"true\"; }; };\n"}, Fail, "AllowUnauthenticated"},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := run(machine(t, test.files), []Check{builtinCheck(t, test.id)})[0]
			if r.Status != test.want || !strings.Contains(r.Detail, test.detail) {
				t.Errorf("got status %d, %q; want status %d, %q", r.Status, r.Detail, test.want, test.detail)
			}
		})
	}
}

func TestUnreadableNeedsRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read everything")
	}
	s := machine(t, files{ssh: "Include sshd_config.d/*\n", "etc/ssh/sshd_config.d/a": "PermitRootLogin no\n"})
	dir := s.path("/etc/ssh/sshd_config.d")
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o755) })
	r := run(s, []Check{builtinCheck(t, "ssh-root-login")})[0]
	if r.Status != Unknown || !r.NeedsRoot {
		t.Errorf("got %+v, want unknown and needing root", r)
	}
}

func TestBuiltinHas25Checks(t *testing.T) {
	b, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	areas := map[string]int{}
	for _, c := range b.Checks {
		areas[c.Area]++
	}
	for _, area := range []string{"accounts", "services", "patches", "ports", "usb"} {
		if areas[area] != 5 {
			t.Errorf("%s has %d checks, want 5", area, areas[area])
		}
	}
}

func TestBuiltinIsReleased(t *testing.T) {
	b, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	if !b.Released() {
		t.Errorf("benchmark.yaml changed: add %s to releasedChecks, and keep the old ones", b.SHA256)
	}
	b.SHA256 = "x"
	if b.Released() {
		t.Error("unknown checks count as released")
	}
}

func TestBadBenchmarks(t *testing.T) {
	const rest = ", area: a, title: t, why: w, fix: f"
	for yaml, want := range map[string]string{
		"":                              "no checks found",
		"- {area: a}":                   "check number 1 has no id",
		"- {id: ssh-root, type: shell}": `check "ssh-root" has unknown type "shell"`,
		"- {id: a, type: sshd_option}":  `check "a" has no area`,
		"- {id: a, command: reboot}":    "field command not found",
		"- {id: a, type: listening_port, expect: no" + rest + "}":               `check "a" has no port`,
		"- {id: a, type: empty_passwords, expect: maybe" + rest + "}":           "must expect yes or no",
		"- {id: a, type: package_lists_max_age_days, expect: soon" + rest + "}": "number of days",
		"- {id: a, type: empty_passwords, expect: no" + rest + "}\n---\n[]":     "single list",
		"- {id: a, type: empty_passwords, expect: no" + rest + "}\n- {id: a}":   "appears twice",
	} {
		if _, err := parse([]byte(yaml)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s\ngot %v, want %q", yaml, err, want)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	// Each version is older than the next.
	ordered := []string{"1.0~~", "1.0~rc1", "1.0", "1.0-1", "1.0-1+b1", "1.0a", "1.0+x", "1.2", "1.10", "1:0.1"}
	for i, a := range ordered {
		for j, b := range ordered {
			want := max(-1, min(1, i-j))
			if got := CompareVersions(a, b); got != want {
				t.Errorf("CompareVersions(%q, %q) = %d, want %d", a, b, got, want)
			}
		}
	}
	if CompareVersions("0:1.0-0", "1.00") != 0 {
		t.Error("0:1.0-0 and 1.00 should be equal")
	}
}
