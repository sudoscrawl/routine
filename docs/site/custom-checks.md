# Writing your own checks

The built-in checks suit a general Linux machine. A site with its own rules can supply a different set:

```
sudo routine check --benchmark plant.yaml
```

A custom file **replaces** the built-in checks for that run. The output names the file and its fingerprint, so a weakened file can't pass as the standard one, and a report made with it shows the fingerprint too.

## The format

A benchmark is a YAML list. Each check has the same shape:

```yaml
- id: ssh-root-login
  area: accounts
  title: Root can't log in over SSH
  type: sshd_option
  option: PermitRootLogin
  expect: "no"
  why: Anyone who guesses one password controls this machine.
  fix: Set "PermitRootLogin no" in /etc/ssh/sshd_config, then restart SSH.
```

`id`, `area`, `title`, `type`, `expect`, `why` and `fix` are required. Each type needs a few more fields, shown below. YAML can't contain commands: a check only describes what to read and what to expect.

## Check types

| Type | Extra fields | Checks |
| --- | --- | --- |
| `sshd_option` | `option` | an OpenSSH setting, following `Include` files |
| `service_enabled` | `units` (and optional `inetd`) | whether a service starts at boot |
| `listening_port` | `port` | whether a port is open beyond this machine |
| `module_blocked` | `module` | a kernel module is blocked by modprobe |
| `module_loaded` | `module` | a kernel module is loaded now |
| `extra_uid0_users` | — | any account other than root with UID 0 |
| `empty_passwords` | — | any account with no password |
| `login_defs_max_days` | `option` | a `login.defs` value is within a limit |
| `usb_authorized_by_default` | — | USB devices are accepted without approval |
| `package_lists_max_age_days` | — | package information is recent |
| `outdated_packages` | — | a newer version is in the package lists |
| `half_installed_packages` | — | a package is half installed |
| `restart_pending` | — | a restart is pending |
| `package_signatures_ignored` | — | apt is set to skip signature checks |

`expect` is `yes` or `no` for most types, and a number for the two that take a limit. Only these types work; an unknown type stops the run.
