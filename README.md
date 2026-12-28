# routine

Finds what's insecure on an offline Linux machine, and says how to fix it.

It reads files only. It never runs other programs, uses the network or changes anything.

## Build

With Go installed:

```
make build
```

This creates one file, `routine`. Copy it to the machine you want to check.

## Use

```
sudo ./routine check
```

Each problem gets one line. Add its name to see why it matters and how to fix it:

```
sudo ./routine check ssh-root-login
```

Without `sudo` it still runs, and lists what it couldn't read. Scripts can use the exit code: `routine check --help` explains each one.

The 25 built-in checks cover accounts, services, patches, ports and USB. They follow the style of the CIS benchmarks, but are not an official CIS assessment.

To use your own checks instead, copy [benchmark.yaml](internal/audit/benchmark.yaml), edit it and run:

```
sudo ./routine check --benchmark plant.yaml
```

## Limits

- If the machine is already compromised, don't trust the result.
- Patch checks work only on Debian and Ubuntu, and only know about updates in the machine's own package lists.
- Service checks need systemd.
