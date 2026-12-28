# routine

Finds what's insecure on an offline Linux machine, and says how to fix it.

Full docs: <https://sudoscrawl.github.io/routine/>

It checks by reading files. It never runs other programs or uses the network, and it writes only the key and reports you ask for.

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

To use your own checks instead, copy [benchmark.yaml](https://github.com/sudoscrawl/routine/blob/main/internal/audit/benchmark.yaml), edit it and run:

```
sudo ./routine check --benchmark plant.yaml
```

## Signed reports

A signed report shows which machine it came from, and whether it was edited since.

1. On your first visit to a machine, create its key:

   ```
   sudo ./routine key
   ```

   Copy the line it prints into a file called `machines.yaml`, and keep that file somewhere safe. If you clone machines, do this after cloning.

2. Save a report:

   ```
   sudo ./routine check --json report.json
   ```

3. Verify it on any Linux machine:

   ```
   ./routine verify report.json --machines machines.yaml
   ```

The answer is `GENUINE`, `CHANGED` or `UNKNOWN MACHINE`.

Add `--pdf report.pdf` to save a genuine report as a PDF for people to read. The PDF isn't signed, so keep the JSON as the official record.

## Checking your copy

Before trusting a copy of `routine`, check it on a computer you trust, using the matching version of this repository:

```
./check-release.sh /path/to/folder-with-routine
```

It reports `OK` or `ALTERED`. See [how reports can be tampered with](https://github.com/sudoscrawl/routine/blob/main/docs/tampering.md), and what each defence does and does not stop.

## Limits

- If the machine is already compromised, don't trust the result.
- Root on a machine can sign anything with its key.
- `GENUINE` doesn't mean recent. Check the date it shows.
- Reports aren't encrypted, and they list the machine's weaknesses.
- Patch checks work only on Debian and Ubuntu, and only know about updates in the machine's own package lists.
- Service checks need systemd.
