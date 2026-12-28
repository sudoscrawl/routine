# Signed reports

A signed report lets someone elsewhere tell which machine a result came from, and whether it was edited after it was saved.

## On the machine

The first time you visit a machine, create its key:

```
sudo routine key
```

It prints a line to add to a file called `machines.yaml`. Keep that file at your end, not with the reports. It is what decides which machines you trust, so anyone who can edit it can fake a machine.

Save a report:

```
sudo routine check --json report.json
```

## At your desk

```
routine verify report.json --machines machines.yaml
```

The answer is one of:

| Answer | Meaning |
| --- | --- |
| `GENUINE` | from a machine you listed, and unchanged since signing |
| `CHANGED` | edited or damaged after signing — don't trust it |
| `ALTERED CHECKS` | signed by the machine, but with checks that aren't the released ones |
| `UNKNOWN MACHINE` | the signing key isn't in your `machines.yaml` |

## What it does and doesn't prove

`GENUINE` means the report wasn't edited and came from a key you recorded. It does **not** mean the machine was safe, or that `routine` itself was genuine. [What it protects](security.md) covers the gap, including stolen keys and old reports.
