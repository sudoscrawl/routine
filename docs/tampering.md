# Tampering

The brief asks us to reverse-engineer our own build and show how `routine`
could be tampered with. This is that account: what we tried, what happened,
what we changed, and what still gets through.

Every command below was run against our own build. The attacks affect only
`routine`, so publishing them harms no one.

## What a signed report really proves

A `GENUINE` report proves two things, and only these:

- The report wasn't edited after it was signed.
- It was signed by a key that the reader recorded as belonging to that machine.

It does **not** prove the machine was safe, that the person running `routine`
was honest, or that `routine` itself was the real one. The attacks below live
in that gap.

## 1. Altering the program

The checks are described in a YAML file built into `routine`. Changing the
port a check looks at is enough to hide an open one.

```
$ sed 's/port: 5900/port: 5999/' routine > altered

The real copy says:
  port-5900                  Listening on 0.0.0.0:5900 (tcp)
11 passed, 8 failed, 6 couldn't check

The altered copy says:
12 passed, 7 failed, 6 couldn't check
```

Two bytes change, the open VNC port vanishes, and a report from `altered` is
signed with the machine's real key.

**Round 1 — `verify` catches the easy edit.** The report carries the
fingerprint of the checks it used. When built-in checks are claimed but the
fingerprint isn't one we released, `verify` says so:

```
$ routine verify altered.json --machines machines.yaml
ALTERED CHECKS  Don't trust this report. pump-station-2 signed it, but its checks aren't the released ones.
```

**Round 2 — editing the program code gets past `verify`.** Go keeps function
names in a stripped binary for its crash messages, so a function is easy to
find and overwrite. We replaced the start of the port check with code that
returns "closed" every time:

```
$ go run demo/patch.go coded audit.listeningPort 31c031db31c931ff31f6c3
Changed 11 bytes at the start of ...audit.listeningPort
```

The YAML is untouched, so its fingerprint still matches a real release, and
`verify` says `GENUINE`. Eleven bytes defeat the round-1 defence.

**Round 3 — the release check catches the code edit.** Each release ships a
checksum list signed with our release key. Checked on a trusted computer, the
code edit is caught, because the whole program no longer matches:

```
$ ./check-release.sh coded
ALTERED  Don't use this copy of routine. Download it again.
```

This is the real defence: it runs where the attacker has no foothold, and it
checks `routine` without running it. The limit is that it depends on the
auditor actually running it, and on having our public key from before any
attack.

## 2. A self-check inside the program doesn't work

We tried building a `routine` that checks its own file against a stored hash
when it starts. A genuine build runs; one byte removes the protection.

```
$ ./fresh --version
routine version 0.2.0                 # the self-checking build runs

$ go run demo/patch.go removed main.selfCheck c3
Changed 1 bytes at the start of main.selfCheck

$ ./removed check                     # one byte (a "return"), and the
12 passed, 7 failed, 6 couldn't check #   altered copy runs with no complaint
```

Whoever can alter the program can remove the check that guards it. We left
this out of the real `routine` for that reason, and kept the release check,
which an attacker on the target can't reach.

## 3. What still gets through

**A stolen key.** Root on a machine can copy `/etc/routine/key` and sign
reports elsewhere. We copied one machine's key to another and signed a report;
`verify` trusted it as the first machine:

```
$ routine verify stolen.json --machines machines.yaml
GENUINE  Signed by pump-station-2. Not changed since.
```

A TPM would stop the key being copied. It would not stop root on the machine
itself asking the TPM to sign a false report. That is a later spec.

**False system files.** Root can show `routine` fake files. We bind-mounted a
`login.defs` that claimed a safe setting:

```
$ routine check accounts-password-age     # before
accounts-password-age: failed
  Found  PASS_MAX_DAYS 99999 (/etc/login.defs)

$ routine check accounts-password-age     # with a fake file bind-mounted
accounts-password-age: passed
```

No tool that runs on a machine can be sure the machine is telling the truth.
The README says plainly: if the machine is already compromised, don't trust
the result.

**An old report.** A real, genuine report from last month still verifies as
genuine today. `verify` shows the date it was checked; it's for a person to
notice the report is stale. `routine` can't know how recent you expect one to
be.

## Summary

| Attack | Caught by | Still gets through |
| --- | --- | --- |
| Edit the checks in the file | `verify` | — |
| Edit the program code | `check-release.sh` | if the auditor skips the check |
| Self-check inside the program | — | removed in one byte |
| Steal the signing key | — | TPM would help; root still can't be stopped |
| Feed false system files | — | a compromised machine can't be trusted |
| Hand over an old report | a person reading the date | — |
