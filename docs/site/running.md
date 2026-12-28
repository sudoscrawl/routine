# Running a check

```
sudo routine check
```

`routine` reads files only. It never runs other programs, never uses the network, and changes nothing on the machine.

Each problem is one line. Add a check's name to see why it matters and how to fix it:

```
routine check ssh-root-login
```

See [the checks](checks.md) for the full list.

## Root

Some checks read files only root can see, such as `/etc/shadow`. Without `sudo`, `routine` still runs and tells you which checks it couldn't do. It never counts an unchecked item as a pass.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | every check passed |
| 1 | at least one check failed |
| 2 | nothing failed, but some checks couldn't be done |
| 3 | the audit didn't run |

Code 2 lets a script tell "all clear" from "I couldn't look", which matters on an offline machine where patch information may be missing.
