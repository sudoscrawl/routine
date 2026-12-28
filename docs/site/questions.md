# Questions

**Why only Linux, and not Windows?**
One system done properly beats two done halfway. The checks and the files they read are specific to Linux. Windows would be a separate tool.

**Why doesn't it fix problems for me?**
On a control-room machine, an automatic change can be more dangerous than the problem. `routine` tells you exactly what to change and leaves the decision to you.

**What does "couldn't check" mean?**
`routine` couldn't read what it needed, or the check doesn't apply to this system. It is never counted as a pass. Common reasons are running without `sudo`, or patch checks on a system that isn't Debian or Ubuntu.

**Does it send anything anywhere?**
No. It reads files, uses no network, and runs no other programs. You can confirm this: it is the point of the tool.

**Can I trust a report from a machine that might be compromised?**
No. If the machine is already compromised, it can lie to any tool that runs on it, `routine` included. See [what it protects](security.md).
