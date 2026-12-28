# Install

`routine` is a single file. There is nothing to install and nothing to configure.

## Download

Take `routine` from the [latest release](https://github.com/sudoscrawl/routine/releases), along with `SHA256SUMS` and `SHA256SUMS.sig`.

## Check the copy before you trust it

On a computer you trust, with this repository checked out, verify the download against the release key:

```
./check-release.sh /path/to/folder-with-routine
```

It prints `OK` or `ALTERED`. Do this before copying `routine` onto a machine you mean to audit, and run it from read-only media where you can. [What it protects](security.md) explains why.

## Build it yourself

With Go installed:

```
make build
```

This produces `routine` in the current folder.
