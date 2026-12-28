#!/bin/sh
# Checks a copy of routine before a visit. Run it on a computer you trust, from
# your own copy of this repo. It never runs the routine it is checking.
set -u

stop() {
	echo "$1" >&2
	exit 3
}

altered() {
	echo "ALTERED  Don't use this copy of routine. Download it again."
	exit 1
}

[ $# -eq 1 ] || stop "Usage: ./check-release.sh <folder with routine in it>"
folder=$1
key=$(dirname -- "$0")/release-key.pub
command -v ssh-keygen >/dev/null || stop "This needs ssh-keygen, which comes with OpenSSH."
[ -f "$key" ] || stop "There is no release-key.pub beside this script"
for file in routine SHA256SUMS SHA256SUMS.sig; do
	[ -f "$folder/$file" ] || stop "$folder has no $file"
done

work=$(mktemp -d) || exit 3
trap 'rm -rf "$work"' EXIT
# Read the list once, so what is verified is also what is used.
cat "$folder/SHA256SUMS" >"$work/sums" || stop "Can't read $folder/SHA256SUMS"
actual=$(sha256sum <"$folder/routine") || stop "Can't read $folder/routine"
printf 'release namespaces="routine-release" %s\n' "$(head -n 1 "$key")" >"$work/signers" || exit 3

ssh-keygen -Y verify -f "$work/signers" -I release -n routine-release \
	-s "$folder/SHA256SUMS.sig" <"$work/sums" >/dev/null 2>&1 || altered
grep -qxF "${actual%% *}  routine" "$work/sums" || altered
echo "OK  routine is the released version $(sed -n 's/^# routine //p' "$work/sums")."
