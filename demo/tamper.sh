#!/bin/sh
# Hides an open port from routine by changing two bytes in a temporary copy.
# It opens port 5900 on this computer for a few seconds.
set -eu

routine=${1:-./routine}
[ -x "$routine" ] || { echo "Run 'make build' first." >&2; exit 1; }
command -v python3 >/dev/null || { echo "This needs python3 to open a port." >&2; exit 1; }

work=$(mktemp -d)
listener=
trap 'if [ -n "$listener" ]; then kill "$listener" 2>/dev/null || true; fi; rm -rf "$work"' EXIT
python3 -c 'import socket, time
s = socket.create_server(("0.0.0.0", 5900))
time.sleep(30)' &
listener=$!
sleep 1
kill -0 "$listener" 2>/dev/null || { echo "Port 5900 is already in use." >&2; exit 1; }

cp "$routine" "$work/real"
sed 's/^  port: 5900$/  port: 5999/' "$work/real" >"$work/altered"
chmod +x "$work/altered"
echo "Bytes changed: $(cmp -l "$work/real" "$work/altered" | wc -l)"

for copy in real altered; do
	echo
	echo "The $copy copy says:"
	"$work/$copy" check | grep -E 'port-5900|passed' || true
done
