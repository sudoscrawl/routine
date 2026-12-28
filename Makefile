VERSION = $(shell sed -n 's/^const version = "\(.*\)"/\1/p' main.go)

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o routine .

test:
	go vet ./...
	go test ./...

# make release KEY=path/to/private-key
release: test build
	@test -n "$(KEY)" || { echo "Say which key signs it: make release KEY=path/to/private-key"; exit 1; }
	rm -rf dist
	mkdir dist
	cp routine dist/
	{ echo "# routine $(VERSION)"; cd dist && sha256sum routine; } > dist/SHA256SUMS
	ssh-keygen -Y sign -f "$(KEY)" -n routine-release dist/SHA256SUMS
	./check-release.sh dist

.PHONY: build test release
