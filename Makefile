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

GEN = go run docs/gen_checks.go internal/audit/benchmark.yaml docs/site/checks.md

docs:
	$(GEN)
	NO_MKDOCS_2_WARNING=1 mkdocs build

docs-serve:
	$(GEN)
	NO_MKDOCS_2_WARNING=1 mkdocs serve

.PHONY: build test release docs docs-serve
