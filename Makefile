build:
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o routine .

test:
	go vet ./...
	go test ./...

.PHONY: build test
