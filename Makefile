BINARY := dnsblog
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/drawmeanelephant/dnsblog/internal/cli.Version=$(VERSION)
DIST_DIR := dist

.PHONY: all build test vet race clean cross examples

all: vet test build

build:
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/dnsblog

test:
	go test -count=1 ./...

race:
	go test -race -count=1 ./...

vet:
	go vet ./...

cross: clean
	mkdir -p $(DIST_DIR)
	GOOS=darwin  GOARCH=arm64 CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/$(BINARY)_darwin_arm64 ./cmd/dnsblog
	GOOS=darwin  GOARCH=amd64 CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/$(BINARY)_darwin_amd64 ./cmd/dnsblog
	GOOS=linux   GOARCH=amd64 CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/$(BINARY)_linux_amd64 ./cmd/dnsblog
	GOOS=linux   GOARCH=arm64 CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/$(BINARY)_linux_arm64 ./cmd/dnsblog
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/$(BINARY)_windows_amd64.exe ./cmd/dnsblog
	GOOS=windows GOARCH=arm64 CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/$(BINARY)_windows_arm64.exe ./cmd/dnsblog

examples: build
	@rm -f examples/zones/example.org.zone
	./$(BINARY) publish --domain example.org --provider zonefile --zonefile examples/zones/example.org.zone examples/posts/01-the-web-is-optional.md
	./$(BINARY) publish --domain example.org --provider zonefile --zonefile examples/zones/example.org.zone examples/posts/02-unicode-and-chunking.md

clean:
	rm -rf $(BINARY) $(DIST_DIR)
