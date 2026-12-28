BINARY := bin/wirefuse
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "0.1.0-dev")
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo "none")
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.buildDate=$(DATE)

.PHONY: all build cross vet test race demo clean

all: build

build:
	@mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/wirefuse
	@ls -lh $(BINARY)

cross:
	@mkdir -p dist
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/wirefuse-darwin-arm64 ./cmd/wirefuse
	CGO_ENABLED=0 GOOS=linux  GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/wirefuse-linux-amd64 ./cmd/wirefuse
	CGO_ENABLED=0 GOOS=linux  GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/wirefuse-linux-arm64 ./cmd/wirefuse
	@ls -lh dist/

vet:
	go vet ./...

test:
	go test -v ./...

race:
	go test -race -count=1 ./...

demo: build
	./$(BINARY) demo

clean:
	rm -rf bin dist
