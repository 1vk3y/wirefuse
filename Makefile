BINARY := bin/wirefuse
LDFLAGS := -s -w

.PHONY: all build static test race demo clean

all: build

build:
	@mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/wirefuse
	@ls -lh $(BINARY)

test:
	go test -v ./...

race:
	go test -race -count=1 ./...

demo: build
	./$(BINARY) demo

clean:
	rm -rf bin dist
