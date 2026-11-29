GO ?= go
BIN_DIR := bin
BINARY := $(BIN_DIR)/scanner

.PHONY: all build test bench clean

all: build

build:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 $(GO) build -trimpath -o $(BINARY) ./cmd/scanner

test:
	$(GO) test -v -race ./...

bench:
	$(GO) test -bench=. -benchmem ./pkg/netengine/... ./pkg/dsl/...

clean:
	rm -rf $(BIN_DIR)
