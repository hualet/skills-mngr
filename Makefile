GO ?= go

.PHONY: all build generate test

all: build

build:
	$(GO) build -trimpath -o bin/skills-mngr ./cmd/skills-mngr

generate:
	$(GO) generate ./internal/bpf/

test:
	$(GO) test ./...
