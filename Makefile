.DEFAULT_GOAL := build

ROOT := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
GO ?= go
GOFMT ?= gofmt
PYTHON ?= python3
GOLANGCI_LINT ?= golangci-lint
ENGINE_BINARY = $(ROOT)orchestrator/src/reconduit/bin/reconduit-engine$(shell $(GO) env GOEXE)

.PHONY: build test test-go test-python lint lint-go lint-python integration check clean help

build:
	mkdir -p "$(ROOT)orchestrator/src/reconduit/bin"
	cd "$(ROOT)engine" && $(GO) build -trimpath -buildvcs=false -o "$(ENGINE_BINARY)" .

test: test-go test-python

test-go:
	cd "$(ROOT)engine" && $(GO) test -race -cover ./... -count=1 -timeout=60s

test-python:
	cd "$(ROOT)" && $(PYTHON) -m pytest orchestrator/tests -m "not integration" -q

lint: lint-go lint-python

lint-go:
	@files="$$($(GOFMT) -l "$(ROOT)engine")" || exit $$?; if [ -n "$$files" ]; then printf '%s\n' "File Go perlu gofmt:" "$$files"; exit 1; fi
	cd "$(ROOT)engine" && $(GO) vet ./...
	cd "$(ROOT)engine" && $(GOLANGCI_LINT) run --config "$(ROOT).golangci.yml" ./...

lint-python:
	cd "$(ROOT)" && $(PYTHON) -m ruff check orchestrator
	cd "$(ROOT)" && $(PYTHON) -m ruff format --check orchestrator

integration: build
	cd "$(ROOT)" && $(PYTHON) -m pytest orchestrator/tests/integration -m integration -v

check: lint test integration

clean:
	rm -f "$(ROOT)orchestrator/src/reconduit/bin/reconduit-engine" "$(ROOT)orchestrator/src/reconduit/bin/reconduit-engine.exe"

help:
	@printf '%s\n' 'make build        Compile binary Go ke resource paket Python' 'make test         Unit test Go (race) dan Python (tanpa integrasi)' 'make lint         gofmt, go vet, golangci-lint, dan Ruff' 'make integration  Build lalu uji CLI asli dengan fixture lokal' 'make check        Semua pemeriksaan di atas' 'make clean        Hapus binary hasil build saja' 'Override: PYTHON=/path/venv/bin/python GOLANGCI_LINT=/path/golangci-lint'
