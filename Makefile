CARGO ?= cargo
PREFIX ?= $(HOME)/.local
BINDIR ?= $(PREFIX)/bin
CERTS_DIR ?=
SERVER_SAN ?=
BENCH_ARGS ?=

.DEFAULT_GOAL := help
.PHONY: help build release check fmt fmt-check clippy test test-integration verify bench certs install clean

help: ## Show available targets
	@awk 'BEGIN { FS = ":.*## " } /^[a-zA-Z_-]+:.*## / { printf "  %-16s %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

build: ## Build debug binaries and workspace crates
	$(CARGO) build --workspace --bins

release: ## Build optimized release binaries
	$(CARGO) build --workspace --release --bins

check: ## Type-check the workspace and all targets
	$(CARGO) check --workspace --all-targets

fmt: ## Format all Rust sources
	$(CARGO) fmt --all

fmt-check: ## Check formatting without modifying files
	$(CARGO) fmt --all -- --check

clippy: ## Run clippy with warnings denied
	$(CARGO) clippy --workspace --all-targets -- -D warnings

test: ## Run the entire workspace test suite
	$(CARGO) test --workspace

test-integration: ## Run loopback integration tests serially
	$(CARGO) test -p fashd --test integration -- --test-threads=1

verify: fmt-check clippy test ## Run formatting, clippy, and all tests

bench: ## Run the loopback benchmark (BENCH_ARGS=...)
	$(if $(BENCH_ARGS),env $(BENCH_ARGS),) scripts/bench.sh

certs: ## Generate mTLS certs (CERTS_DIR=... SERVER_SAN=...)
	scripts/gen-certs.sh "$(CERTS_DIR)" "$(SERVER_SAN)"

install: release ## Install release binaries (BINDIR=...)
	install -Dm755 target/release/fashd "$(BINDIR)/fashd"
	install -Dm755 target/release/fash "$(BINDIR)/fash"

clean: ## Remove Cargo build artifacts
	$(CARGO) clean
