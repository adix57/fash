CARGO ?= cargo
IS_ROOT := $(shell [ "$$(id -u)" -eq 0 ] && echo 1 || echo 0)
ifeq ($(IS_ROOT),1)
PREFIX ?= /usr/local
else
PREFIX ?= $(HOME)/.local
endif
BINDIR ?= $(PREFIX)/bin
DATADIR ?= $(PREFIX)/share
CERTS_DIR ?=
SERVER_SAN ?=
BENCH_ARGS ?=
SYSTEMD_SYSTEM_UNIT_DIR ?= $(PREFIX)/lib/systemd/system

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

install: ## Install release binaries (user: ~/.local/bin; root: system-wide)
	@if [ "$$(id -u)" -eq 0 ]; then \
		if [ -n "$$SUDO_USER" ]; then \
			user_home=$$(getent passwd "$$SUDO_USER" | cut -d: -f6); \
			cargo_bin="$$user_home/.cargo/bin/cargo"; \
			if [ -x "$$cargo_bin" ]; then \
				runuser -u "$$SUDO_USER" -- env HOME="$$user_home" CARGO_HOME="$$user_home/.cargo" RUSTUP_HOME="$$user_home/.rustup" PATH="$$user_home/.cargo/bin:/usr/local/bin:/usr/bin:/bin" "$$cargo_bin" build --workspace --release --bins; \
			else \
				$(CARGO) build --workspace --release --bins; \
			fi; \
		else \
			$(CARGO) build --workspace --release --bins; \
		fi; \
	else \
		$(CARGO) build --workspace --release --bins; \
	fi
	install -Dm755 target/release/fashd "$(BINDIR)/fashd"
	install -Dm755 target/release/fash "$(BINDIR)/fash"
	install -Dm644 -t "$(DATADIR)/fash" scripts/fash.bash scripts/fash.zsh
	@is_root=0; \
	if [ "$$(id -u)" -eq 0 ]; then is_root=1; fi; \
	if [ "$$is_root" -eq 1 ]; then \
		install -Dm644 deploy/fashd-system.service "$(SYSTEMD_SYSTEM_UNIT_DIR)/fashd.service"; \
		install -d -m755 /etc/fash; \
		if [ ! -e /etc/fash/config.toml ] && [ ! -L /etc/fash/config.toml ]; then \
			install -m600 deploy/fashd-system.toml /etc/fash/config.toml; \
		fi; \
		user_name="$${SUDO_USER:-root}"; \
		user_home=$$(getent passwd "$$user_name" | cut -d: -f6); \
		user_group=$$(id -gn "$$user_name"); \
	else \
		user_home="$$HOME"; \
		user_group="$$(id -gn)"; \
	fi; \
	user_config_dir="$$user_home/.config/fash"; \
	if [ "$$is_root" -eq 1 ]; then \
		install -d -m700 -o "$$user_name" -g "$$user_group" "$$user_config_dir"; \
	else \
		install -d -m700 "$$user_config_dir"; \
	fi; \
	for pair in "config.toml:deploy/fash-client.toml" "fashd.toml:deploy/fashd-user.toml"; do \
		dest="$$user_config_dir/$${pair%%:*}"; \
		src="$${pair#*:}"; \
		if [ ! -e "$$dest" ] && [ ! -L "$$dest" ]; then \
			if [ "$$is_root" -eq 1 ]; then \
				install -m600 -o "$$user_name" -g "$$user_group" "$$src" "$$dest"; \
			else \
				install -m600 "$$src" "$$dest"; \
			fi; \
		fi; \
	done

clean: ## Remove Cargo build artifacts
	$(CARGO) clean
