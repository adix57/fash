CARGO ?= cargo
PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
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

install: ## Build release binaries and install them with the system service
	@if [ "$$(id -u)" -eq 0 ] && [ -n "$$SUDO_USER" ]; then \
		user_home=$$(getent passwd "$$SUDO_USER" | cut -d: -f6); \
		cargo_bin="$$user_home/.cargo/bin/cargo"; \
		if [ -n "$$SUDO_USER" ] && [ -x "$$cargo_bin" ]; then \
			runuser -u "$$SUDO_USER" -- env HOME="$$user_home" CARGO_HOME="$$user_home/.cargo" RUSTUP_HOME="$$user_home/.rustup" PATH="$$user_home/.cargo/bin:/usr/local/bin:/usr/bin:/bin" "$$cargo_bin" build --workspace --release --bins; \
		else \
			$(CARGO) build --workspace --release --bins; \
		fi; \
	else \
		$(CARGO) build --workspace --release --bins; \
	fi
	install -Dm755 target/release/fashd "$(BINDIR)/fashd"
	install -Dm755 target/release/fash "$(BINDIR)/fash"
	install -Dm644 deploy/fashd-system.service "$(SYSTEMD_SYSTEM_UNIT_DIR)/fashd.service"
	install -d -m755 /etc/fash
	@if [ ! -e /etc/fash/config.toml ] && [ ! -L /etc/fash/config.toml ]; then \
		install -m600 deploy/fashd-system.toml /etc/fash/config.toml; \
	fi
	@user_name="$${SUDO_USER:-root}"; \
	user_home=$$(getent passwd "$$user_name" | cut -d: -f6); \
	user_group=$$(id -gn "$$user_name"); \
	user_config_dir="$$user_home/.config/fash"; \
	install -d -m700 -o "$$user_name" -g "$$user_group" "$$user_config_dir"; \
	if [ ! -e "$$user_config_dir/config.toml" ] && [ ! -L "$$user_config_dir/config.toml" ]; then \
		install -m600 -o "$$user_name" -g "$$user_group" deploy/fash-client.toml "$$user_config_dir/config.toml"; \
	fi; \
	if [ ! -e "$$user_config_dir/fashd.toml" ] && [ ! -L "$$user_config_dir/fashd.toml" ]; then \
		install -m600 -o "$$user_name" -g "$$user_group" deploy/fashd-user.toml "$$user_config_dir/fashd.toml"; \
	fi

clean: ## Remove Cargo build artifacts
	$(CARGO) clean
