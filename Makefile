include ci/kit.mk

# mclean: previews, confirms and removes node_modules (not with --fast), .next and target build output, folders of any
# name Cargo made for its builds (told by its own files in them), every file older than 30 days in logs/devnet,
# logs/testnet and logs/mainnet and the prover keys o1js cached in projects below the current directory, then the home
# caches programs download or rebuild, redacts AWS and Pulumi secrets in the shell history, prunes Docker, then on
# macOS thins local Time Machine snapshots (counting Docker's space) and waits for Docker to return the space.
# It leaves alone what a program uses, build folders with files git tracks, Solana program keypairs, the folders of
# macOS and installed programs, and in ~/Library and the home folder's hidden folders all but git checkouts. Where
# coding agents work (worktrees in ~/.claude and the like) it removes Rust build folders only.
# `mclean info` reports, read-only, what fills the Mac's disk and what else could be freed by hand.
# `make help` lists targets from `## comments`; GNU make 3.81 (macOS /usr/bin/make) and 4.x.
.PHONY: build test fmt check-fmt clippy install

# The channel of rust-toolchain.toml; only `make TOOLCHAIN=x` on the command line overrides it.
TOOLCHAIN_FILE := $(shell sed -n 's/^channel = "\([^"]*\)".*/\1/p' rust-toolchain.toml)
override TOOLCHAIN := $(or $(call kit_typed,TOOLCHAIN),$(TOOLCHAIN_FILE))
ifeq ($(TOOLCHAIN),)
$(error rust-toolchain.toml has no channel)
endif
CARGO        := cargo "+$(TOOLCHAIN)"
# A make started under `cargo run` inherits CARGO (the path cargo gives its children), and make would export this
# file's value to every recipe; recipes use $(CARGO), their children find cargo on PATH.
unexport CARGO
# Where `make install` puts mclean (cargo install --root): CARGO_INSTALL_ROOT, CARGO_HOME or ~/.cargo, as cargo
# does, except that cargo's install.root config is not read. Empty means the default; a trailing slash is dropped.
override INSTALL_ROOT := $(patsubst %/,%,$(or $(call kit_typed,INSTALL_ROOT),$(INSTALL_ROOT),$(CARGO_INSTALL_ROOT),$(CARGO_HOME),$(HOME)/.cargo))
INSTALLED    := $(INSTALL_ROOT)/bin/mclean
# The [package] version, which the installed binary must report.
PKG_VERSION  := $(shell sed -n 's/^version = "\([^"]*\)".*/\1/p' Cargo.toml | head -1)

build: ## Debug build (target/debug/mclean) with the committed Cargo.lock
	$(CARGO) build --workspace --locked

test: ## Unit and CLI tests (default and --all-features, with the committed Cargo.lock)
	$(CARGO) test --workspace --locked
	$(CARGO) test --workspace --all-features --locked

fmt: ## Format the code (cargo fmt)
	$(CARGO) fmt --all

check-fmt: ## rustfmt check; make check and CI run it ([local] check in ci/repo.toml)
	$(CARGO) fmt --all --check

clippy: ## clippy -D warnings across workspace and all targets (default and --all-features)
	$(CARGO) clippy --workspace --all-targets --locked -- -D warnings
	$(CARGO) clippy --workspace --all-targets --all-features --locked -- -D warnings

# mclean builds before 2.0.0 ignore their arguments and delete at once, --version included: the version check proves
# the new binary is the one installed, and every other mclean on PATH is named so it can be deleted by hand.
install: export MCLEAN_INSTALL_ROOT := $(INSTALL_ROOT)
install: export MCLEAN_INSTALLED := $(INSTALLED)
install: export MCLEAN_PKG_VERSION := $(PKG_VERSION)
install: ## cargo install mclean into $(INSTALL_ROOT)/bin with the committed Cargo.lock; checks its --version, warns about other copies on PATH
	$(CARGO) install --path . --locked --root "$$MCLEAN_INSTALL_ROOT"
	@v=$$("$$MCLEAN_INSTALLED" --version) || exit 1; printf 'installed: %s (%s)\n' "$$v" "$$MCLEAN_INSTALLED"; \
	  test "$$v" = "mclean $$MCLEAN_PKG_VERSION" || { printf 'install: expected mclean %s, the binary printed: %s\n' "$$MCLEAN_PKG_VERSION" "$$v" >&2; exit 1; }
	@in_path=0; seen=":"; old_ifs=$$IFS; IFS=:; \
	  for d in $$PATH; do \
	    [ -n "$$d" ] || d=.; \
	    [ "$$d" = "$$MCLEAN_INSTALL_ROOT/bin" ] && in_path=1; \
	    p="$$d/mclean"; \
	    case "$$seen" in *":$$p:"*) continue ;; esac; \
	    seen="$$seen$$p:"; \
	    if [ -f "$$p" ] && [ -x "$$p" ]; then \
	      [ "$$p" -ef "$$MCLEAN_INSTALLED" ] || printf 'warning: another mclean on PATH: %s (delete it by hand: an old build ignores --dry-run)\n' "$$p"; \
	    fi; \
	  done; \
	  IFS=$$old_ifs; \
	  [ "$$in_path" -eq 1 ] || printf 'note: %s/bin is not on PATH\n' "$$MCLEAN_INSTALL_ROOT"
