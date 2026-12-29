# mclean

Safe, zero-dependency Rust CLI to reclaim Mac/Linux dev disk space (builds, caches, Docker, APFS snapshots) and redact secrets in shell history.

## What it does

`mclean` scans the current directory and everything below it, prints a complete plan of what it would touch, and asks for confirmation before changing anything. In order, it:

1. **Removes build directories** below the current directory:
   - `node_modules` (skipped with `--fast`) and `.next` next to a `package.json`
   - `target` next to a `Cargo.toml`
   - Any folder Cargo created for its builds (identified by Cargo's `CACHEDIR.TAG`, `.rustc_info.json`, a Cargo lock file one or two levels down, and only build output at its top)
2. **Removes old log files**: regular files not modified in the last 30 days inside `logs/devnet`, `logs/testnet`, and `logs/mainnet` (leaving directories, symlinks, sockets, and FIFOs intact).
3. **Removes project o1js prover keys** cached next to a `package.json` (`step-pk-*`, `wrap-vk-*`, `srs-*`, `lagrange-basis-*`, and their `.header` files).
4. **Cleans home caches** that tools rebuild or re-download on demand (npm, Cargo unpacked crates, Go module and build caches, Homebrew downloads, SP1 circuits, o1js prover keys, older Pulumi plugins, and more — `mclean info` lists them).
5. **Redacts AWS and Pulumi secrets in shell history** in place, replacing only the secret values with `REDACTED`.
6. **Prunes Docker** (`docker system prune -a -f`, then `docker builder prune -a -f` on the current local context's builder; volumes are kept).
7. **Thins local Time Machine snapshots on macOS** once removals and Docker prunes reach 1 GiB or more on the startup volume (since local snapshots keep deleted blocks allocated).
8. **Waits up to 60 s on macOS** for Docker Desktop's VM to return pruned space to the host and reports free space before and after.

`mclean info` reports, read-only, what fills a Mac's disk and what else can be freed by hand.

## Safety guarantees

- **Preview first**: prints the exact plan and asks `Proceed? [y/N]` unless `-y`/`--yes` is passed (`-n`/`--dry-run` always wins over `-y`).
- **Never follows symbolic links** during scanning, sizing, deletion, or history rewriting.
- **Skips active folders**: checks `ps` and `lsof` before the preview and again right before deletion, leaving alone any build folder or home cache in use by a running program (build, dev server, editor, or container mount command).
- **Protects tracked and critical files**: skips build folders containing git-tracked files, and always keeps Solana program keypairs (`deploy/*-keypair.json`) inside `target`.
- **Protects home and system folders**: skips `.git`, app bundles, other mounted volumes, `node_modules` without a sibling `package.json`, macOS system paths (`/Applications`, `/Library`, `/System`, `/opt`, `/usr`, `/private/etc`, `/private/var` except temp dirs, `/nix`, `/bin`, `/sbin`, `/cores`), and `~/Library` and hidden folders in `~` (unless started inside one, where it cleans git checkouts only).
- **Coding-agent worktrees**: in `~/.claude`, `~/.claude-worktrees`, `~/.codex`, `~/.cursor`, and `~/.gemini`, removes Rust build directories only.

## Install

Requires Rust `1.100.1` (pinned in [rust-toolchain.toml](rust-toolchain.toml)); `[dependencies]` is empty.

From a local clone:

```sh
make install
```

Or the release `v3.0.0` from GitHub:

```sh
git clone --depth 1 --branch v3.0.0 https://github.com/dfstio/mclean
cd mclean
make install
```

The tag cannot be moved. In the clone, `git rev-parse HEAD` must print its commit: `b448cfc07bb942d4c9ee84d7a266aee9829b1aeb01eb11f109685ead5f04662d`.

`cargo install --git` does not work for this repository: cargo cannot read repositories in git's SHA-256 format yet.

## Usage

```sh
mclean -n            # Dry run: preview everything without changing disk
mclean               # Preview and ask "Proceed? [y/N]"
mclean -y            # Run without prompting
mclean --fast        # Skip scanning/removing node_modules (much faster)
mclean info          # macOS read-only disk usage report
mclean info --all    # Include folders macOS prompts for (requires a terminal)
mclean --help        # Full option and behavior reference
mclean --version     # Print installed version
```

**Exit status**: `0` on success, dry run, or nothing to clean; `1` if a removal or history rewrite failed, confirmation was declined, or the start directory cannot be read; `2` for invalid arguments.

## Shell history redaction

Every `mclean` run scans and (on confirmation) atomically rewrites:

- `~/.zsh_history` and `~/.bash_history`
- `~/.zsh_sessions/*.history` and `*.historynew`
- `~/.bash_sessions/*.history` and `*.historynew`
- `$ZDOTDIR/.zsh_history` and `$ZDOTDIR/.zsh_sessions` (when `$ZDOTDIR` is set)
- `$HISTFILE` (when set to an absolute path)

Values are replaced in place with `REDACTED` while keeping surrounding commands, timestamps, file permissions, and non-UTF-8 bytes (such as zsh metafied bytes) untouched:

- **AWS secrets**: `AWS_SECRET_ACCESS_KEY=...`, `AWS_SESSION_TOKEN=...`, `AWS_SECURITY_TOKEN=...`, `"SecretAccessKey": ...`, `aws configure set ...`, `aws secretsmanager ... --secret-string` / `--secret-binary`, and `aws ssm put-parameter --type SecureString --value ...`. AWS access key IDs (`AKIA...` / `ASIA...`) are left untouched.
- **Pulumi secrets**: `PULUMI_ACCESS_TOKEN=...`, `PULUMI_CONFIG_PASSPHRASE=...`, `pul-...` tokens, and `pulumi config set --secret` / `set-all --secret` values (including piped and here-string inputs).

> **Note:** Open shells keep their in-memory history and write it back when they exit. Close other terminal sessions before running `mclean` (or run it again after closing them), and rotate any credentials that were previously exposed in shell history or backups.

## Platforms

- **macOS (primary)**: full feature set including `mclean info`, APFS/Time Machine local snapshot thinning, free-space tracking, and end-to-end CLI integration tests.
- **Linux**: builds and runs the core directory cleanup, home cache cleanup, shell history redaction, and Docker pruning.

## Development

```sh
make build       # Debug build (--locked)
make test        # Run unit and CLI tests (--locked, default and --all-features)
make fmt         # Format code with cargo fmt
make check-fmt   # Check formatting (run in CI)
make clippy      # Run clippy with -D warnings (default and --all-features)
make check       # Run the full ci-kit gate locally (maintainers with a ci-kit clone)
make help        # List all available targets
```

`make build`, `make test`, `make fmt`, `make check-fmt`, `make clippy`, and `make install` work standalone without `ci-kit`. CI checks are managed through `ci-kit` with `gate` as the required check. Pull requests from forks show a red `gate` because forks do not receive the read-only key for `ci-kit`; a maintainer reviews fork changes and pushes them to a branch of this repository to run CI.

## Security

Please report vulnerabilities privately — see [SECURITY.md](SECURITY.md).

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
