# AirCake

AirCake is the FlairiumOS package manager, rewritten in Rust. It installs,
removes, upgrades and verifies `.airp` packages and format-2 package
repositories. It is independent of Alpine and `apk`: AirCake only manages
`.airp` packages and `packages/<name>/package.json` folders.

AirCake never runs package code. Packages ship a `files/` payload tree (or the
legacy layout: binary named like the package, `*.desktop`, icon), and AirCake
places files and symlinks itself.

## Compatibility with Python AirCake

The Rust implementation reads and writes the same on-disk formats as the
Python tool:

- format-2 `package.json` metadata and `index.json` (format 2)
- the ownership database `/var/lib/aircake/db.json` (format 2), including
  records created by Python AirCake and v1 lockfile migration
- the compatibility `aircake.json` manifest and `aircake-lock.json`
- `/etc/aircake.conf`, `/etc/aircake/sources.json` and trusted minisign keys
- minisign signed indexes (`index.json` + `index.json.minisig`, Ed25519,
  BLAKE2b-512 prehash, trusted comments)
- pinned SHA-256 hashes, the index cache, single-writer lock and crash-safe
  transaction journal with rollback/recovery
- system-scope packages (`scope: system`, mirroring `/`) and local scope
  (`/usr/local`), symlinks with install-root confinement, file owner, mode and
  setuid/setgid/sticky bits
- the refusal rules: never run package code, never clobber unowned files or
  symlinks, refuse unsigned system-scope packages, refuse unsafe archives
  (absolute/`..` paths, devices, fifos, symlink parents, duplicates, size/file
  caps)

`AIRCAKE_ROOT` prefixes every system path so tests and scratch installs run
unprivileged.

## Commands

```
aircake init
aircake update
aircake list
aircake search <query>
aircake info <package>
aircake install [<package>... | <.airp file>...]
aircake installed
aircake upgrade [<package>]
aircake verify [<package>]
aircake remove <package>
aircake outdated
aircake autoremove [--dry-run]
aircake fetch <spec> <path>
aircake change <url-or-spec>
aircake source add|list|enable|disable|remove ...
aircake index --root <checkout> [--sign --key <secret.key>] [--trusted-comment <text>]
aircake keys
aircake keygen --secret <key> --public <pub> [--force]
aircake completion bash|zsh|fish
```

Global flags: `-y/--yes`, `--refresh`, `-V/--version`.

Sources are forge specs (`github:`, `bitbucket:`, `gitlab:`) or
`https://.../index.json` URLs. Extra sources are disabled by default and each
source can pin its own trusted public key.

## Features beyond Python parity

- **Conffiles.** Files shipped under `etc/` and paths listed in `package.json`
  `conffiles` are tracked with their shipped SHA-256. On upgrade an edited
  file is kept and the new version is dropped beside it as `<file>.airp-new`
  (AirCake says so in the output); an unedited file is replaced. `verify`
  accepts and reports admin edits to conffiles without failing. `remove`
  removes untouched conffiles and their `.airp-new` files, keeps edited
  conffiles, and prints a clear message for each.
- **Versioned provides.** `provides` accepts `name=version` entries (for
  example `so:libfoo.so.1=1.2.3`) as well as plain names. The resolver matches
  versioned `requires` against the provided version.
- **Declarative hooks and triggers.** Package metadata may declare
  `hooks` (named AirCake-implemented actions such as `ldconfig`,
  `font-cache`, `ca-certificates`, `icon-cache`, `desktop-database`,
  `initramfs`) and `triggers` (watched paths or `{path, action}` objects).
  Actions run once per transaction and are logged to
  `/var/lib/aircake/hooks.log`. No package-supplied code is executed.
- **Declarative users and groups.** Metadata `groups` and `users` create
  entries in the root's `/etc/passwd`, `/etc/group`, `/etc/shadow` and
  `/etc/gshadow`. Allocations use the system range 100..999, are recorded in
  the package record and in `/var/lib/aircake/accounts.json`, and are never
  reused after removal. Removal deletes only the lines AirCake created.
- **Hashes for every index entry.** `aircake index` writes a 64-hex SHA-256
  for every package: a tree hash for folder packages and the pinned file hash
  for URL `.airp` entries.

## Build

```sh
cargo build --release
cargo test
```

Static musl release build (needs a musl C toolchain for the TLS dependency):

```sh
rustup target add x86_64-unknown-linux-musl
CC_x86_64_unknown_linux_musl=musl-gcc cargo build --release --target x86_64-unknown-linux-musl
```

The release workflow (`.github/workflows/release.yml`) runs on `v*` tags,
builds static musl binaries for `x86_64-unknown-linux-musl` and
`aarch64-unknown-linux-musl`, writes `SHA256SUMS`, and publishes them to
GitHub Releases. It keeps no build caches.

## Tests

The integration tests run the real binary against real signed indexes served
over local HTTP, real zip packages, real filesystem files and real subprocess
locks. There are no mocks:

- `tests/port.rs` ports the Python AirCake test suite (dependencies,
  conflicts, ownership, legacy layout, safe unpack, symlinks, owners and
  special bits, upgrade, sources, signed index refusal, system scope).
- `tests/signed_lock.rs` covers minisign signing/verification and the
  writer lock and crash-safe journal recovery.
- `tests/features.rs` covers conffiles, versioned provides, hooks/triggers,
  users/groups and index hashing.

## License

MIT. See [LICENSE](LICENSE).
