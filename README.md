# sift

A Rust workspace. `sift-sdk` is the core crate; further crates are added under
`crates/`.

## Crates

| Crate | Description |
| --- | --- |
| [`sift-sdk`](crates/sift-sdk) | Core SDK for Sift (library) |

The workspace `members` uses the `crates/*` glob, so a new crate only needs to be
created under `crates/` to join the build.

## Requirements

- Rust 1.90+ (edition 2024). The floor comes from the `mft` crate.
  `rust-toolchain.toml` pins the stable channel.

## Docs

- [`docs/ntfs-attribute-list.html`](docs/ntfs-attribute-list.html) — five
  figures in one page: how `$ATTRIBUTE_LIST` points at extension records; the
  non-resident variant that forces a full-table scan; the three address spaces
  (record references, VCN, LCN); the field layout of every attribute; and a
  byte-by-byte decode of a runlist into an LCN range.

## Development

```sh
cargo check --workspace --all-targets
cargo test  --workspace
cargo fmt   --all --check
cargo clippy --workspace --all-targets -- -D warnings
```

Shared settings live in `Cargo.toml`:

- `[workspace.package]` — version, edition, MSRV, license, repository, authors,
  inherited by members via `*.workspace = true`.
- `[workspace.lints]` — `unsafe_code = "deny"` and `missing_docs = "warn"`;
  members opt in with `[lints] workspace = true`. `deny` rather than `forbid`
  so the Win32 module `sift-sdk::ntfs::sys` can scope a single `allow`.
- `[workspace.dependencies]` — shared external crates (`anyhow`, `windows`,
  `mft`) and inter-crate path deps, for members to inherit.

## License

MIT OR Apache-2.0. License files are not yet included in the repository.
