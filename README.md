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

- [`docs/ntfs-primer.html`](docs/ntfs-primer.html) — eleven figures that build
  NTFS up one concept at a time: clusters and LCN, then VCN, then the runlist and
  its byte encoding, then MFT records and attributes, then the two kinds of
  pointer, and finally `$ATTRIBUTE_LIST`.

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
