//! `sift-sdk` — core SDK for Sift.
//!
//! This crate is currently a placeholder scaffold so the workspace compiles and
//! publishes cleanly; the public API will be added as functionality lands.
//!
//! Lints (`unsafe_code = "forbid"`, `missing_docs = "warn"`) are inherited from
//! the workspace via `[lints] workspace = true`.

/// Crate version, sourced from `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_matches_manifest() {
        assert_eq!(VERSION, env!("CARGO_PKG_VERSION"));
    }
}
