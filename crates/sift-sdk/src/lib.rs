//! `sift-sdk` — core SDK for Sift.
//!
//! This crate is currently a placeholder scaffold so the workspace compiles and
//! publishes cleanly; the public API will be added as functionality lands.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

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
