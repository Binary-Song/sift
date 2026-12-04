//! Core SDK for Sift: fast disk indexing built on direct NTFS access.
//!
//! The entry point today is [`ntfs`], a read-only NTFS layer that enumerates
//! every file on a volume and can pull file payloads straight from their
//! clusters, without going through the Win32 path-based API.

pub mod ntfs;

use std::path::PathBuf;

/// The global configuration object.
pub struct Config {
    /// The path to the index file.
    pub index_file: PathBuf,

    /// The path to the log file.
    pub log_file: PathBuf,

    /// The maximum size of the index file.
    pub index_max_size: u64,

    /// Files bigger than this size will be excluded from the index.
    pub element_max_size: u64,
}

/// A request sent to the SDK.
pub enum Request {
    /// Walk the MFT of a volume.
    ScanMft(RequestScanMFT),
}

/// Parameters for [`Request::ScanMft`].
pub struct RequestScanMFT {
    /// Volume to scan, e.g. `"C:"`.
    pub drive: String,
}

/// A response produced by the SDK.
pub enum Response {}
