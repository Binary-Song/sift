//! NTFS: raw volume access and MFT scanning.
//!
//! Three layers, each one only knowing what it can actually see:
//!
//! - [`sys`] — the Win32 calls. The only module with `unsafe`, and the allow is
//!   scoped to that file.
//! - [`volume::Volume`] — opens `\\.\C:`, decodes the MFT's own runlist from
//!   record 0, reads in sector-aligned chunks, and reads file payloads from their
//!   clusters. It knows clusters and byte offsets, nothing about NTFS records.
//! - [`mft::Mft`] — the [`mft`] crate wired to a volume through a `Read + Seek`
//!   adapter, plus [`mft::FileRecord`], the flat row an index consumes. It knows
//!   records, nothing about where the MFT sits on disk.
//!
//! The split matters because the two halves have opposite performance profiles:
//! the volume layer wants large sequential reads, while the parser's random
//! access (extension records, parent lookups) wants a small buffer. Keeping them
//! apart is what lets [`run_demo`] open both.
//!
//! Requires an elevated process (Administrator): opening a volume handle for
//! reading needs it. Everything here is read-only.

mod sys;

pub mod mft;
pub mod volume;

use ::mft::entry::{EntryFlags, MftEntry};
use anyhow::{Context, Result};

pub use self::mft::MAX_READ_BYTES;
pub use self::mft::{FileRecord, Mft, file_record, has_attribute_list, parent_of};
pub use self::volume::{Run, Volume};

// ---------------------------------------------------------------------------
// Demo driver
// ---------------------------------------------------------------------------

/// Knobs for [`run_demo`].
#[derive(Debug, Clone)]
pub struct DemoOptions {
    /// Volume to scan, e.g. `"C:"`.
    pub drive: String,
    /// Files at or below this size are eligible for content extraction.
    pub size_limit: u64,
    /// How many eligible files to actually read, picked largest first.
    pub samples: usize,
    /// Follow `$ATTRIBUTE_LIST` into extension records to collect all names.
    ///
    /// Off by default: each extension record is a random read, and on this
    /// volume resolving 22 k extensions cost about 7 s against a 2 s scan.
    pub resolve_extensions: bool,
}

impl Default for DemoOptions {
    fn default() -> Self {
        Self {
            drive: "C:".to_string(),
            size_limit: MAX_READ_BYTES,
            samples: 3,
            resolve_extensions: false,
        }
    }
}

/// One file whose content was read.
#[derive(Debug, Clone)]
pub struct Sample {
    /// Resolved path, or `None` when the parent chain is broken.
    pub path: Option<String>,
    /// Size according to the MFT.
    pub size: u64,
    /// Bytes actually read.
    pub bytes_read: usize,
    /// Whether the payload came straight out of the MFT record (a resident
    /// stream) rather than from clusters reached through the runlist.
    pub resident: bool,
    /// Printable head of the content, or a hex dump when it looks binary.
    pub preview: String,
    /// Why the read failed, if it did.
    pub error: Option<String>,
}

/// Everything [`run_demo`] found, ready to be printed by the caller.
#[derive(Debug)]
pub struct DemoReport {
    /// Volume that was scanned.
    pub drive: String,
    /// Volume serial number.
    pub serial: u64,
    /// Logical sector size.
    pub bytes_per_sector: u32,
    /// Cluster size.
    pub bytes_per_cluster: u32,
    /// MFT record size.
    pub bytes_per_record: u32,
    /// Valid length of the MFT.
    pub mft_valid_len: u64,
    /// Bytes covered by the decoded MFT runlist.
    pub mft_mapped_bytes: u64,
    /// Slots the MFT advertises.
    pub records: u64,
    /// Records that could be read and were not deleted.
    pub in_use: u64,
    /// Records the parser rejected.
    pub read_errors: u64,
    /// Regular files seen.
    pub files: u64,
    /// Directories seen.
    pub dirs: u64,
    /// Files at or below the size limit.
    pub eligible_files: u64,
    /// Total size of those files.
    pub eligible_bytes: u64,
    /// Number of eligible files that were compressed or encrypted.
    pub unsupported: u64,
    /// Records that had no name and could not be indexed.
    pub nameless: u64,
    /// Files whose content was read.
    pub samples: Vec<Sample>,
    /// Non-fatal problems worth showing.
    pub warnings: Vec<String>,
}

fn preview_of(bytes: &[u8]) -> String {
    let head = &bytes[..bytes.len().min(96)];
    let printable = head
        .iter()
        .all(|&b| b == b'\n' || b == b'\r' || b == b'\t' || (0x20..0x7f).contains(&b));

    if printable && !head.is_empty() {
        head.iter()
            .map(|&b| {
                if b.is_ascii_graphic() || b == b' ' {
                    b as char
                } else {
                    ' '
                }
            })
            .collect::<String>()
            .trim()
            .to_string()
    } else {
        head.iter()
            .take(32)
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// Resolve a record's path for display.
///
/// The parser returns a path relative to the volume root (`Users\a\...`), so the
/// drive prefix is added here. `None` when the parent chain is broken, which
/// happens when the directory above the file has been deleted.
fn resolve(parser: &mut Mft<'_>, entry: &MftEntry, drive: &str) -> Option<String> {
    parser
        .path_of(entry)
        .ok()
        .flatten()
        .map(|path| format!("{}\\{}", drive.trim_end_matches('\\'), path.display()))
}

/// Scan a volume and read a few files, end to end.
///
/// Enumerates every MFT record through the parser, folds each one into a
/// [`FileRecord`], filters by size, resolves a path, and reads the payload
/// straight from the runlist without ever asking the Win32 API to open the file
/// by name.
pub fn run_demo(opts: &DemoOptions) -> Result<DemoReport> {
    let volume =
        Volume::open(&opts.drive).with_context(|| format!("open volume {}", opts.drive))?;
    let mut parser = Mft::open(&volume)?;

    let mut warnings = Vec::new();
    let mut candidates: Vec<(FileRecord, Option<String>)> = Vec::new();

    let mut records = 0u64;
    let mut in_use = 0u64;
    let mut read_errors = 0u64;
    let mut files = 0u64;
    let mut dirs = 0u64;
    let mut eligible_files = 0u64;
    let mut eligible_bytes = 0u64;
    let mut unsupported = 0u64;
    let mut nameless = 0u64;
    let mut attribute_lists = 0u64;
    let mut ext_entries = 0u64;

    let total = parser.record_count();
    // Second parser with a small buffer for the random-access work, so that
    // extension and parent lookups do not evict the scanner's big buffer.
    let mut random = Mft::open_with(&volume, self::mft::RANDOM_BUFFER)?;

    for index in 0..total {
        records += 1;

        let entry = match parser.get_entry(index) {
            Ok(entry) => entry,
            Err(_) => {
                read_errors += 1;
                continue;
            }
        };

        if !entry.header.flags.contains(EntryFlags::ALLOCATED) {
            continue;
        }
        in_use += 1;

        let Some(mut record) = file_record(&entry) else {
            if entry.header.base_reference.entry == 0 {
                nameless += 1;
            }
            continue;
        };

        // Fetching extension records costs a random read per extension, and
        // measured 7.4 s for the 34.5 k extensions on this volume, so it is
        // opt-in rather than part of the sequential scan.
        if opts.resolve_extensions && record.has_attribute_list {
            attribute_lists += 1;
            let extensions = random.extensions_of(&entry);
            ext_entries += extensions.len() as u64;
            for extension in &extensions {
                record.merge_names(extension);
            }
        }

        let parent = match parent_of(&entry) {
            Some(parent) => parent,
            None => {
                // Extension records carry no name of their own and are skipped
                // here; a base record without one cannot be indexed by name.
                if entry.header.base_reference.entry == 0 {
                    nameless += 1;
                }
                continue;
            }
        };
        record.parent_record = parent;

        if record.is_dir {
            dirs += 1;
            continue;
        }
        files += 1;

        if record.size == 0 || record.size > opts.size_limit {
            continue;
        }

        eligible_files += 1;
        eligible_bytes = eligible_bytes.saturating_add(record.size);

        if record.is_compressed || record.is_encrypted {
            unsupported += 1;
            continue;
        }

        // Keep the largest files: tiny ones are resident, so they would never
        // exercise the runlist read path this demo is about.
        if candidates.len() < opts.samples {
            let path = resolve(&mut random, &entry, &opts.drive);
            candidates.push((record, path));
        } else if let Some((weakest, _)) = candidates
            .iter()
            .enumerate()
            .min_by_key(|(_, (candidate, _))| candidate.size)
            && record.size > candidates[weakest].0.size
        {
            let path = resolve(&mut random, &entry, &opts.drive);
            candidates[weakest] = (record, path);
        }
    }

    let mapped = parser.mapped_bytes();
    if mapped < volume.mft_valid_len {
        warnings.push(format!(
            "MFT runlist covers {mapped} bytes but the volume reports {}; the MFT \
             is probably fragmented, so the tail may be missed",
            volume.mft_valid_len
        ));
    }
    if attribute_lists > 0 {
        warnings.push(format!(
            "{attribute_lists} record(s) carried an $ATTRIBUTE_LIST, \
             {ext_entries} extension record(s) merged in"
        ));
    }
    if read_errors > 0 {
        warnings.push(format!("{read_errors} record(s) could not be parsed"));
    }

    let mut samples = Vec::with_capacity(candidates.len());
    for (record, path) in &candidates {
        match parser.read_file(record, opts.size_limit) {
            Ok(bytes) => samples.push(Sample {
                path: path.clone(),
                size: record.size,
                bytes_read: bytes.len(),
                resident: record.resident_data.is_some(),
                preview: preview_of(&bytes),
                error: None,
            }),
            Err(err) => samples.push(Sample {
                path: path.clone(),
                size: record.size,
                bytes_read: 0,
                resident: record.resident_data.is_some(),
                preview: String::new(),
                // `{:#}` renders the whole anyhow chain on one line.
                error: Some(format!("{err:#}")),
            }),
        }
    }

    Ok(DemoReport {
        drive: opts.drive.clone(),
        serial: volume.serial,
        bytes_per_sector: volume.bytes_per_sector,
        bytes_per_cluster: volume.bytes_per_cluster,
        bytes_per_record: volume.bytes_per_record,
        mft_valid_len: volume.mft_valid_len,
        mft_mapped_bytes: mapped,
        records,
        in_use,
        read_errors,
        files,
        dirs,
        eligible_files,
        eligible_bytes,
        unsupported,
        nameless,
        samples,
        warnings,
    })
}
