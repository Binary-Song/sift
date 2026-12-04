//! MFT records: the `mft` crate wired to a [`Volume`], and the flat row an
//! index consumes.
//!
//! The crate does the parsing — header validation, update-sequence fixups, every
//! attribute type, `$ATTRIBUTE_LIST` continuation records, path resolution. It is
//! driven through a `Read + Seek` adapter over [`Volume`], so the MFT never has to
//! be contiguous or resident in memory.
//!
//! What is ours is the shape: [`FileRecord`] folds a record's attributes into one
//! flat row (identity, parent pointer, name, size, timestamps, extents). The
//! crate's per-attribute views are the input to that, not the output.

use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::PathBuf;

use anyhow::{Context, Result};
use mft::MftParser;
use mft::Timestamp;
use mft::attribute::data_run::{DataRun, RunType};
use mft::attribute::header::ResidentialHeader;
use mft::attribute::x30::FileNamespace;
use mft::attribute::{MftAttributeContent, MftAttributeType};
use mft::entry::{EntryFlags, MftEntry};

use super::volume::{Run, Volume};

/// Capacity of the buffered reader used for a sequential scan.
///
/// This is not a detail to skim: feeding [`MftParser`] an unbuffered stream turns
/// its per-record `read_exact` into one `ReadFile` per 1 KiB record, which
/// measured **25x slower** (41 s vs 1.4 s for a 1.2 M record MFT). The crate does
/// not add buffering itself. Size matters too: at 64 KiB the full scan took 5.0 s,
/// at 1 MiB 2.5 s.
pub(crate) const READ_BUFFER: usize = 1 << 20;

/// Capacity for a random-access parser.
///
/// Small on purpose: every `seek` discards the buffer, so a large one turns each
/// random read (extension record, parent lookup) into a large refill.
pub(crate) const RANDOM_BUFFER: usize = 16 * 1024;

// ---------------------------------------------------------------------------
// Extents
// ---------------------------------------------------------------------------

/// Convert the decoded runs of **one** attribute record into extents.
///
/// The crate reports an absolute LCN and a length per run but no VCN, and it
/// keeps sparse holes as runs with `RunType::Sparse`. VCN has to be accumulated
/// across *all* runs, holes included, or every extent after a hole lands at the
/// wrong offset inside the file.
///
/// `start_vcn` is where this attribute's stream begins. It is zero for the first
/// `$DATA` of a stream and non-zero for a continuation record, which is exactly
/// what NTFS puts in the attribute's `vnc_first` field.
fn runs_with_base(data_runs: &[DataRun], start_vcn: u64) -> Vec<Run> {
    let mut runs = Vec::with_capacity(data_runs.len());
    let mut vcn = start_vcn;

    for data_run in data_runs {
        if data_run.run_type == RunType::Standard {
            runs.push(Run {
                vcn,
                lcn: data_run.lcn_offset,
                clusters: data_run.lcn_length,
            });
        }
        // A sparse hole occupies file space but nothing on disk, so it only
        // advances VCN; the zero-filled output buffer covers its contents.
        vcn += data_run.lcn_length;
    }

    runs
}

/// Order the segments of a split stream by where they start, then concatenate.
///
/// Splitting happens when the runlist is too long for one attribute record, and
/// the segments are not guaranteed to appear in stream order inside the record,
/// so sorting by `vnc_first` is what puts them back together.
fn merge_segments(mut segments: Vec<(u64, Vec<Run>)>) -> Vec<Run> {
    segments.sort_unstable_by_key(|(start_vcn, _)| *start_vcn);

    let mut runs = Vec::new();
    for (_, segment) in segments {
        runs.extend(segment);
    }
    runs
}

/// Extents of a record's unnamed data stream.
///
/// A stream whose runlist is too long for one attribute record is split into
/// several `$DATA` attributes, each marked with the VCN it starts at. Every one
/// of them has to be collected: taking only the first would silently truncate the
/// extent list, and reads past the end of it would return zeros instead of the
/// file's real bytes.
///
/// Used to locate `$MFT`'s own extents from record 0, and as the fallback when a
/// record's stream is not resident.
pub(crate) fn runs_from(entry: &MftEntry) -> Vec<Run> {
    let mut segments = Vec::new();

    for attribute in entry.iter_attributes().flatten() {
        // Unnamed `$DATA` only. `header.name` is the *stream* name, not the
        // file's: NTFS lets one record carry several independent streams
        // (`report.pdf` alongside `report.pdf:Zone.Identifier`). Each stream has
        // its own runlist and its own VCN numbering starting at 0, so folding a
        // named one in would produce two extents both claiming VCN 0 and the
        // merge would be silently wrong — wrong bytes, no error. Alternate data
        // streams are therefore dropped rather than merged; their content is not
        // reachable through this API.
        //
        // A *split* main stream still passes this filter: its segments are all
        // unnamed, which is why the loop collects them instead of returning the
        // first.
        if attribute.header.type_code != MftAttributeType::DATA || !attribute.header.name.is_empty()
        {
            continue;
        }

        if let (
            MftAttributeContent::DataRun(non_resident),
            ResidentialHeader::NonResident(header),
        ) = (&attribute.data, &attribute.header.residential_header)
        {
            segments.push((
                header.vnc_first,
                runs_with_base(&non_resident.data_runs, header.vnc_first),
            ));
        }
    }

    merge_segments(segments)
}

// ---------------------------------------------------------------------------
// The flat row an index consumes
// ---------------------------------------------------------------------------

/// One file or directory, with every attribute already folded together.
///
/// This is the crate's per-attribute view collapsed into a single row: identity,
/// parent pointer, primary name, size, timestamps and the extents needed to read
/// the payload. A production index would keep `parent_record` and a name offset
/// rather than a full path; paths are for display and are resolved separately.
#[derive(Debug, Clone)]
pub struct FileRecord {
    /// Index of the record inside the MFT.
    pub record_number: u64,
    /// Allocation sequence number; changes whenever the slot is reused.
    pub sequence: u16,
    /// Record number of the containing directory (5 is the root).
    pub parent_record: u64,
    /// Primary name: the first `$FILE_NAME` that is not a DOS 8.3 alias.
    pub name: String,
    /// Remaining names, from hard links and from `$ATTRIBUTE_LIST` extension
    /// records. Empty for the common single-name case.
    pub other_names: Vec<String>,
    /// Whether the record describes a directory.
    pub is_dir: bool,
    /// Whether the record had an `$ATTRIBUTE_LIST`, i.e. whether names and
    /// attributes may be sitting in extension records.
    pub has_attribute_list: bool,
    /// Real size of the unnamed data stream, in bytes.
    pub size: u64,
    /// Bytes actually written; the range up to `size` past this reads as zero.
    pub initialized_size: u64,
    /// Clusters allocated for the stream.
    pub allocated_size: u64,
    /// `$STANDARD_INFORMATION` creation time.
    pub created: Timestamp,
    /// `$STANDARD_INFORMATION` last data change.
    pub modified: Timestamp,
    /// `$STANDARD_INFORMATION` last MFT change.
    pub mft_modified: Timestamp,
    /// `$STANDARD_INFORMATION` last access.
    pub accessed: Timestamp,
    /// `$DATA` is flagged compressed.
    pub is_compressed: bool,
    /// `$DATA` is flagged encrypted (EFS).
    pub is_encrypted: bool,
    /// `$DATA` is flagged sparse.
    pub is_sparse: bool,
    /// Extents of the unnamed data stream, ordered by VCN.
    pub runs: Vec<Run>,
    /// Inline payload, for streams small enough to live inside the record.
    pub resident_data: Option<Vec<u8>>,
}

impl FileRecord {
    /// Every name, primary first.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.name.as_str()).chain(self.other_names.iter().map(String::as_str))
    }

    /// Append the names held by an extension record.
    ///
    /// A file with many hard links spills its extra `$FILE_NAME` attributes into
    /// extension records; this is how those names get folded back in.
    pub fn merge_names(&mut self, extension: &MftEntry) {
        let mut extra = Vec::new();
        collect_names(extension, &mut extra);
        for name in extra {
            if name != self.name && !self.other_names.contains(&name) {
                self.other_names.push(name);
            }
        }
    }
}

/// Whether a record has an `$ATTRIBUTE_LIST`, i.e. whether its attributes may
/// have spilled into extension records.
///
/// Only attribute headers are parsed, so this is cheap enough to ask for every
/// record. Asking the parser for extension records is what is expensive: a
/// non-resident `$ATTRIBUTE_LIST` cannot be followed from the MFT alone and
/// triggers a one-off scan of the whole table.
pub fn has_attribute_list(entry: &MftEntry) -> bool {
    entry
        .iter_attribute_records_matching(Some(vec![MftAttributeType::AttributeList]))
        .next()
        .is_some()
}

fn collect_names(entry: &MftEntry, names: &mut Vec<String>) {
    for attribute in entry.iter_attributes().flatten() {
        if let MftAttributeContent::AttrX30(file_name) = &attribute.data
            && file_name.namespace != FileNamespace::DOS
        {
            names.push(file_name.name.to_utf8_string());
        }
    }
}

/// Fold one MFT record into a [`FileRecord`].
///
/// Returns `None` for deleted records, extension records (they are merged into
/// their base record instead of standing alone), and records without a name.
///
/// The `$DATA` attribute is taken from the **base record only**. A fragmented
/// file's `$DATA` is split across extension records, and each fragment repeats the
/// full file size, so summing or overwriting from extensions inflates the total —
/// that mistake measured 369 GB too much on this machine's volume.
pub fn file_record(entry: &MftEntry) -> Option<FileRecord> {
    let flags = &entry.header.flags;
    if !flags.contains(EntryFlags::ALLOCATED) {
        return None;
    }
    if entry.header.base_reference.entry != 0 {
        return None;
    }

    let mut names = Vec::new();
    collect_names(entry, &mut names);

    let name = names.first()?.clone();
    let other_names = names.split_off(1);

    let mut size = 0u64;
    let mut initialized_size = 0u64;
    let mut allocated_size = 0u64;
    let mut is_compressed = false;
    let mut is_encrypted = false;
    let mut is_sparse = false;
    // A split stream arrives as several `$DATA` attributes; keep every segment
    // with the VCN it starts at and merge them after the walk.
    let mut segments: Vec<(u64, Vec<Run>)> = Vec::new();
    let mut resident_data = None;
    let mut has_attribute_list = false;
    let mut created = Timestamp::UNIX_EPOCH;
    let mut modified = Timestamp::UNIX_EPOCH;
    let mut mft_modified = Timestamp::UNIX_EPOCH;
    let mut accessed = Timestamp::UNIX_EPOCH;

    for attribute in entry.iter_attributes().flatten() {
        if attribute.header.type_code == MftAttributeType::AttributeList {
            has_attribute_list = true;
        }
        match &attribute.data {
            MftAttributeContent::AttrX10(info) => {
                created = info.created;
                modified = info.modified;
                mft_modified = info.mft_modified;
                accessed = info.accessed;
            }
            // Main stream only; `runs_from` explains why alternate streams are
            // skipped rather than merged.
            _ if attribute.header.type_code == MftAttributeType::DATA
                && attribute.header.name.is_empty() =>
            {
                // Every segment repeats the stream's full size, so taking the
                // last value is the same as taking the first.
                size = attribute.header.value_size();
                let flags = attribute.header.data_flags;
                is_compressed |= flags.contains(mft::attribute::AttributeDataFlags::IS_COMPRESSED);
                is_encrypted |= flags.contains(mft::attribute::AttributeDataFlags::ENCRYPTED);
                is_sparse |= flags.contains(mft::attribute::AttributeDataFlags::SPARSE);

                match &attribute.data {
                    MftAttributeContent::AttrX80(data) => {
                        let value = data.data();
                        initialized_size = value.len() as u64;
                        allocated_size = initialized_size;
                        resident_data = Some(value.to_vec());
                    }
                    MftAttributeContent::DataRun(non_resident) => {
                        if let ResidentialHeader::NonResident(nr) =
                            &attribute.header.residential_header
                        {
                            segments.push((
                                nr.vnc_first,
                                runs_with_base(&non_resident.data_runs, nr.vnc_first),
                            ));
                            allocated_size = nr.allocated_length;
                            initialized_size = nr.valid_data_length;
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    let runs = merge_segments(segments);

    Some(FileRecord {
        record_number: entry.header.record_number,
        sequence: entry.header.sequence,
        parent_record: 0, // filled in by the caller, which has the parsed names
        name,
        other_names,
        is_dir: flags.contains(EntryFlags::INDEX_PRESENT),
        has_attribute_list,
        size,
        initialized_size,
        allocated_size,
        created,
        modified,
        mft_modified,
        accessed,
        is_compressed,
        is_encrypted,
        is_sparse,
        runs,
        resident_data,
    })
}

/// Record number of the directory a record sits in.
///
/// Taken from the first `$FILE_NAME` of the base record; `None` when the record
/// has no name at all.
pub fn parent_of(entry: &MftEntry) -> Option<u64> {
    for attribute in entry.iter_attributes().flatten() {
        if let MftAttributeContent::AttrX30(file_name) = &attribute.data
            && file_name.namespace != FileNamespace::DOS
        {
            return Some(file_name.parent.entry);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Parser over the volume
// ---------------------------------------------------------------------------

/// `Read + Seek` over the MFT, backed by the volume's runlist walk.
///
/// The parser needs to seek, but the MFT is not contiguous on disk, so this
/// translates a logical MFT offset into the physical read the volume layer does.
struct MftStream<'a> {
    volume: &'a Volume,
    pos: u64,
}

impl Read for MftStream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = self.volume.mft_valid_len.saturating_sub(self.pos);
        let take = (buf.len() as u64).min(remaining) as usize;
        if take == 0 {
            return Ok(0);
        }

        self.volume
            .read_mft_bytes(self.pos, &mut buf[..take])
            .map_err(io::Error::other)?;
        self.pos += take as u64;
        Ok(take)
    }
}

impl Seek for MftStream<'_> {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        let target = match from {
            SeekFrom::Start(off) => off as i64,
            SeekFrom::Current(delta) => self.pos as i64 + delta,
            SeekFrom::End(delta) => self.volume.mft_valid_len as i64 + delta,
        };
        self.pos = target.max(0) as u64;
        Ok(self.pos)
    }
}

impl Volume {
    /// Open a parser over this volume's MFT, tuned for a sequential scan.
    ///
    /// The parser borrows the volume, so reads through [`Volume::read_file`] can
    /// still happen while it is alive.
    pub fn open_mft(&self) -> Result<Mft<'_>> {
        self.open_mft_with(READ_BUFFER)
    }

    /// Open a parser with an explicit buffer size.
    ///
    /// Size matters more than it looks, in both directions: a sequential scan
    /// wants a large buffer (1 MiB cut this volume's scan from 5.0 s to 2.5 s by
    /// dropping the syscall count), while random access wants a small one, because
    /// every `seek` discards the buffer and turns the next read into a full
    /// refill.
    pub fn open_mft_with(&self, capacity: usize) -> Result<Mft<'_>> {
        let stream = MftStream {
            volume: self,
            pos: 0,
        };
        let reader = BufReader::with_capacity(capacity.max(1024), stream);
        let parser = MftParser::from_read_seek(reader, Some(self.mft_valid_len))
            .context("open the MFT with the mft parser")?;
        Ok(Mft { parser })
    }
}

/// A [`MftParser`] wired to a [`Volume`].
pub struct Mft<'a> {
    parser: MftParser<BufReader<MftStream<'a>>>,
}

impl Mft<'_> {
    /// Number of slots in the MFT, including freed ones.
    pub fn record_count(&self) -> u64 {
        self.parser.get_entry_count()
    }

    /// Read one record.
    ///
    /// Iterate with this rather than [`Mft::entries`] when you also need
    /// [`Mft::path_of`]: `get_entry` releases its borrow of the parser before
    /// returning, whereas the iterator holds on to it.
    pub fn get_entry(&mut self, index: u64) -> Result<MftEntry> {
        self.parser
            .get_entry(index)
            .with_context(|| format!("read MFT record {index}"))
    }

    /// All live records, as an iterator.
    pub fn entries(&mut self) -> impl Iterator<Item = Result<MftEntry>> + '_ {
        self.parser
            .iter_entries()
            .map(|entry| entry.map_err(anyhow::Error::new))
    }

    /// Resolve the full path of a record, cached across calls.
    ///
    /// `None` when the parent chain cannot reach the root, which happens when the
    /// directory above the file has been deleted.
    pub fn path_of(&mut self, entry: &MftEntry) -> Result<Option<PathBuf>> {
        self.parser
            .get_full_path_for_entry(entry)
            .map_err(anyhow::Error::new)
    }

    /// The extension records holding attributes that spilled out of `entry`.
    ///
    /// Only worth calling when [`has_attribute_list`] says there is a list: for a
    /// non-resident `$ATTRIBUTE_LIST` the parser has to scan the whole MFT once to
    /// find them.
    pub fn extensions_of(&mut self, entry: &MftEntry) -> Vec<MftEntry> {
        self.parser.get_extension_entries(entry)
    }
}

#[cfg(test)]
mod tests;
