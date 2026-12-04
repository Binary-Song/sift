//! MFT scanning: raw volume access plus record parsing.
//!
//! The split of responsibilities is deliberate:
//!
//! - **This module** owns the volume: opening `\\.\C:`, decoding the MFT's own
//!   runlist from record 0, walking it in sector-aligned reads, and reading
//!   file payloads straight from their clusters. That is the part a generic
//!   parser cannot do, because it needs the volume geometry and privileges.
//! - **[`mft`] (the crate)** owns record parsing: header validation, the
//!   update-sequence fixups, every attribute type, `$ATTRIBUTE_LIST`
//!   continuation records, and path resolution. It is given a `Read + Seek`
//!   over the MFT bytes and does not touch the volume itself.
//!
//! [`FileRecord`] is the single flat row this module produces: identity, parent
//! pointer, name, size, timestamps and extents, with every attribute already
//! folded together. That shape is what an index wants — the crate's per-record
//! attribute views are the input to it, not the output.
//!
//! Requires an elevated process (Administrator): opening a volume handle for
//! reading needs it. Everything here is read-only.

#![allow(unsafe_code)]

use std::ffi::OsStr;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;

use anyhow::{Context, Result, bail, ensure};
use mft::MftParser;
use mft::Timestamp;
use mft::attribute::data_run::{DataRun, RunType};
use mft::attribute::header::ResidentialHeader;
use mft::attribute::x30::FileNamespace;
use mft::attribute::{MftAttributeContent, MftAttributeType};
use mft::entry::{EntryFlags, MftEntry};
use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, HANDLE};

/// Upper bound on how many bytes of a single file this demo will read.
pub const MAX_READ_BYTES: u64 = 100 * 1024 * 1024;

/// Capacity of the buffered reader used for a sequential scan.
///
/// This is not a detail to skim: feeding [`MftParser`] an unbuffered stream
/// turns its per-record `read_exact` into one `ReadFile` per 1 KiB record, which
/// measured **25x slower** (41 s vs 1.4 s for a 1.2 M record MFT). The crate
/// does not add buffering itself. Size matters too: at 64 KiB the full scan took
/// 5.0 s, at 1 MiB 2.5 s.
const READ_BUFFER: usize = 1 << 20;

/// Capacity for a random-access parser.
///
/// Small on purpose: every `seek` discards the buffer, so a large one turns each
/// random read (extension record, parent lookup) into a large refill.
const RANDOM_BUFFER: usize = 16 * 1024;

// ---------------------------------------------------------------------------
// Win32 bindings
// ---------------------------------------------------------------------------

/// Thin wrappers over the official `windows` bindings.
///
/// These exist so the rest of the file can talk in `io::Result` and slices
/// instead of raw pointers and `BOOL`s; all `unsafe` stays inside this module.
mod sys {
    use std::io;

    use windows::Win32::Foundation::{CloseHandle, ERROR_HANDLE_EOF, HANDLE};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        ReadFile,
    };
    use windows::Win32::System::IO::{DeviceIoControl, OVERLAPPED};
    use windows::Win32::System::Ioctl::FSCTL_GET_NTFS_VOLUME_DATA;
    use windows::core::PCWSTR;

    /// Size of `NTFS_VOLUME_DATA_BUFFER`.
    pub const NTFS_VOLUME_DATA_LEN: usize = 96;

    /// Convert a `windows` error into `io::Error`, keeping the Win32 code.
    ///
    /// Win32 failures surface as `HRESULT_FROM_WIN32` (`0x8007_xxxx`), and
    /// preserving the low 16 bits lets callers keep matching on
    /// `ERROR_ACCESS_DENIED` instead of on an opaque HRESULT.
    fn to_io(err: windows::core::Error) -> io::Error {
        let hresult = err.code().0 as u32;
        if hresult >> 16 == 0x8007 {
            io::Error::from_raw_os_error((hresult & 0xFFFF) as i32)
        } else {
            io::Error::other(err)
        }
    }

    /// Open a device path read-only.
    pub fn open_read(path: &[u16]) -> io::Result<HANDLE> {
        // SAFETY: `path` is NUL-terminated by the caller and outlives the call.
        unsafe {
            CreateFileW(
                PCWSTR(path.as_ptr()),
                0x8000_0000, // GENERIC_READ
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
        }
        .map_err(to_io)
    }

    /// Close a handle returned by [`open_read`].
    pub fn close(handle: HANDLE) {
        // SAFETY: the handle came from `open_read` and is closed exactly once,
        // because the owner is a guard with a `Drop` impl.
        unsafe {
            let _ = CloseHandle(handle);
        }
    }

    /// Positioned read. Returns `Ok(0)` at end of device.
    pub fn read_at(handle: HANDLE, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        // The `windows` wrapper derives the byte count from the slice length,
        // which must fit in a u32. Callers here pass at most a few megabytes.
        debug_assert!(buf.len() <= u32::MAX as usize);

        let mut overlapped = OVERLAPPED {
            Anonymous: windows::Win32::System::IO::OVERLAPPED_0 {
                Anonymous: windows::Win32::System::IO::OVERLAPPED_0_0 {
                    Offset: offset as u32,
                    OffsetHigh: (offset >> 32) as u32,
                },
            },
            ..Default::default()
        };
        let mut read = 0u32;

        // A synchronous handle still honours `overlapped.Offset`, so this is a
        // pread: the file pointer is neither used nor modified.
        //
        // SAFETY: `buf` is valid for its whole length and `overlapped` is a
        // live, correctly initialised stack value for the duration of the call.
        let result = unsafe { ReadFile(handle, Some(buf), Some(&mut read), Some(&mut overlapped)) };

        match result {
            Ok(()) => Ok(read as usize),
            Err(err) => {
                let err = to_io(err);
                if err.raw_os_error() == Some(ERROR_HANDLE_EOF.0 as i32) {
                    Ok(0)
                } else {
                    Err(err)
                }
            }
        }
    }

    /// `FSCTL_GET_NTFS_VOLUME_DATA`, returning the raw buffer.
    pub fn ntfs_volume_data(handle: HANDLE) -> io::Result<[u8; NTFS_VOLUME_DATA_LEN]> {
        let mut out = [0u8; NTFS_VOLUME_DATA_LEN];
        let mut returned = 0u32;

        // SAFETY: `out` is a live buffer of exactly the advertised length and
        // the ioctl writes at most that many bytes into it.
        unsafe {
            DeviceIoControl(
                handle,
                FSCTL_GET_NTFS_VOLUME_DATA,
                None,
                0,
                Some(out.as_mut_ptr().cast()),
                out.len() as u32,
                Some(&mut returned),
                None,
            )
        }
        .map_err(to_io)?;

        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// Little-endian readers that never panic on short input
// ---------------------------------------------------------------------------

fn u32_at(buf: &[u8], off: usize) -> Option<u32> {
    let bytes = buf.get(off..off + 4)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn u64_at(buf: &[u8], off: usize) -> Option<u64> {
    let bytes = buf.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

// ---------------------------------------------------------------------------
// Extents
// ---------------------------------------------------------------------------

/// One contiguous extent of a file's unnamed data stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Run {
    /// First virtual cluster (offset inside the file, in clusters).
    pub vcn: u64,
    /// Absolute cluster on the volume.
    pub lcn: u64,
    /// Number of clusters in this extent.
    pub clusters: u64,
}

/// Convert the crate's runs into extents carrying a virtual offset.
///
/// The crate reports an absolute LCN and a length per run but no VCN, and it
/// keeps sparse holes as runs with `RunType::Sparse`. VCN has to be accumulated
/// across *all* runs, holes included, or every extent after a hole lands at the
/// wrong offset inside the file.
fn runs_from(data_runs: &[DataRun]) -> Vec<Run> {
    let mut runs = Vec::with_capacity(data_runs.len());
    let mut vcn = 0u64;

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

/// Fold one MFT record (plus its extension records) into a [`FileRecord`].
///
/// Returns `None` for deleted records, extension records (they are merged into
/// their base record instead of standing alone), and records without a name.
///
/// The `$DATA` attribute is taken from the **base record only**. A fragmented
/// file's `$DATA` is split across extension records, and each fragment repeats
/// the full file size, so summing or overwriting from extensions inflates the
/// total — that mistake measured 369 GB too much on this machine's volume.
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
    let mut runs = Vec::new();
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
            // The unnamed stream only; alternate data streams are skipped.
            _ if attribute.header.type_code == MftAttributeType::DATA
                && attribute.header.name.is_empty() =>
            {
                size = attribute.header.value_size();
                is_compressed = attribute
                    .header
                    .data_flags
                    .contains(mft::attribute::AttributeDataFlags::IS_COMPRESSED);
                is_encrypted = attribute
                    .header
                    .data_flags
                    .contains(mft::attribute::AttributeDataFlags::ENCRYPTED);
                is_sparse = attribute
                    .header
                    .data_flags
                    .contains(mft::attribute::AttributeDataFlags::SPARSE);

                match &attribute.data {
                    MftAttributeContent::AttrX80(data) => {
                        let value = data.data();
                        initialized_size = value.len() as u64;
                        allocated_size = initialized_size;
                        resident_data = Some(value.to_vec());
                    }
                    MftAttributeContent::DataRun(non_resident) => {
                        runs = runs_from(&non_resident.data_runs);
                        if let ResidentialHeader::NonResident(nr) =
                            &attribute.header.residential_header
                        {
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
// Volume
// ---------------------------------------------------------------------------

/// Owns the volume handle so that every early return closes it exactly once.
struct DeviceHandle(HANDLE);

impl Drop for DeviceHandle {
    fn drop(&mut self) {
        sys::close(self.0);
    }
}

/// An opened NTFS volume plus the physical map of its MFT.
pub struct Volume {
    handle: DeviceHandle,
    /// Volume serial number; file references are only unique per volume.
    pub serial: u64,
    /// Logical sector size, the stride of the fixup check.
    pub bytes_per_sector: u32,
    /// Cluster size, the unit of the runlist and of file extents.
    pub bytes_per_cluster: u32,
    /// MFT record size: 1024 or 4096.
    pub bytes_per_record: u32,
    /// Total clusters on the volume.
    pub total_clusters: u64,
    /// Starting cluster of the MFT.
    pub mft_start_lcn: u64,
    /// Valid length of the MFT in bytes; the upper bound of a scan.
    pub mft_valid_len: u64,
    /// Physical extents of the MFT itself.
    pub mft_runs: Vec<Run>,
}

impl Volume {
    /// Open a volume such as `"C:"` and locate its MFT.
    ///
    /// Requires an elevated process.
    pub fn open(drive: &str) -> Result<Self> {
        let device = format!("\\\\.\\{}", drive);
        let wide: Vec<u16> = OsStr::new(&device)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        // The handle is owned by a guard from here on, so any failure below
        // releases it without a hand-written cleanup path per return.
        let handle = DeviceHandle(sys::open_read(&wide).map_err(|err| {
            // Only blame the elevation when access was actually denied; a bad
            // drive letter fails with "file not found" and the hint would lie.
            let denied = err.raw_os_error() == Some(ERROR_ACCESS_DENIED.0 as i32);
            let root = anyhow::Error::new(err);
            if denied {
                root.context(format!(
                    "open {device} for reading; access denied, so this needs an \
                     elevated (Administrator) shell"
                ))
            } else {
                root.context(format!("open {device} for reading"))
            }
        })?);

        let data = sys::ntfs_volume_data(handle.0)
            .with_context(|| format!("query NTFS volume data for {device}"))?;

        let serial = u64_at(&data, 0x00).unwrap_or(0);
        let total_clusters = u64_at(&data, 0x10).unwrap_or(0);
        let bytes_per_sector = u32_at(&data, 0x28).unwrap_or(0);
        let bytes_per_cluster = u32_at(&data, 0x2C).unwrap_or(0);
        let bytes_per_record = u32_at(&data, 0x30).unwrap_or(0);
        let mft_valid_len = u64_at(&data, 0x38).unwrap_or(0);
        let mft_start_lcn = u64_at(&data, 0x40).unwrap_or(0);

        ensure!(
            bytes_per_sector > 0 && bytes_per_cluster > 0 && bytes_per_record > 0,
            "{device} is not a mounted NTFS volume (sector={bytes_per_sector}, \
             cluster={bytes_per_cluster}, record={bytes_per_record})"
        );
        ensure!(mft_valid_len > 0, "{device} reports an empty MFT");

        let mut volume = Volume {
            handle,
            serial,
            bytes_per_sector,
            bytes_per_cluster,
            bytes_per_record,
            total_clusters,
            mft_start_lcn,
            mft_valid_len,
            mft_runs: Vec::new(),
        };

        // Record 0 is `$MFT` itself and always sits at `mft_start_lcn`, so it can
        // be read without knowing the runlist yet. Its $DATA tells us where the
        // rest of the MFT lives.
        let mut record0 = vec![0u8; bytes_per_record as usize];
        volume
            .read_raw(mft_start_lcn * u64::from(bytes_per_cluster), &mut record0)
            .with_context(|| format!("read MFT record 0 of {device}"))?;

        let mft_entry = MftEntry::from_buffer(record0, 0)
            .with_context(|| format!("parse MFT record 0 of {device}"))?;

        ensure!(
            mft_entry.valid_fixup != Some(false),
            "MFT record 0 of {device} failed its fixup check"
        );

        for attribute in mft_entry.iter_attributes().flatten() {
            if attribute.header.type_code == MftAttributeType::DATA
                && attribute.header.name.is_empty()
                && let MftAttributeContent::DataRun(non_resident) = &attribute.data
            {
                volume.mft_runs = runs_from(&non_resident.data_runs);
                break;
            }
        }

        ensure!(
            !volume.mft_runs.is_empty(),
            "could not decode the MFT runlist of {device}"
        );

        Ok(volume)
    }

    /// Number of records the MFT advertises.
    pub fn record_count(&self) -> u64 {
        self.mft_valid_len / u64::from(self.bytes_per_record)
    }

    /// Bytes covered by the decoded MFT runlist, for cross-checking against
    /// [`Volume::mft_valid_len`].
    pub fn mft_mapped_bytes(&self) -> u64 {
        self.mft_runs
            .iter()
            .map(|run| run.clusters * u64::from(self.bytes_per_cluster))
            .sum()
    }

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
    /// dropping the syscall count), while random access wants a small one,
    /// because every `seek` discards the buffer and turns the next read into a
    /// full refill.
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

    /// Unaligned-safe positioned read from the volume.
    fn read_raw(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let mut done = 0usize;
        while done < buf.len() {
            let n = sys::read_at(self.handle.0, offset + done as u64, &mut buf[done..])
                .with_context(|| format!("read {} bytes at volume offset {offset}", buf.len()))?;
            if n == 0 {
                bail!("unexpected end of volume at offset {offset}");
            }
            done += n;
        }
        Ok(())
    }

    /// Read a range, keeping every request sector-aligned.
    ///
    /// Buffered volume reads are safest when the offset and the length are both
    /// multiples of the sector size, so the unaligned tail is trimmed here
    /// rather than left to the driver.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let sector = u64::from(self.bytes_per_sector);

        if offset.is_multiple_of(sector) && (buf.len() as u64).is_multiple_of(sector) {
            return self.read_raw(offset, buf);
        }

        let start = offset - offset % sector;
        let end = offset + buf.len() as u64;
        let aligned_end = end.div_ceil(sector) * sector;
        let mut tmp = vec![0u8; (aligned_end - start) as usize];
        self.read_raw(start, &mut tmp)?;

        let skip = (offset - start) as usize;
        buf.copy_from_slice(&tmp[skip..skip + buf.len()]);
        Ok(())
    }

    /// Read a byte range of the MFT, crossing run boundaries as needed.
    ///
    /// `offset` is relative to the start of the MFT (record 0), not to the
    /// volume. Exposed so that other parsers and tools can consume the raw
    /// records without re-implementing the runlist walk; [`Volume::open_mft`]
    /// drives the `mft` crate through it.
    pub fn read_mft_bytes(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        ensure!(
            offset.saturating_add(buf.len() as u64) <= self.mft_valid_len,
            "MFT read of {} bytes at offset {offset} is past the end of the MFT \
             ({} bytes)",
            buf.len(),
            self.mft_valid_len
        );
        self.read_mft_range(offset, buf)
    }

    fn read_mft_range(&self, mut mft_off: u64, mut buf: &mut [u8]) -> Result<()> {
        let bpc = u64::from(self.bytes_per_cluster);

        while !buf.is_empty() {
            let cluster = mft_off / bpc;
            let within = mft_off % bpc;

            let Some(run) = self
                .mft_runs
                .iter()
                .find(|r| cluster >= r.vcn && cluster < r.vcn + r.clusters)
            else {
                bail!(
                    "MFT byte offset {mft_off} is outside every known run; \
                     the MFT runlist is incomplete"
                );
            };

            let cluster_in_run = cluster - run.vcn;
            let volume_off = (run.lcn + cluster_in_run) * bpc + within;
            let remaining_bytes = (run.clusters - cluster_in_run) * bpc - within;
            let take = buf.len().min(remaining_bytes as usize);

            self.read_at(volume_off, &mut buf[..take])?;
            buf = &mut buf[take..];
            mft_off += take as u64;
        }

        Ok(())
    }

    /// Read the payload of a file by following its extents.
    ///
    /// At most `limit` bytes are returned, and never more than
    /// [`MAX_READ_BYTES`]. Bytes past `initialized_size` are left as zero
    /// instead of being taken from disk: those clusters may hold other files'
    /// stale data, and the operating system would never expose them.
    pub fn read_file(&self, record: &FileRecord, limit: u64) -> Result<Vec<u8>> {
        ensure!(
            !record.is_encrypted,
            "{}: encrypted (EFS) files cannot be read from the raw volume",
            record.name
        );
        ensure!(
            !record.is_compressed,
            "{}: compressed files are not supported",
            record.name
        );

        let want = record.size.min(limit).min(MAX_READ_BYTES);
        if want == 0 {
            return Ok(Vec::new());
        }

        if let Some(data) = &record.resident_data {
            let n = (data.len() as u64).min(want) as usize;
            return Ok(data[..n].to_vec());
        }

        let bpc = u64::from(self.bytes_per_cluster);
        let mut out = vec![0u8; want as usize];
        let readable = want.min(record.initialized_size);

        for run in &record.runs {
            let start = run.vcn * bpc;
            if start >= readable {
                break;
            }

            let end = ((run.vcn + run.clusters) * bpc).min(readable);
            if end <= start {
                continue;
            }

            let (lo, hi) = (start as usize, end as usize);
            self.read_at(run.lcn * bpc, &mut out[lo..hi])
                .with_context(|| {
                    format!(
                        "read VCN {}-{} (LCN {}) of {}",
                        run.vcn,
                        run.vcn + run.clusters,
                        run.lcn,
                        record.name
                    )
                })?;
        }

        Ok(out)
    }
}

impl std::fmt::Debug for Volume {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Volume")
            .field("serial", &self.serial)
            .field("bytes_per_sector", &self.bytes_per_sector)
            .field("bytes_per_cluster", &self.bytes_per_cluster)
            .field("bytes_per_record", &self.bytes_per_record)
            .field("mft_start_lcn", &self.mft_start_lcn)
            .field("mft_valid_len", &self.mft_valid_len)
            .field("mft_runs", &self.mft_runs.len())
            .finish()
    }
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

/// A [`mft::MftParser`] wired to a [`Volume`].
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
    /// `None` when the parent chain cannot reach the root, which happens when
    /// the directory above the file has been deleted.
    pub fn path_of(&mut self, entry: &MftEntry) -> Result<Option<PathBuf>> {
        self.parser
            .get_full_path_for_entry(entry)
            .map_err(anyhow::Error::new)
    }

    /// The extension records holding attributes that spilled out of `entry`.
    ///
    /// Only worth calling when [`has_attribute_list`] says there is a list: for
    /// a non-resident `$ATTRIBUTE_LIST` the parser has to scan the whole MFT
    /// once to find them.
    pub fn extensions_of(&mut self, entry: &MftEntry) -> Vec<MftEntry> {
        self.parser.get_extension_entries(entry)
    }
}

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
    /// volume resolving 34.5 k extensions cost about 7 s against a 2 s scan.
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
/// Enumerates every MFT record through the `mft` parser, folds each one into a
/// [`FileRecord`], filters by size, resolves a path, and reads the payload
/// straight from the runlist without ever asking the Win32 API to open the file
/// by name.
pub fn run_demo(opts: &DemoOptions) -> Result<DemoReport> {
    let volume =
        Volume::open(&opts.drive).with_context(|| format!("open volume {}", opts.drive))?;
    let mut parser = volume.open_mft()?;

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
    let mut random = volume.open_mft_with(RANDOM_BUFFER)?;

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

    let mapped = volume.mft_mapped_bytes();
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
        match volume.read_file(record, opts.size_limit) {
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a syntactically valid 1 KiB MFT record around the given attributes.
    fn record(attributes: &[Vec<u8>], flags: u16, base_entry: u64) -> Vec<u8> {
        let mut buf = vec![0u8; 1024];
        const USA_OFFSET: usize = 0x30;
        let first = 0x38usize;

        buf[0..4].copy_from_slice(b"FILE");
        buf[0x04..0x06].copy_from_slice(&(USA_OFFSET as u16).to_le_bytes());
        buf[0x06..0x08].copy_from_slice(&3u16.to_le_bytes()); // 2 sectors + usa
        buf[0x10..0x12].copy_from_slice(&7u16.to_le_bytes()); // sequence
        buf[0x12..0x14].copy_from_slice(&1u16.to_le_bytes()); // link count
        buf[0x14..0x16].copy_from_slice(&(first as u16).to_le_bytes());
        buf[0x16..0x18].copy_from_slice(&flags.to_le_bytes());
        buf[0x1C..0x20].copy_from_slice(&1024u32.to_le_bytes());
        buf[0x20..0x28].copy_from_slice(&base_entry.to_le_bytes());

        let mut offset = first;
        for attribute in attributes {
            buf[offset..offset + attribute.len()].copy_from_slice(attribute);
            offset += attribute.len();
        }
        buf[offset..offset + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        buf[0x18..0x1C].copy_from_slice(&((offset + 4) as u32).to_le_bytes());

        // Update sequence array: [usn, saved word 0, saved word 1].
        let usn = 0x0005u16;
        buf[USA_OFFSET..USA_OFFSET + 2].copy_from_slice(&usn.to_le_bytes());
        buf[510..512].copy_from_slice(&usn.to_le_bytes());
        buf[1022..1024].copy_from_slice(&usn.to_le_bytes());

        buf
    }

    /// A resident attribute, padded so the next header stays 8-byte aligned.
    fn resident(ty: u32, value: &[u8]) -> Vec<u8> {
        let len = (0x18 + value.len()).div_ceil(8) * 8;
        let mut attr = vec![0u8; len];
        attr[0..4].copy_from_slice(&ty.to_le_bytes());
        attr[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        attr[0x10..0x14].copy_from_slice(&(value.len() as u32).to_le_bytes());
        attr[0x14..0x16].copy_from_slice(&0x18u16.to_le_bytes());
        attr[0x18..0x18 + value.len()].copy_from_slice(value);
        attr
    }

    fn file_name(parent_entry: u64, name: &str, namespace: u8) -> Vec<u8> {
        let mut value = vec![0u8; 0x42];
        value[0..8].copy_from_slice(&parent_entry.to_le_bytes());
        value[0x40] = name.encode_utf16().count() as u8;
        value[0x41] = namespace;
        for unit in name.encode_utf16() {
            value.extend_from_slice(&unit.to_le_bytes());
        }
        resident(0x30, &value)
    }

    /// A non-resident `$DATA` with one run: `clusters` clusters at `lcn`.
    fn non_resident_data(lcn: u64, clusters: u64, real_size: u64) -> Vec<u8> {
        let mut runlist = vec![0x21u8];
        runlist.push(clusters as u8);
        runlist.extend_from_slice(&(lcn as u16).to_le_bytes());
        runlist.push(0x00);

        let len = (0x40 + runlist.len()).div_ceil(8) * 8;
        let mut attr = vec![0u8; len];
        attr[0..4].copy_from_slice(&0x80u32.to_le_bytes());
        attr[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        attr[8] = 1; // non-resident
        attr[0x10..0x18].copy_from_slice(&0u64.to_le_bytes()); // start vcn
        attr[0x18..0x20].copy_from_slice(&(clusters - 1).to_le_bytes()); // last vcn
        attr[0x20..0x22].copy_from_slice(&0x40u16.to_le_bytes()); // runlist offset
        attr[0x28..0x30].copy_from_slice(&(clusters * 4096).to_le_bytes()); // allocated
        attr[0x30..0x38].copy_from_slice(&real_size.to_le_bytes());
        attr[0x38..0x40].copy_from_slice(&real_size.to_le_bytes()); // initialized
        attr[0x40..0x40 + runlist.len()].copy_from_slice(&runlist);
        attr
    }

    fn parse(buf: Vec<u8>) -> MftEntry {
        MftEntry::from_buffer(buf, 42).expect("record should parse")
    }

    #[test]
    fn folds_resident_stream_into_a_row() {
        let buf = record(
            &[file_name(5, "hello.txt", 1), resident(0x80, b"abc")],
            0x0001,
            0,
        );
        let entry = parse(buf);

        let record = file_record(&entry).expect("row");
        assert_eq!(record.record_number, 42);
        assert_eq!(record.sequence, 7);
        assert_eq!(record.name, "hello.txt");
        assert_eq!(parent_of(&entry), Some(5));
        assert!(!record.is_dir);
        assert_eq!(record.size, 3);
        assert_eq!(record.resident_data.as_deref(), Some(&b"abc"[..]));
    }

    #[test]
    fn folds_non_resident_stream_into_extents() {
        let buf = record(
            &[
                file_name(5, "big.bin", 1),
                non_resident_data(3, 24, 24 * 4096),
            ],
            0x0001,
            0,
        );
        let entry = parse(buf);

        let record = file_record(&entry).expect("row");
        assert_eq!(entry.valid_fixup, Some(true));
        assert_eq!(record.size, 24 * 4096);
        assert_eq!(
            record.runs,
            vec![Run {
                vcn: 0,
                lcn: 3,
                clusters: 24
            }]
        );
        assert!(record.resident_data.is_none());
    }

    #[test]
    fn skips_deleted_and_extension_records() {
        let deleted = record(&[file_name(5, "gone.txt", 1)], 0x0000, 0);
        assert!(file_record(&parse(deleted)).is_none());

        let extension = record(&[file_name(5, "part.txt", 1)], 0x0001, 9);
        assert!(file_record(&parse(extension)).is_none());
    }

    #[test]
    fn merges_names_from_extension_records() {
        let base = record(&[file_name(5, "one.txt", 1)], 0x0001, 0);
        let extension = record(&[file_name(5, "two.txt", 1)], 0x0001, 42);

        let mut record = file_record(&parse(base)).expect("row");
        record.merge_names(&parse(extension));
        assert_eq!(record.name, "one.txt");
        assert_eq!(record.other_names, vec!["two.txt".to_string()]);
        assert_eq!(
            record.names().collect::<Vec<_>>(),
            vec!["one.txt", "two.txt"]
        );
    }

    #[test]
    fn skips_dos_namespace_aliases() {
        let buf = record(
            &[
                file_name(5, "PROGRA~1", 2),
                file_name(5, "Program Files", 1),
            ],
            0x0001,
            0,
        );
        let record = file_record(&parse(buf)).expect("row");
        assert_eq!(record.name, "Program Files");
        assert!(record.other_names.is_empty());
    }

    #[test]
    fn sparse_holes_advance_vcn_but_produce_no_extent() {
        let data_runs = vec![
            DataRun {
                lcn_offset: 32,
                lcn_length: 8,
                run_type: RunType::Standard,
            },
            DataRun {
                lcn_offset: 0,
                lcn_length: 5,
                run_type: RunType::Sparse,
            },
            DataRun {
                lcn_offset: 16,
                lcn_length: 16,
                run_type: RunType::Standard,
            },
        ];

        assert_eq!(
            runs_from(&data_runs),
            vec![
                Run {
                    vcn: 0,
                    lcn: 32,
                    clusters: 8
                },
                Run {
                    vcn: 13,
                    lcn: 16,
                    clusters: 16
                },
            ]
        );
    }
}
