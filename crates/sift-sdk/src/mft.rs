//! Minimal MFT walker: enumerate NTFS records and read file data by runlist.
//!
//! What this demo does:
//!
//! 1. opens an NTFS volume through its device path (`\\.\C:`),
//! 2. asks the volume geometry with `FSCTL_GET_NTFS_VOLUME_DATA`,
//! 3. reads MFT record 0 to learn `$MFT`'s own runlist,
//! 4. streams every record in the MFT, validating the update-sequence fixups,
//! 5. parses `$STANDARD_INFORMATION`, `$FILE_NAME` and `$DATA` out of each one,
//! 6. reads the payload of non-resident files by following their runlist.
//!
//! Deliberate simplifications, because this is a demo and not a product:
//!
//! - Windows only, NTFS only, and the calling process must be elevated
//!   (Administrator); opening a volume handle for read requires it.
//! - Only the unnamed data stream is handled. Alternate data streams are
//!   skipped, so the reported size is the size of the main stream.
//! - Compressed and encrypted files are detected and reported, but their
//!   content is not read: LZNT1 decoding and EFS key handling are out of scope.
//! - Sparse files are read correctly (holes stay zero), because the output
//!   buffer starts zeroed and holes never produce a run.
//! - `$ATTRIBUTE_LIST` continuation records are skipped, so a file with a very
//!   large number of hard links may expose fewer names than it really has.
//! - Path reconstruction keys the parent map by record number rather than by
//!   full file reference. A production index should key by the full reference
//!   so that a reused MFT slot cannot be mistaken for the original file.
//!
//! Everything here is read-only: the volume handle is opened with
//! `GENERIC_READ`, and no `FSCTL` in this module mutates the filesystem.

#![allow(unsafe_code)]

use std::collections::HashMap;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;

use anyhow::{Context, Result, bail, ensure};
use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, HANDLE};

/// Upper bound on how many bytes of a single file this demo will read.
pub const MAX_READ_BYTES: u64 = 100 * 1024 * 1024;

/// Mask that extracts the record number out of a 64-bit file reference.
const RECORD_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;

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

fn u16_at(buf: &[u8], off: usize) -> Option<u16> {
    let bytes = buf.get(off..off + 2)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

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
// Runlist
// ---------------------------------------------------------------------------

/// One extent of a non-resident stream.
///
/// The run covers virtual clusters `[vcn, vcn + clusters)` and lives at
/// absolute cluster `lcn` on the volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Run {
    /// First virtual cluster covered by this run.
    pub vcn: u64,
    /// Absolute cluster on the volume.
    pub lcn: u64,
    /// Number of clusters in this run.
    pub clusters: u64,
}

/// Decode an NTFS runlist (`mapping pairs`).
///
/// Each entry starts with a header byte: the low nibble is the width in bytes
/// of the cluster count, the high nibble is the width of the LCN delta. The LCN
/// is stored as a *signed delta* from the previous run, which is why a
/// fragmented file shows bytes that look like negative numbers. A zero header
/// terminates the list; an entry with a zero-width LCN delta is a sparse hole.
pub fn parse_runlist(data: &[u8]) -> Vec<Run> {
    let mut runs = Vec::new();
    let mut pos = 0usize;
    let mut vcn = 0u64;
    let mut lcn = 0i64;

    while pos < data.len() {
        let header = data[pos];
        if header == 0 {
            break;
        }
        pos += 1;

        let len_bytes = (header & 0x0F) as usize;
        let off_bytes = (header >> 4) as usize;
        if len_bytes == 0 || len_bytes > 8 || off_bytes > 8 {
            break;
        }
        if pos + len_bytes + off_bytes > data.len() {
            break;
        }

        let mut clusters = 0u64;
        for (i, &byte) in data[pos..pos + len_bytes].iter().enumerate() {
            clusters |= (byte as u64) << (8 * i);
        }
        pos += len_bytes;

        if off_bytes == 0 {
            // Sparse hole: consumes virtual space, occupies nothing.
            vcn += clusters;
            continue;
        }

        let mut delta = 0i64;
        for (i, &byte) in data[pos..pos + off_bytes].iter().enumerate() {
            delta |= (byte as i64) << (8 * i);
        }
        let shift = 64 - 8 * off_bytes as u32;
        delta = (delta << shift) >> shift;
        pos += off_bytes;

        lcn += delta;
        if lcn < 0 {
            break;
        }

        runs.push(Run {
            vcn,
            lcn: lcn as u64,
            clusters,
        });
        vcn += clusters;
    }

    runs
}

// ---------------------------------------------------------------------------
// Fixups
// ---------------------------------------------------------------------------

/// Undo NTFS's inter-sector protection and verify that the record is intact.
///
/// NTFS stores the last two bytes of every sector in the update-sequence array
/// and writes a per-record update sequence number over them. Two sectors of the
/// same record always carry the same number, so a record that was read while
/// being written — or a record torn by a crash — cannot pass this check.
///
/// Returns `false` when the record must be discarded.
pub fn apply_fixups(record: &mut [u8], sector_size: usize) -> bool {
    if sector_size < 2 {
        return false;
    }

    let Some(usa_offset) = u16_at(record, 0x04).map(usize::from) else {
        return false;
    };
    let Some(usa_count) = u16_at(record, 0x06).map(usize::from) else {
        return false;
    };

    if usa_count < 1 {
        return false;
    }
    let Some(usa_end) = usa_offset.checked_add(usa_count * 2) else {
        return false;
    };
    if usa_end > record.len() {
        return false;
    }

    let usn = [record[usa_offset], record[usa_offset + 1]];

    for i in 1..usa_count {
        let Some(end) = i.checked_mul(sector_size) else {
            return false;
        };
        if end > record.len() {
            return false;
        }

        let at = end - 2;
        if record[at] != usn[0] || record[at + 1] != usn[1] {
            return false;
        }

        record[at] = record[usa_offset + i * 2];
        record[at + 1] = record[usa_offset + i * 2 + 1];
    }

    true
}

// ---------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------

/// One `$FILE_NAME` attribute, i.e. one hard link of a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameEntry {
    /// File reference of the containing directory.
    pub parent_ref: u64,
    /// Decoded name.
    pub name: String,
    /// NTFS namespace: `0` POSIX, `1` Win32, `2` DOS 8.3, `3` Win32+DOS.
    pub namespace: u8,
}

/// The parts of an MFT record this demo cares about.
#[derive(Debug, Clone)]
pub struct FileEntry {
    /// Index of the record inside the MFT (the "record number").
    pub record_number: u64,
    /// Allocation sequence number; together with `record_number` it forms the
    /// `file reference number`, and it changes whenever the slot is reused.
    pub sequence: u16,
    /// `sequence << 48 | record_number`.
    pub file_ref: u64,
    /// Whether the record describes a directory.
    pub is_dir: bool,
    /// Every hard link, including the DOS 8.3 alias when one exists.
    pub names: Vec<NameEntry>,
    /// Size of the unnamed data stream in bytes.
    pub size: u64,
    /// Clusters actually allocated for the stream.
    pub allocated_size: u64,
    /// Bytes of the stream that have been written; the range
    /// `initialized_size..size` reads as zero and must not be taken from disk.
    pub initialized_size: u64,
    /// `$STANDARD_INFORMATION` creation time, FILETIME.
    pub created: u64,
    /// `$STANDARD_INFORMATION` last data change, FILETIME.
    pub modified: u64,
    /// `$STANDARD_INFORMATION` last MFT change, FILETIME.
    pub mft_modified: u64,
    /// `$STANDARD_INFORMATION` last access, FILETIME.
    pub accessed: u64,
    /// Attribute is flagged compressed.
    pub is_compressed: bool,
    /// Attribute is flagged encrypted (EFS).
    pub is_encrypted: bool,
    /// Attribute is flagged sparse.
    pub is_sparse: bool,
    /// Extents of the unnamed data stream, ordered by VCN.
    pub runs: Vec<Run>,
    /// Inline payload for resident streams (tiny files).
    pub resident_data: Option<Vec<u8>>,
}

impl FileEntry {
    /// The name a user would recognise: the first non-DOS entry.
    pub fn primary_name(&self) -> Option<&str> {
        self.names
            .iter()
            .find(|n| n.namespace != 2)
            .or_else(|| self.names.first())
            .map(|n| n.name.as_str())
    }

    /// Record number of the containing directory.
    pub fn primary_parent_record(&self) -> u64 {
        self.names
            .iter()
            .find(|n| n.namespace != 2)
            .or_else(|| self.names.first())
            .map(|n| n.parent_ref & RECORD_MASK)
            .unwrap_or(0)
    }
}

fn find_unnamed_data(record: &[u8], first_attr: usize) -> Option<usize> {
    let mut offset = first_attr;
    loop {
        let ty = u32_at(record, offset)?;
        if ty == 0xFFFF_FFFF {
            return None;
        }

        let length = u32_at(record, offset + 4)? as usize;
        if length < 0x18 {
            return None;
        }

        if ty == 0x80 && record.get(offset + 9).copied() == Some(0) {
            return Some(offset);
        }

        offset = offset.checked_add(length)?;
    }
}

/// Parse one MFT record into a [`FileEntry`].
///
/// Returns `None` for deleted records, extension records, and anything that
/// does not look like a valid `FILE` record.
fn parse_record(record: &[u8], record_number: u64) -> Option<FileEntry> {
    if record.len() < 0x38 || record.get(0..4)? != b"FILE" {
        return None;
    }

    let flags = u16_at(record, 0x16)?;
    if flags & 0x0001 == 0 {
        return None; // slot is not in use
    }
    if u64_at(record, 0x20)? != 0 {
        return None; // extension record of another base record
    }

    let sequence = u16_at(record, 0x10)?;
    let is_dir = flags & 0x0002 != 0;

    let mut names = Vec::new();
    let mut created = 0u64;
    let mut modified = 0u64;
    let mut mft_modified = 0u64;
    let mut accessed = 0u64;
    let mut size = 0u64;
    let mut allocated_size = 0u64;
    let mut initialized_size = 0u64;
    let mut is_compressed = false;
    let mut is_encrypted = false;
    let mut is_sparse = false;
    let mut runs = Vec::new();
    let mut resident_data = None;

    let mut offset = u16_at(record, 0x14)? as usize;

    loop {
        let ty = u32_at(record, offset)?;
        if ty == 0xFFFF_FFFF {
            break;
        }

        let length = u32_at(record, offset + 4)? as usize;
        if length < 0x18 || offset.checked_add(length)? > record.len() {
            return None;
        }

        let non_resident = record[offset + 8] != 0;
        let name_len = record[offset + 9] as usize;
        let attr_flags = u16_at(record, offset + 0x0C)?;

        match ty {
            // $STANDARD_INFORMATION
            0x10 => {
                let value = offset + u16_at(record, offset + 0x14)? as usize;
                created = u64_at(record, value)?;
                modified = u64_at(record, value + 8)?;
                mft_modified = u64_at(record, value + 16)?;
                accessed = u64_at(record, value + 24)?;
            }
            // $FILE_NAME
            0x30 => {
                let value = offset + u16_at(record, offset + 0x14)? as usize;
                let parent_ref = u64_at(record, value)?;
                let chars = *record.get(value + 0x40)? as usize;
                let namespace = *record.get(value + 0x41)?;
                let start = value + 0x42;
                let bytes = record.get(start..start + chars * 2)?;
                let name = String::from_utf16_lossy(
                    &bytes
                        .chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .collect::<Vec<_>>(),
                );
                names.push(NameEntry {
                    parent_ref,
                    name,
                    namespace,
                });
            }
            // $DATA: unnamed stream only, alternate streams are ignored
            0x80 if name_len == 0 => {
                if non_resident {
                    let run_off = u16_at(record, offset + 0x20)? as usize;
                    allocated_size = u64_at(record, offset + 0x28)?;
                    size = u64_at(record, offset + 0x30)?;
                    initialized_size = u64_at(record, offset + 0x38)?;
                    let run_list = record.get(offset + run_off..offset + length)?;
                    runs = parse_runlist(run_list);
                    is_compressed |= attr_flags & 0x0001 != 0;
                    is_encrypted |= attr_flags & 0x4000 != 0;
                    is_sparse |= attr_flags & 0x8000 != 0;
                } else {
                    let value_len = u32_at(record, offset + 0x10)? as usize;
                    let value = offset + u16_at(record, offset + 0x14)? as usize;
                    let data = record.get(value..value + value_len)?;
                    size = value_len as u64;
                    allocated_size = size;
                    initialized_size = size;
                    resident_data = Some(data.to_vec());
                }
            }
            _ => {}
        }

        offset += length;
    }

    if names.is_empty() {
        return None;
    }

    Some(FileEntry {
        record_number,
        sequence,
        file_ref: (u64::from(sequence) << 48) | record_number,
        is_dir,
        names,
        size,
        allocated_size,
        initialized_size,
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
    /// Cluster size, the unit of the runlist.
    pub bytes_per_cluster: u32,
    /// MFT record size: 1024 or 4096. Never hardcode this.
    pub bytes_per_record: u32,
    /// Total clusters on the volume.
    pub total_clusters: u64,
    /// Starting cluster of the MFT.
    pub mft_start_lcn: u64,
    /// Valid length of the MFT in bytes; the upper bound of a scan.
    pub mft_valid_len: u64,
    /// Physical extents of the MFT itself.
    pub mft_runs: Vec<Run>,
    /// Bytes covered by `mft_runs`, for cross-checking against `mft_valid_len`.
    pub mft_mapped_bytes: u64,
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
            mft_mapped_bytes: 0,
        };

        // Record 0 is `$MFT` itself and always sits at `mft_start_lcn`, so it can
        // be read without knowing the runlist yet. Its $DATA tells us where the
        // rest of the MFT lives.
        let mut record0 = vec![0u8; bytes_per_record as usize];
        volume
            .read_raw(mft_start_lcn * u64::from(bytes_per_cluster), &mut record0)
            .with_context(|| format!("read MFT record 0 of {device}"))?;

        ensure!(
            apply_fixups(&mut record0, bytes_per_sector as usize),
            "MFT record 0 of {device} failed its fixup check"
        );

        let first_attr = u16_at(&record0, 0x14).unwrap_or(0) as usize;
        let data_attr = find_unnamed_data(&record0, first_attr)
            .with_context(|| format!("MFT record 0 of {device} has no unnamed $DATA"))?;

        ensure!(
            record0.get(data_attr + 8).copied() != Some(0),
            "MFT record 0 of {device} reports a resident $DATA, which cannot be right"
        );

        let run_off = u16_at(&record0, data_attr + 0x20).unwrap_or(0) as usize;
        let attr_len = u32_at(&record0, data_attr + 4).unwrap_or(0) as usize;
        let run_bytes = record0
            .get(data_attr + run_off..data_attr + attr_len)
            .with_context(|| format!("MFT record 0 runlist of {device} is out of bounds"))?;

        volume.mft_runs = parse_runlist(run_bytes);
        ensure!(
            !volume.mft_runs.is_empty(),
            "could not decode the MFT runlist of {device}"
        );

        volume.mft_mapped_bytes = volume
            .mft_runs
            .iter()
            .map(|run| run.clusters * u64::from(bytes_per_cluster))
            .sum();

        Ok(volume)
    }

    /// Number of records the MFT advertises.
    pub fn record_count(&self) -> u64 {
        self.mft_valid_len / u64::from(self.bytes_per_record)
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

        if offset % sector == 0 && (buf.len() as u64) % sector == 0 {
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
    /// records without re-implementing the runlist walk; [`Volume::scan`] uses
    /// it internally.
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

    /// Walk the whole MFT, calling `visit` for every live, non-extension record.
    ///
    /// Records are read in large chunks instead of one system call each, which
    /// is where most of the speed comes from. `visit` returning `false` stops
    /// the scan. `max_records` caps the walk, useful for a quick smoke test.
    pub fn scan<F>(&self, max_records: Option<u64>, visit: &mut F) -> Result<ScanStats>
    where
        F: FnMut(&FileEntry) -> bool,
    {
        let rec = u64::from(self.bytes_per_record);
        let total = self.record_count();
        let count = match max_records {
            Some(cap) => total.min(cap),
            None => total,
        };

        // Roughly one megabyte of records per batch.
        let chunk_records = ((1u64 << 20) / rec.max(1)).max(1);

        let mut stats = ScanStats::default();
        let mut scratch = vec![0u8; self.bytes_per_record as usize];
        let mut batch = vec![0u8; (chunk_records * rec) as usize];
        let mut base = 0u64;

        while base < count {
            let take = chunk_records.min(count - base);
            let batch_len = (take * rec) as usize;

            self.read_mft_range(base * rec, &mut batch[..batch_len])
                .with_context(|| {
                    format!("read MFT batch starting at record {base} ({take} records)")
                })?;

            for (i, slot) in batch[..batch_len]
                .chunks_exact(self.bytes_per_record as usize)
                .enumerate()
            {
                stats.records += 1;
                scratch.copy_from_slice(slot);

                // A slot that is not a record at all (never used, or wiped) has
                // no update-sequence array, so checking fixups first would log
                // it as a torn read. Only real records can be torn.
                if scratch.get(0..4) != Some(b"FILE") {
                    continue;
                }

                if !apply_fixups(&mut scratch, self.bytes_per_sector as usize) {
                    stats.fixup_failures += 1;
                    continue;
                }

                let record_number = base + i as u64;
                if let Some(entry) = parse_record(&scratch, record_number) {
                    stats.in_use += 1;
                    if !visit(&entry) {
                        stats.stopped_early = true;
                        return Ok(stats);
                    }
                }
            }

            base += take;
        }

        Ok(stats)
    }

    /// Read the payload of a file by following its runlist.
    ///
    /// At most `limit` bytes are returned, and never more than
    /// [`MAX_READ_BYTES`]. Bytes past `initialized_size` are left as zero
    /// instead of being taken from disk: those clusters may hold other files'
    /// stale data, and the operating system would never expose them.
    pub fn read_file(&self, entry: &FileEntry, limit: u64) -> Result<Vec<u8>> {
        ensure!(
            !entry.is_encrypted,
            "{}: encrypted (EFS) files cannot be read from the raw volume",
            entry.primary_name().unwrap_or("<unnamed>")
        );
        ensure!(
            !entry.is_compressed,
            "{}: compressed files are not supported",
            entry.primary_name().unwrap_or("<unnamed>")
        );

        let want = entry.size.min(limit).min(MAX_READ_BYTES);
        if want == 0 {
            return Ok(Vec::new());
        }

        if let Some(data) = &entry.resident_data {
            let n = (data.len() as u64).min(want) as usize;
            return Ok(data[..n].to_vec());
        }

        let bpc = u64::from(self.bytes_per_cluster);
        let mut out = vec![0u8; want as usize];
        let readable = want.min(entry.initialized_size);

        for run in &entry.runs {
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
                        entry.primary_name().unwrap_or("<unnamed>")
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

/// Counters produced by [`Volume::scan`].
#[derive(Debug, Default, Clone, Copy)]
pub struct ScanStats {
    /// Records examined.
    pub records: u64,
    /// Records that parsed as live files or directories.
    pub in_use: u64,
    /// Records dropped because the fixup check failed.
    pub fixup_failures: u64,
    /// Whether `visit` asked to stop.
    pub stopped_early: bool,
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
    /// Optional cap on how many MFT records to walk.
    pub max_records: Option<u64>,
}

impl Default for DemoOptions {
    fn default() -> Self {
        Self {
            drive: "C:".to_string(),
            size_limit: MAX_READ_BYTES,
            samples: 3,
            max_records: None,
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
    /// Bytes covered by the decoded runlist.
    pub mft_mapped_bytes: u64,
    /// Scan counters.
    pub stats: ScanStats,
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
    /// Files whose content was read.
    pub samples: Vec<Sample>,
    /// Non-fatal problems worth showing.
    pub warnings: Vec<String>,
}

struct Node {
    parent: u64,
    name: String,
}

fn resolve_path(nodes: &HashMap<u64, Node>, record: u64, drive: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    let mut cur = record;

    // Bounded walk: a corrupt MFT can contain cycles, and record 5 (the root)
    // points at itself, which is the normal termination.
    for _ in 0..256 {
        if cur == 5 {
            break;
        }
        let node = nodes.get(&cur)?;
        parts.push(node.name.as_str());
        if node.parent == cur {
            break;
        }
        cur = node.parent;
    }

    if parts.is_empty() {
        return None;
    }

    parts.reverse();
    Some(format!(
        "{}\\{}",
        drive.trim_end_matches('\\'),
        parts.join("\\")
    ))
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

/// Scan a volume and read a few files, end to end.
///
/// This is the whole demo in one call: enumerate every MFT record, filter by
/// size, resolve a path, and read the payload straight from the runlist without
/// ever asking the Win32 API to open the file by name.
pub fn run_demo(opts: &DemoOptions) -> Result<DemoReport> {
    let volume =
        Volume::open(&opts.drive).with_context(|| format!("open volume {}", opts.drive))?;

    let mut nodes: HashMap<u64, Node> = HashMap::new();
    let mut candidates: Vec<FileEntry> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    let mut files = 0u64;
    let mut dirs = 0u64;
    let mut eligible_files = 0u64;
    let mut eligible_bytes = 0u64;
    let mut unsupported_count = 0u64;

    let stats = {
        let mut visit = |entry: &FileEntry| {
            if entry.is_dir {
                dirs += 1;
            } else {
                files += 1;
            }

            let parent = entry.primary_parent_record();
            let name = entry.primary_name().unwrap_or("").to_string();

            // Root-level `$MFT`, `$LogFile`, ... are noise for a demo.
            if parent == 5 && name.starts_with('$') {
                return true;
            }

            nodes.insert(entry.record_number, Node { parent, name });

            if !entry.is_dir && entry.size > 0 && entry.size <= opts.size_limit {
                eligible_files += 1;
                eligible_bytes = eligible_bytes.saturating_add(entry.size);

                if entry.is_compressed || entry.is_encrypted {
                    unsupported_count += 1;
                } else if candidates.len() < opts.samples {
                    candidates.push(entry.clone());
                } else if let Some((weakest, _)) = candidates
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, candidate)| candidate.size)
                {
                    // Keep the largest files instead of the first ones: tiny
                    // files are resident, so they would never exercise the
                    // runlist read path this demo is about.
                    if entry.size > candidates[weakest].size {
                        candidates[weakest] = entry.clone();
                    }
                }
            }

            true
        };

        volume
            .scan(opts.max_records, &mut visit)
            .with_context(|| format!("scan the MFT of {}", opts.drive))?
    };

    if stats.fixup_failures > 0 {
        warnings.push(format!(
            "{} record(s) failed the fixup check and were skipped",
            stats.fixup_failures
        ));
    }
    if volume.mft_mapped_bytes < volume.mft_valid_len {
        warnings.push(format!(
            "MFT runlist covers {} bytes but the volume reports {}; the MFT is \
             probably fragmented or uses an $ATTRIBUTE_LIST, so the tail may be missed",
            volume.mft_mapped_bytes, volume.mft_valid_len
        ));
    }

    let mut orphans = 0u64;
    let mut samples = Vec::with_capacity(candidates.len());
    for entry in &candidates {
        // A record whose parent chain never reaches the root is parented under a
        // directory that has since been deleted. It exists, but has no path.
        let Some(path) = resolve_path(&nodes, entry.record_number, &opts.drive) else {
            orphans += 1;
            continue;
        };
        let path = Some(path);
        match volume.read_file(entry, opts.size_limit) {
            Ok(bytes) => samples.push(Sample {
                path,
                size: entry.size,
                bytes_read: bytes.len(),
                resident: entry.resident_data.is_some(),
                preview: preview_of(&bytes),
                error: None,
            }),
            Err(err) => samples.push(Sample {
                path,
                size: entry.size,
                bytes_read: 0,
                resident: entry.resident_data.is_some(),
                preview: String::new(),
                // `{:#}` renders the whole anyhow chain on one line: the outer
                // context first, then the root cause.
                error: Some(format!("{err:#}")),
            }),
        }
    }

    if orphans > 0 {
        warnings.push(format!(
            "{orphans} eligible file(s) had no resolvable path and were skipped"
        ));
    }

    Ok(DemoReport {
        drive: opts.drive.clone(),
        serial: volume.serial,
        bytes_per_sector: volume.bytes_per_sector,
        bytes_per_cluster: volume.bytes_per_cluster,
        bytes_per_record: volume.bytes_per_record,
        mft_valid_len: volume.mft_valid_len,
        mft_mapped_bytes: volume.mft_mapped_bytes,
        stats,
        files,
        dirs,
        eligible_files,
        eligible_bytes,
        unsupported: unsupported_count,
        samples,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runlist_single_run() {
        // 0x21: one length byte, two offset bytes; 24 clusters at LCN 3.
        let runs = parse_runlist(&[0x21, 24, 0x03, 0x00, 0x00]);
        assert_eq!(
            runs,
            vec![Run {
                vcn: 0,
                lcn: 3,
                clusters: 24
            }]
        );
    }

    #[test]
    fn runlist_negative_delta_is_sign_extended() {
        // Second run starts 0x20 clusters before the first: 0xF0 as a signed
        // byte is -16, so the second LCN is 32 - 16 = 16.
        let runs = parse_runlist(&[0x11, 0x08, 0x20, 0x11, 0x10, 0xF0, 0x00]);
        assert_eq!(runs.len(), 2);
        assert_eq!(
            runs[0],
            Run {
                vcn: 0,
                lcn: 32,
                clusters: 8
            }
        );
        assert_eq!(
            runs[1],
            Run {
                vcn: 8,
                lcn: 16,
                clusters: 16
            }
        );
    }

    #[test]
    fn runlist_sparse_hole_consumes_vcn() {
        // 0x01: one length byte, zero offset bytes -> a hole of 5 clusters.
        let runs = parse_runlist(&[0x01, 0x05, 0x11, 0x02, 0x40, 0x00]);
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].vcn, 5);
        assert_eq!(runs[0].lcn, 0x40);
    }

    #[test]
    fn runlist_rejects_truncated_entry() {
        // Header claims two offset bytes but only one follows.
        let runs = parse_runlist(&[0x21, 0x04]);
        assert!(runs.is_empty());
    }

    #[test]
    fn fixup_detects_torn_sector() {
        let sector = 512usize;
        let mut record = vec![0u8; 1024];

        record[0..4].copy_from_slice(b"FILE");
        record[0x04..0x06].copy_from_slice(&0x30u16.to_le_bytes());
        record[0x06..0x08].copy_from_slice(&3u16.to_le_bytes());

        // USA: [usn, saved0, saved1]
        record[0x30..0x32].copy_from_slice(&0xABCDu16.to_le_bytes());
        record[0x32..0x34].copy_from_slice(&0x1111u16.to_le_bytes());
        record[0x34..0x36].copy_from_slice(&0x2222u16.to_le_bytes());

        // Both sectors carry the matching update sequence number.
        record[sector - 2..sector].copy_from_slice(&0xABCDu16.to_le_bytes());
        record[2 * sector - 2..2 * sector].copy_from_slice(&0xABCDu16.to_le_bytes());

        let mut torn = record.clone();
        torn[2 * sector - 2..2 * sector].copy_from_slice(&0x9999u16.to_le_bytes());

        assert!(
            !apply_fixups(&mut torn, sector),
            "torn record must be rejected"
        );

        assert!(apply_fixups(&mut record, sector));
        // The original bytes are restored.
        assert_eq!(&record[sector - 2..sector], &[0x11, 0x11]);
        assert_eq!(&record[2 * sector - 2..2 * sector], &[0x22, 0x22]);
    }

    #[test]
    fn fixup_rejects_out_of_bounds_usa() {
        let mut record = vec![0u8; 512];
        record[0x04..0x06].copy_from_slice(&0x7FFFu16.to_le_bytes());
        record[0x06..0x08].copy_from_slice(&3u16.to_le_bytes());
        assert!(!apply_fixups(&mut record, 512));
    }

    #[test]
    fn parse_record_extracts_name_and_size() {
        let mut record = vec![0u8; 1024];
        record[0..4].copy_from_slice(b"FILE");
        record[0x10..0x12].copy_from_slice(&7u16.to_le_bytes()); // sequence
        record[0x14..0x16].copy_from_slice(&0x38u16.to_le_bytes()); // first attr
        record[0x16..0x18].copy_from_slice(&1u16.to_le_bytes()); // in use
        record[0x20..0x28].copy_from_slice(&0u64.to_le_bytes()); // base ref

        // $FILE_NAME, resident, name "a.txt"
        let fn_off = 0x38usize;
        record[fn_off..fn_off + 4].copy_from_slice(&0x30u32.to_le_bytes());
        record[fn_off + 4..fn_off + 8].copy_from_slice(&0x70u32.to_le_bytes());
        record[fn_off + 9] = 0; // no attribute name
        record[fn_off + 0x14..fn_off + 0x16].copy_from_slice(&0x18u16.to_le_bytes());
        let fn_val = fn_off + 0x18;
        record[fn_val..fn_val + 8].copy_from_slice(&0x0005_0000_0000_0005u64.to_le_bytes());
        record[fn_val + 0x40] = 5; // name length in chars
        record[fn_val + 0x41] = 1; // Win32 namespace
        for (i, ch) in "a.txt".encode_utf16().enumerate() {
            record[fn_val + 0x42 + i * 2..fn_val + 0x44 + i * 2].copy_from_slice(&ch.to_le_bytes());
        }

        // $DATA, resident, 3 bytes
        let data_off = fn_off + 0x70;
        record[data_off..data_off + 4].copy_from_slice(&0x80u32.to_le_bytes());
        record[data_off + 4..data_off + 8].copy_from_slice(&0x20u32.to_le_bytes());
        record[data_off + 0x10..data_off + 0x14].copy_from_slice(&3u32.to_le_bytes());
        record[data_off + 0x14..data_off + 0x16].copy_from_slice(&0x18u16.to_le_bytes());
        record[data_off + 0x18..data_off + 0x1B].copy_from_slice(b"abc");

        // End marker
        let end = data_off + 0x20;
        record[end..end + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());

        let entry = parse_record(&record, 42).expect("record should parse");
        assert_eq!(entry.record_number, 42);
        assert_eq!(entry.sequence, 7);
        assert_eq!(entry.file_ref, (7u64 << 48) | 42);
        assert_eq!(entry.primary_name(), Some("a.txt"));
        assert_eq!(entry.primary_parent_record(), 5);
        assert_eq!(entry.size, 3);
        assert!(!entry.is_dir);
        assert_eq!(entry.resident_data.as_deref(), Some(&b"abc"[..]));
    }

    #[test]
    fn parse_record_skips_deleted_and_extension_records() {
        let mut deleted = vec![0u8; 1024];
        deleted[0..4].copy_from_slice(b"FILE");
        deleted[0x16..0x18].copy_from_slice(&0u16.to_le_bytes()); // not in use
        assert!(parse_record(&deleted, 1).is_none());

        let mut extension = vec![0u8; 1024];
        extension[0..4].copy_from_slice(b"FILE");
        extension[0x16..0x18].copy_from_slice(&1u16.to_le_bytes());
        extension[0x20..0x28].copy_from_slice(&9u64.to_le_bytes()); // base ref set
        assert!(parse_record(&extension, 2).is_none());
    }
}
