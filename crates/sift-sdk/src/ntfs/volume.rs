//! The volume as a byte array: opening `\\.\C:`, locating the MFT, reading.
//!
//! Nothing here knows what an MFT record is. It knows clusters, runs and byte
//! offsets — the physical map. Parsing lives in [`crate::ntfs::mft`].

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;

use anyhow::{Context, Result, bail, ensure};
use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, HANDLE};

use super::mft::FileRecord;
use super::sys;

/// Upper bound on how many bytes of a single file this demo will read.
pub const MAX_READ_BYTES: u64 = 100 * 1024 * 1024;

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

/// One contiguous extent of a stream: `clusters` clusters at `lcn`, covering
/// virtual clusters `[vcn, vcn + clusters)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Run {
    /// First virtual cluster (offset inside the stream, in clusters).
    pub vcn: u64,
    /// Absolute cluster on the volume.
    pub lcn: u64,
    /// Number of clusters in this extent.
    pub clusters: u64,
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
        volume.mft_runs = volume.read_mft_map(&device)?;

        ensure!(
            !volume.mft_runs.is_empty(),
            "could not decode the MFT runlist of {device}"
        );

        Ok(volume)
    }

    /// Decode `$MFT`'s own extent list from record 0.
    fn read_mft_map(&self, device: &str) -> Result<Vec<Run>> {
        let mut record0 = vec![0u8; self.bytes_per_record as usize];
        self.read_raw(
            self.mft_start_lcn * u64::from(self.bytes_per_cluster),
            &mut record0,
        )
        .with_context(|| format!("read MFT record 0 of {device}"))?;

        let entry = ::mft::entry::MftEntry::from_buffer(record0, 0)
            .with_context(|| format!("parse MFT record 0 of {device}"))?;

        ensure!(
            entry.valid_fixup != Some(false),
            "MFT record 0 of {device} failed its fixup check"
        );

        let runs = super::mft::runs_from(&entry);
        Ok(runs)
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
    /// multiples of the sector size, so the unaligned tail is trimmed here rather
    /// than left to the driver.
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
    /// records without re-implementing the runlist walk; the parser in
    /// [`crate::ntfs::mft`] is driven through it.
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
    /// [`MAX_READ_BYTES`]. Bytes past `initialized_size` are left as zero instead
    /// of being taken from disk: those clusters may hold other files' stale data,
    /// and the operating system would never expose them.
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
