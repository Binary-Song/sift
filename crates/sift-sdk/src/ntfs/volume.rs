//! The volume as a byte array: open the device, read at an offset, copy extents.
//!
//! This layer knows clusters and byte offsets and nothing else. It has no idea
//! what an MFT record is: the record model, the MFT's own address translation
//! and the policy around resident or compressed streams all live in
//! [`crate::ntfs::mft`], on top of the primitives offered here.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;

use anyhow::{Context, Result, bail, ensure};
use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, HANDLE};

use super::sys;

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

/// One contiguous extent: `clusters` clusters at `lcn`, covering virtual
/// clusters `[vcn, vcn + clusters)`.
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

/// An opened NTFS volume, as a raw byte array.
pub struct Volume {
    handle: DeviceHandle,
    /// Volume serial number; file references are only unique per volume.
    pub serial: u64,
    /// Logical sector size, the stride of every read.
    pub bytes_per_sector: u32,
    /// Cluster size, the unit of an extent.
    pub bytes_per_cluster: u32,
    /// Size of one MFT record: 1024 or 4096.
    pub bytes_per_record: u32,
    /// Total clusters on the volume.
    pub total_clusters: u64,
    /// First cluster of the MFT, straight from the volume geometry.
    pub mft_start_lcn: u64,
    /// Size of the MFT in bytes, straight from the volume geometry.
    pub mft_valid_len: u64,
}

impl Volume {
    /// Open a volume such as `"C:"`.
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

        Ok(Volume {
            handle,
            serial,
            bytes_per_sector,
            bytes_per_cluster,
            bytes_per_record,
            total_clusters,
            mft_start_lcn,
            mft_valid_len,
        })
    }

    /// Read a byte range at an absolute offset on the volume.
    ///
    /// Reads are widened to the sector grid and trimmed back, because buffered
    /// reads on a volume handle are only reliably accepted when the offset and
    /// length are sector multiples.
    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let sector = u64::from(self.bytes_per_sector);

        if offset.is_multiple_of(sector) && (buf.len() as u64).is_multiple_of(sector) {
            return self.read_exact_at(offset, buf);
        }

        let start = offset - offset % sector;
        let end = offset + buf.len() as u64;
        let aligned_end = end.div_ceil(sector) * sector;
        let mut tmp = vec![0u8; (aligned_end - start) as usize];
        self.read_exact_at(start, &mut tmp)?;

        let skip = (offset - start) as usize;
        buf.copy_from_slice(&tmp[skip..skip + buf.len()]);
        Ok(())
    }

    /// Fill `buf` completely, looping over short reads.
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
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

    /// Copy the bytes covered by `runs` into `out`.
    ///
    /// An extent's VCN maps to an offset in `out`, so the caller decides the
    /// buffer length and any zero-filling for areas no extent covers. `runs` must
    /// be ordered by VCN; extents starting past the end of `out` end the walk.
    pub fn read_extents(&self, runs: &[Run], out: &mut [u8]) -> Result<()> {
        let bpc = u64::from(self.bytes_per_cluster);

        for run in runs {
            let start = run.vcn * bpc;
            if start >= out.len() as u64 {
                break;
            }

            let end = ((run.vcn + run.clusters) * bpc).min(out.len() as u64);
            if end <= start {
                continue;
            }

            let (lo, hi) = (start as usize, end as usize);
            self.read_at(run.lcn * bpc, &mut out[lo..hi])?;
        }

        Ok(())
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
            .finish()
    }
}
