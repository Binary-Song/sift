//! Win32 entry points, wrapped so the bytes layer never sees raw pointers.
//!
//! This is the only module in the crate allowed to write `unsafe`, and the
//! `unsafe_code` allow is scoped to this file rather than the whole tree.

#![allow(unsafe_code)]

use std::io;

use windows::Win32::Foundation::{CloseHandle, ERROR_HANDLE_EOF, HANDLE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, ReadFile,
};
use windows::Win32::System::IO::{DeviceIoControl, OVERLAPPED};
use windows::Win32::System::Ioctl::FSCTL_GET_NTFS_VOLUME_DATA;
use windows::core::PCWSTR;

/// Size of `NTFS_VOLUME_DATA_BUFFER`.
pub const NTFS_VOLUME_DATA_LEN: usize = 96;

/// Convert a `windows` error into `io::Error`, keeping the Win32 code.
///
/// Win32 failures surface as `HRESULT_FROM_WIN32` (`0x8007_xxxx`), and preserving
/// the low 16 bits lets callers keep matching on `ERROR_ACCESS_DENIED` instead of
/// on an opaque HRESULT.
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
    // The `windows` wrapper derives the byte count from the slice length, which
    // must fit in a u32. Callers here pass at most a few megabytes.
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
    // SAFETY: `buf` is valid for its whole length and `overlapped` is a live,
    // correctly initialised stack value for the duration of the call.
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

    // SAFETY: `out` is a live buffer of exactly the advertised length and the
    // ioctl writes at most that many bytes into it.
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
