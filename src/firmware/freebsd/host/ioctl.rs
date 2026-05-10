// SPDX-License-Identifier: Apache-2.0

//! FreeBSD-specific ioctl wrappers for the asp(4) driver.

use std::fs::{File, OpenOptions};
use std::io;
use std::mem;
use std::os::unix::io::{AsRawFd, RawFd};

use super::types::{SevUserGetId, SevUserPdhCertExport, SevUserPlatformStatus};

// FreeBSD ioctl encoding (sys/sys/ioccom.h):
//   IOC_OUT       = 0x40000000
//   IOC_IN        = 0x80000000
//   IOC_INOUT     = IOC_IN | IOC_OUT
//   IOCPARM_MASK  = 0x1FFF
//   _IOC(io, g, n, len) =
//       io | ((len & IOCPARM_MASK) << 16) | (g << 8) | n
//   _IOWR(g, n, t) = _IOC(IOC_INOUT, g, n, sizeof(t))
//
// Defined in asp.h:
//   ASP_IOC_PDH_CERT_EXPORT  = _IOWR('s', 1, struct sev_user_pdh_cert_export)
//   ASP_IOC_PLATFORM_STATUS  = _IOWR('s', 2, struct sev_user_platform_status)
//   ASP_IOC_GET_ID           = _IOWR('s', 3, struct sev_user_get_id)

const IOC_INOUT: libc::c_ulong = 0x8000_0000 | 0x4000_0000;
const IOCPARM_MASK: libc::c_ulong = 0x1FFF;

#[inline]
const fn ioc(inout: libc::c_ulong, group: u8, num: u8, len: usize) -> libc::c_ulong {
    inout
        | (((len as libc::c_ulong) & IOCPARM_MASK) << 16)
        | ((group as libc::c_ulong) << 8)
        | (num as libc::c_ulong)
}

#[inline]
fn asp_ioc_pdh_cert_export() -> libc::c_ulong {
    ioc(IOC_INOUT, b's', 1, mem::size_of::<SevUserPdhCertExport>())
}

#[inline]
fn asp_ioc_platform_status() -> libc::c_ulong {
    ioc(IOC_INOUT, b's', 2, mem::size_of::<SevUserPlatformStatus>())
}

#[inline]
fn asp_ioc_get_id() -> libc::c_ulong {
    ioc(IOC_INOUT, b's', 3, mem::size_of::<SevUserGetId>())
}

/// Each SEV certificate is a fixed-size structure per the SEV API spec
/// (Naples generation): 0x824 bytes.
const SEV_CERT_SIZE: usize = 0x824;

/// Low-level handle to the FreeBSD asp(4) driver via `/dev/sev`.
pub struct AspFirmware(File);

impl AspFirmware {
    /// Open `/dev/sev` for SEV firmware operations.
    pub fn open() -> io::Result<Self> {
        Ok(AspFirmware(
            OpenOptions::new().read(true).write(true).open("/dev/sev")?,
        ))
    }

    /// Issue `ASP_IOC_PLATFORM_STATUS`, returning the raw user-space
    /// platform-status struct as filled in by the driver.
    pub fn platform_status(&self) -> io::Result<SevUserPlatformStatus> {
        let mut st = SevUserPlatformStatus::default();
        let rc = unsafe {
            libc::ioctl(
                self.0.as_raw_fd(),
                asp_ioc_platform_status(),
                &mut st as *mut _,
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(st)
        }
    }

    /// Issue `ASP_IOC_GET_ID`, returning the chip-unique identifier
    /// (up to 64 bytes).
    pub fn get_id(&self) -> io::Result<Vec<u8>> {
        let mut id_buf = [0u8; 64];
        let mut req = SevUserGetId {
            id_vaddr: id_buf.as_mut_ptr() as u64,
            id_len: id_buf.len() as u32,
            _pad0: 0,
        };

        let rc = unsafe {
            libc::ioctl(
                self.0.as_raw_fd(),
                asp_ioc_get_id(),
                &mut req as *mut _,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(id_buf[..req.id_len as usize].to_vec())
    }

    /// Issue `ASP_IOC_PDH_CERT_EXPORT`, returning
    /// `(pdh_cert_bytes, chain_bytes)`. Each cert is exactly
    /// `SEV_CERT_SIZE` bytes; the chain contains `[PEK, OCA, CEK]`
    /// concatenated.
    pub fn pdh_cert_export(&self) -> io::Result<(Vec<u8>, Vec<u8>)> {
        let mut pdh = vec![0u8; SEV_CERT_SIZE];
        let mut chain = vec![0u8; SEV_CERT_SIZE * 3];

        let mut req = SevUserPdhCertExport {
            pdh_cert_vaddr: pdh.as_mut_ptr() as u64,
            pdh_cert_len: pdh.len() as u32,
            _pad0: 0,
            certs_vaddr: chain.as_mut_ptr() as u64,
            certs_len: chain.len() as u32,
            _pad1: 0,
        };

        let rc = unsafe {
            libc::ioctl(
                self.0.as_raw_fd(),
                asp_ioc_pdh_cert_export(),
                &mut req as *mut _,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        pdh.truncate(req.pdh_cert_len as usize);
        chain.truncate(req.certs_len as usize);
        Ok((pdh, chain))
    }
}

impl AsRawFd for AspFirmware {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}
