// SPDX-License-Identifier: Apache-2.0

//! User-space wire-format types for the FreeBSD asp(4) ioctl ABI.
//!
//! These mirror the user-facing C structs in `sys/x86/include/sev.h`.
//! They are NOT `__packed` on the user-facing side (the driver translates
//! between hardware-layout buffers and these natural-aligned structs), so
//! we use plain `#[repr(C)]` here and rely on natural alignment.

/// User-facing PDH certificate export request.
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct SevUserPdhCertExport {
    /// User pointer to a buffer that will receive the PDH certificate.
    pub pdh_cert_vaddr: u64,
    /// On input: size of the PDH buffer. On output: bytes written.
    pub pdh_cert_len: u32,
    /// Natural padding to keep the next u64 8-byte aligned.
    pub _pad0: u32,
    /// User pointer to a buffer that will receive the certificate chain
    /// (PEK || OCA || CEK).
    pub certs_vaddr: u64,
    /// On input: size of the chain buffer. On output: bytes written.
    pub certs_len: u32,
    /// Trailing pad to keep the struct size a multiple of 8.
    pub _pad1: u32,
}

/// User-facing GET_ID request/response.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SevUserGetId {
    /// User pointer to a buffer that will receive the chip ID.
    pub id_vaddr: u64,
    /// On input: size of the buffer. On output: bytes written.
    pub id_len: u32,
    /// Padding.
    pub _pad0: u32,
}

impl Default for SevUserGetId {
    fn default() -> Self {
        Self {
            id_vaddr: 0,
            id_len: 0,
            _pad0: 0,
        }
    }
}

/// User-facing platform status response.
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct SevUserPlatformStatus {
    /// SEV API major version.
    pub api_major: u8,
    /// SEV API minor version.
    pub api_minor: u8,
    /// Platform state (0 = uninitialized, 1 = initialized, 2 = working).
    pub state: u8,
    /// OWNER byte. Bit 0: 1 = externally-owned, 0 = self-owned.
    pub owner: u8,
    /// Combined CONFIG and BUILD field, matching SEV spec Table 24:
    ///   * bit 0      — CONFIG.ES (1 = SEV-ES initialized)
    ///   * bits 23:1  — reserved
    ///   * bits 31:24 — firmware BUILD ID
    pub cfges_build: u32,
    /// Number of valid guests currently maintained by the SEV firmware.
    pub guest_count: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pdh_cert_export_size_matches_c() {
        assert_eq!(std::mem::size_of::<SevUserPdhCertExport>(), 32);
    }

    #[test]
    fn platform_status_size_matches_c() {
        assert_eq!(std::mem::size_of::<SevUserPlatformStatus>(), 12);
    }
}
