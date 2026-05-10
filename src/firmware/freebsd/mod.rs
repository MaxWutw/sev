// SPDX-License-Identifier: Apache-2.0

//! FreeBSD platform backend
//! Unlike Linux's `/dev/sev` from the ccp(4) driver which exposes a single
//! `SEV_ISSUE_CMD` ioctl multiplexer, FreeBSD's asp(4) driver exposes one
//! ioctl per SEV firmware command:
//!
//! * `ASP_IOC_PDH_CERT_EXPORT`   — 'S', 1
//! * `ASP_IOC_PLATFORM_STATUS`   — 'S', 2

pub mod host;
