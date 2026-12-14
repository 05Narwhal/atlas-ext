// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Checked field reads and the crate's errors.

use atlas_fs_core::error::{CorruptKind, Corruption, Error, Location, Result};

pub(crate) const STRUCTURE: &str = "ext structure";
const SHORT: &str = "structure too short";

pub(crate) fn corrupt(structure: &'static str, at: Location, kind: CorruptKind) -> Error {
    Corruption::new(structure, at, kind).into()
}

pub(crate) fn other(what: &'static str) -> Error {
    corrupt(STRUCTURE, Location::Unspecified, CorruptKind::Other(what))
}

pub(crate) fn invalid(field: &'static str, value: u64) -> Error {
    corrupt(
        STRUCTURE,
        Location::Unspecified,
        CorruptKind::InvalidValue { field, value },
    )
}

pub(crate) fn limit(what: &'static str, limit: u64) -> Error {
    corrupt(
        STRUCTURE,
        Location::Unspecified,
        CorruptKind::LimitExceeded { what, limit },
    )
}

pub(crate) fn overflow(field: &'static str) -> Error {
    corrupt(
        STRUCTURE,
        Location::Unspecified,
        CorruptKind::Overflow { field },
    )
}

/// A metadata checksum that does not match; `at` is a block, group or inode.
pub(crate) fn bad_sum(structure: &'static str, at: u64) -> Error {
    corrupt(
        structure,
        Location::Object(at),
        CorruptKind::Other("checksum mismatch"),
    )
}

pub(crate) fn slice(buf: &[u8], at: usize, len: usize) -> Result<&[u8]> {
    at.checked_add(len)
        .and_then(|end| buf.get(at..end))
        .ok_or_else(|| other(SHORT))
}

pub(crate) fn take<const N: usize>(buf: &[u8], at: usize) -> Result<[u8; N]> {
    slice(buf, at, N)?.try_into().map_err(|_| other(SHORT))
}

pub(crate) fn u8_at(buf: &[u8], at: usize) -> Result<u8> {
    buf.get(at).copied().ok_or_else(|| other(SHORT))
}

pub(crate) fn le16(buf: &[u8], at: usize) -> Result<u16> {
    take(buf, at).map(u16::from_le_bytes)
}

pub(crate) fn le32(buf: &[u8], at: usize) -> Result<u32> {
    take(buf, at).map(u32::from_le_bytes)
}

pub(crate) fn be32(buf: &[u8], at: usize) -> Result<u32> {
    take(buf, at).map(u32::from_be_bytes)
}

pub(crate) fn be16(buf: &[u8], at: usize) -> Result<u16> {
    take(buf, at).map(u16::from_be_bytes)
}

/// A 64-bit value stored as two 32-bit halves.
pub(crate) fn wide(lo: u32, hi: u32) -> u64 {
    u64::from(lo) | (u64::from(hi) << 32)
}

pub(crate) fn to_usize(v: u64) -> Result<usize> {
    usize::try_from(v).map_err(|_| overflow("size"))
}
