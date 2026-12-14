// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The write side, being built in stages: the staged-block transaction and the
//! allocator are here; inodes, folders, the journal and the operations come
//! on top of them. Nothing here is reachable from the public API yet.

// Until the operations use it, only the tests do.
#![cfg_attr(not(test), allow(dead_code))]

pub(crate) mod alloc;
mod blockmap;
pub(crate) mod check;
mod desc;
pub(crate) mod dir;
#[cfg(any(test, feature = "test-util"))]
#[doc(hidden)]
pub mod dir_probe;
mod extent;
mod file;
mod ibody;
pub(crate) mod inode;
mod journal;
mod layout;
pub(crate) mod mmp;
pub(crate) mod ops;
pub(crate) mod orphan;
pub(crate) mod quota;
pub(crate) mod session;
pub(crate) mod txn;
mod verify;
pub(crate) mod xattr;

#[cfg(test)]
mod check_tests;
#[cfg(test)]
mod dir_tests;
#[cfg(test)]
mod file_tests;
#[cfg(test)]
mod journal_tests;
#[cfg(test)]
mod link_tests;
#[cfg(test)]
mod mmp_tests;
#[cfg(test)]
mod ops_tests;
#[cfg(any(test, feature = "test-util"))]
#[doc(hidden)]
pub mod probe;
#[cfg(test)]
mod quota_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod xattr_tests;

use std::sync::Arc;

use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::io::block::BlockTarget;

use crate::Volume;
use crate::sb::{Superblock, compat, incompat, ro_compat};

/// `s_state`: cleanly unmounted.
const STATE_CLEAN: u16 = 1;
/// `s_state`: the kernel found errors.
const STATE_ERRORS: u16 = 2;

/// Why a volume must not be written, if it must not.
///
/// Quotas are not a reason: a [`session::Session`] charges them
/// (`quota.rs`); the bare writers of the probes refuse them in [`open`].
pub(crate) fn refusal(sb: &Superblock) -> Option<&'static str> {
    refusal_with(sb, false)
}

/// As [`refusal`]; with `recovering` the journal flag is not a reason (the
/// journal is about to be applied).
pub(crate) fn refusal_with(sb: &Superblock, recovering: bool) -> Option<&'static str> {
    if sb.ro_compat & !ro_compat::KNOWN != 0 {
        Some("features this program does not know how to keep right")
    } else if sb.has_ro(ro_compat::READONLY) {
        Some("the volume is marked read-only")
    } else if sb.has_incompat(incompat::MMP) && mmp::refusal(sb).is_some() {
        mmp::refusal(sb)
    } else if !recovering && sb.has_incompat(incompat::RECOVER) {
        Some("its journal holds changes that are not yet applied")
    } else if !recovering && sb.state & STATE_ERRORS != 0 {
        Some("it is marked as having errors: check it first")
    } else if !recovering && !sb.has_compat(compat::HAS_JOURNAL) && sb.state & STATE_CLEAN == 0 {
        Some("it was not cleanly unmounted: check it first")
    } else if sb.has_compat(compat::HAS_JOURNAL) && sb.journal_inode == 0 {
        Some("its journal is on another device")
    } else {
        None
    }
}

/// The volume in `target`, opened for a writer that does not charge quotas
/// (the probes): a volume that keeps quotas is refused.
pub(crate) fn open(target: Arc<dyn BlockTarget>) -> Result<(Volume, alloc::Allocator)> {
    let (vol, alloc) = open_charged(target)?;
    if quota::tracked(&vol.sb)?.iter().any(|&n| n != 0) {
        return Err(Error::Unsupported(
            "this writer does not charge quotas".into(),
        ));
    }
    Ok((vol, alloc))
}

/// The volume in `target`, opened for the write side; the caller charges
/// quotas ([`session::Session`]).
pub(crate) fn open_charged(target: Arc<dyn BlockTarget>) -> Result<(Volume, alloc::Allocator)> {
    let sb = crate::superblock(&*target)?;
    if let Some(reason) = refusal(&sb) {
        return Err(Error::Unsupported(reason.into()));
    }
    let need = sb.blocks.saturating_mul(u64::from(sb.block_size));
    if need > target.len() {
        return Err(crate::bytes::invalid("s_blocks_count", sb.blocks));
    }
    let vol = Volume::new(target, sb);
    let alloc = alloc::Allocator::open(&vol)?;
    Ok((vol, alloc))
}

/// What one operation works with: the volume, its allocator and the
/// transaction the operation's metadata goes into.
pub(crate) struct Ctx<'a> {
    pub vol: &'a Volume,
    pub alloc: &'a alloc::Allocator,
    pub txn: &'a mut txn::Txn,
}

impl Ctx<'_> {
    /// Turns on a read-only-compatible feature in the superblock.
    pub fn set_ro_compat(&mut self, bit: u32) -> Result<()> {
        let sb = &self.vol.sb;
        let at = usize::try_from(
            crate::sb::SB_OFFSET
                .checked_rem(self.vol.block_len())
                .unwrap_or(0),
        )
        .map_err(|_| crate::bytes::other("superblock"))?;
        let block = sb.superblock_block();
        let raw = self
            .txn
            .edit(self.vol, block)?
            .get_mut(at..at.saturating_add(crate::sb::SB_LEN))
            .ok_or_else(|| crate::bytes::other("superblock"))?;
        let now = crate::bytes::le32(raw, 0x64)? | bit;
        raw.get_mut(0x64..0x68)
            .ok_or_else(|| crate::bytes::other("superblock"))?
            .copy_from_slice(&now.to_le_bytes());
        if sb.metadata_csum() {
            let sum = crate::crc::crc32c(!0, crate::bytes::slice(raw, 0, 0x3FC)?);
            raw.get_mut(0x3FC..0x400)
                .ok_or_else(|| crate::bytes::other("superblock"))?
                .copy_from_slice(&sum.to_le_bytes());
        }
        Ok(())
    }
}

impl Ctx<'_> {
    /// Turns off a read-only-compatible feature in the superblock.
    pub fn clear_ro_compat(&mut self, bit: u32) -> Result<()> {
        let sb = &self.vol.sb;
        let at = usize::try_from(
            crate::sb::SB_OFFSET
                .checked_rem(self.vol.block_len())
                .unwrap_or(0),
        )
        .map_err(|_| crate::bytes::other("superblock"))?;
        let block = sb.superblock_block();
        self.txn.mark_allocation(block);
        let raw = self
            .txn
            .edit(self.vol, block)?
            .get_mut(at..at.saturating_add(crate::sb::SB_LEN))
            .ok_or_else(|| crate::bytes::other("superblock"))?;
        let now = crate::bytes::le32(raw, 0x64)? & !bit;
        raw.get_mut(0x64..0x68)
            .ok_or_else(|| crate::bytes::other("superblock"))?
            .copy_from_slice(&now.to_le_bytes());
        if sb.metadata_csum() {
            let sum = crate::crc::crc32c(!0, crate::bytes::slice(raw, 0, 0x3FC)?);
            raw.get_mut(0x3FC..0x400)
                .ok_or_else(|| crate::bytes::other("superblock"))?
                .copy_from_slice(&sum.to_le_bytes());
        }
        Ok(())
    }

    /// Whether any block of `range` is one of the volume's own: a superblock
    /// or descriptor copy, a bitmap, an inode table. File data and tree nodes
    /// never go there, whatever a damaged tree says.
    pub fn on_structures(&self, range: std::ops::Range<u64>) -> Result<bool> {
        let sb = &self.vol.sb;
        let mut at = range.start;
        while at < range.end {
            let g = layout::group_of(sb, at)?;
            let blocks = layout::group_blocks(sb, g)?;
            let piece = at..range.end.min(blocks.end);
            if self.alloc.layout.is_metadata(sb, &piece)? {
                return Ok(true);
            }
            at = piece.end.max(at.saturating_add(1));
        }
        Ok(false)
    }
}
