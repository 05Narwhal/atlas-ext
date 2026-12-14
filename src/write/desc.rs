// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! One block group descriptor held for changing. Fields the writer does not
//! know are kept as they were.

use atlas_fs_core::error::Result;

use super::txn::Txn;
use crate::Volume;
use crate::bytes::{invalid, le16, le32, other, to_usize, wide};
use crate::sb::Group;

pub(super) const INODE_UNINIT: u16 = 0x1;
pub(super) const BLOCK_UNINIT: u16 = 0x2;
pub(super) const INODE_ZEROED: u16 = 0x4;

/// What changes in a group as things are allocated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Counts {
    /// Free clusters (blocks without `bigalloc`).
    pub free: u32,
    pub free_inodes: u32,
    pub used_dirs: u32,
}

pub(super) struct Desc {
    pub group: u64,
    block: u64,
    offset: usize,
    raw: Vec<u8>,
}

impl Desc {
    /// The descriptor of `group`, checked.
    pub fn load(vol: &Volume, txn: &Txn, group: u64) -> Result<Self> {
        let (block, offset) = vol.sb.descriptor_at(group)?;
        let data = txn.read(vol, block)?;
        let len = to_usize(u64::from(vol.sb.desc_size))?;
        let raw = crate::bytes::slice(&data, offset, len)?.to_vec();
        Group::parse(&vol.sb, group, &raw)?;
        Ok(Self {
            group,
            block,
            offset,
            raw,
        })
    }

    fn wide_desc(&self) -> bool {
        self.raw.len() >= 64
    }

    fn address(&self, lo: usize, hi: usize) -> Result<u64> {
        let high = if self.wide_desc() {
            le32(&self.raw, hi)?
        } else {
            0
        };
        Ok(wide(le32(&self.raw, lo)?, high))
    }

    pub fn block_bitmap(&self) -> Result<u64> {
        self.address(0, 0x20)
    }

    pub fn inode_bitmap(&self) -> Result<u64> {
        self.address(4, 0x24)
    }

    pub fn inode_table(&self) -> Result<u64> {
        self.address(8, 0x28)
    }

    /// A number split into two 16-bit halves.
    fn pair(&self, lo: usize, hi: usize) -> Result<u32> {
        let high = if self.wide_desc() {
            le16(&self.raw, hi)?
        } else {
            0
        };
        Ok(u32::from(le16(&self.raw, lo)?) | (u32::from(high) << 16))
    }

    fn set16(&mut self, at: usize, value: u16) -> Result<()> {
        self.raw
            .get_mut(at..at.saturating_add(2))
            .ok_or_else(|| other("group descriptor"))?
            .copy_from_slice(&value.to_le_bytes());
        Ok(())
    }

    fn set_pair(&mut self, lo: usize, hi: usize, value: u32) -> Result<()> {
        let [a, b, c, d] = value.to_le_bytes();
        self.set16(lo, u16::from_le_bytes([a, b]))?;
        if self.wide_desc() {
            self.set16(hi, u16::from_le_bytes([c, d]))
        } else if c == 0 && d == 0 {
            Ok(())
        } else {
            Err(invalid("group count", u64::from(value)))
        }
    }

    pub fn flags(&self) -> Result<u16> {
        le16(&self.raw, 0x12)
    }

    pub fn set_flags(&mut self, flags: u16) -> Result<()> {
        self.set16(0x12, flags)
    }

    pub fn counts(&self) -> Result<Counts> {
        Ok(Counts {
            free: self.pair(0x0C, 0x2C)?,
            free_inodes: self.pair(0x0E, 0x2E)?,
            used_dirs: self.pair(0x10, 0x30)?,
        })
    }

    pub fn set_counts(&mut self, counts: Counts) -> Result<()> {
        self.set_pair(0x0C, 0x2C, counts.free)?;
        self.set_pair(0x0E, 0x2E, counts.free_inodes)?;
        self.set_pair(0x10, 0x30, counts.used_dirs)
    }

    /// Inodes at the end of the table that were never used.
    pub fn unused_inodes(&self) -> Result<u32> {
        self.pair(0x1C, 0x32)
    }

    pub fn set_unused_inodes(&mut self, value: u32) -> Result<()> {
        self.set_pair(0x1C, 0x32, value)
    }

    pub fn block_bitmap_csum(&self) -> Result<u32> {
        self.pair(0x18, 0x38)
    }

    pub fn inode_bitmap_csum(&self) -> Result<u32> {
        self.pair(0x1A, 0x3A)
    }

    /// Sets a bitmap checksum; a 32-byte descriptor keeps only its low half.
    fn set_csum(&mut self, lo: usize, hi: usize, value: u32) -> Result<()> {
        let [a, b, c, d] = value.to_le_bytes();
        self.set16(lo, u16::from_le_bytes([a, b]))?;
        if self.wide_desc() {
            self.set16(hi, u16::from_le_bytes([c, d]))?;
        }
        Ok(())
    }

    pub fn set_block_bitmap_csum(&mut self, value: u32) -> Result<()> {
        self.set_csum(0x18, 0x38, value)
    }

    pub fn set_inode_bitmap_csum(&mut self, value: u32) -> Result<()> {
        self.set_csum(0x1A, 0x3A, value)
    }

    /// What of `sum` this descriptor keeps.
    pub fn kept(&self, sum: u32) -> u32 {
        if self.wide_desc() { sum } else { sum & 0xFFFF }
    }

    /// Stages the descriptor with its checksum renewed.
    pub fn store(&mut self, vol: &Volume, txn: &mut Txn) -> Result<()> {
        let number = u32::try_from(self.group).map_err(|_| other("group number"))?;
        if let Some(sum) = Group::checksum(&vol.sb, number, &self.raw)? {
            self.set16(0x1E, sum)?;
        }
        let len = self.raw.len();
        txn.mark_allocation(self.block);
        txn.edit(vol, self.block)?
            .get_mut(self.offset..self.offset.saturating_add(len))
            .ok_or_else(|| other("group descriptor"))?
            .copy_from_slice(&self.raw);
        Ok(())
    }
}
