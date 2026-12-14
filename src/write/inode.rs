// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! One inode held for changing: the whole slot as it is in the table, with
//! every byte this module does not own kept as it was, and its checksum
//! renewed when it is stored.

use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::fs::Timestamp;

use super::desc::Desc;
use super::txn::Txn;
use crate::Volume;
use crate::bytes::{invalid, le16, le32, other, slice, to_usize};
use crate::crc::crc32c;
use crate::inode::{Inode, flags};
use crate::sb::ro_compat;

/// The inode size that has no room for extra fields.
const CORE: usize = 128;
/// Extra fields written to a new inode: up to and including the project id.
const EXTRA: u16 = 32;

#[derive(Clone)]
pub(crate) struct WInode {
    pub number: u32,
    raw: Vec<u8>,
    csum: bool,
    /// Folders keep their size in two words, as files do.
    largedir: bool,
    /// Where checksums start, from the number and the generation.
    seed: u32,
}

impl WInode {
    fn table_slot(vol: &Volume, txn: &Txn, number: u32) -> Result<(u64, usize)> {
        let sb = &vol.sb;
        let index = number
            .checked_sub(1)
            .filter(|&i| i < sb.inodes)
            .ok_or_else(|| invalid("inode number", u64::from(number)))?;
        let per = sb.inodes_per_group.max(1);
        let group = u64::from(index.checked_div(per).unwrap_or(0));
        let slot = u64::from(index.checked_rem(per).unwrap_or(0));
        let byte = slot.saturating_mul(u64::from(sb.inode_size));
        let size = vol.block_len();
        let table = Desc::load(vol, txn, group)?.inode_table()?;
        let block = table.saturating_add(byte.checked_div(size).unwrap_or(0));
        Ok((block, to_usize(byte.checked_rem(size).unwrap_or(0))?))
    }

    /// Inode `number` as `txn` sees it, checksum verified.
    pub fn load(vol: &Volume, txn: &Txn, number: u32) -> Result<Self> {
        let (block, at) = Self::table_slot(vol, txn, number)?;
        let data = txn.read(vol, block)?;
        let raw = slice(&data, at, to_usize(u64::from(vol.sb.inode_size))?)?.to_vec();
        Inode::parse(&vol.sb, number, &raw)?;
        Ok(Self::from_raw(vol, number, raw))
    }

    fn from_raw(vol: &Volume, number: u32, raw: Vec<u8>) -> Self {
        let mut me = Self {
            number,
            raw,
            csum: vol.sb.metadata_csum(),
            largedir: vol.sb.has_incompat(crate::sb::incompat::LARGEDIR),
            seed: 0,
        };
        me.reseed(vol);
        me
    }

    fn reseed(&mut self, vol: &Volume) {
        let generation = le32(&self.raw, 0x64).unwrap_or(0);
        self.seed = crc32c(
            crc32c(vol.sb.csum_seed, &self.number.to_le_bytes()),
            &generation.to_le_bytes(),
        );
    }

    /// A new inode: zeros but for what it is given. The caller sets its
    /// contents, then stores it.
    pub fn fresh(
        vol: &Volume,
        number: u32,
        mode: u16,
        generation: u32,
        now: Timestamp,
    ) -> Result<Self> {
        let size = to_usize(u64::from(vol.sb.inode_size))?;
        let mut me = Self {
            number,
            raw: vec![0u8; size],
            csum: vol.sb.metadata_csum(),
            largedir: vol.sb.has_incompat(crate::sb::incompat::LARGEDIR),
            seed: 0,
        };
        me.put16(0, mode)?;
        me.put32(0x64, generation)?;
        if size > CORE {
            // As much as the volume asks of new inodes, at least the fields
            // used here.
            me.put16(
                0x80,
                EXTRA.min(u16::try_from(size.saturating_sub(CORE)).unwrap_or(0)),
            )?;
        }
        me.reseed(vol);
        me.set_times(now, true)?;
        Ok(me)
    }

    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    fn put16(&mut self, at: usize, v: u16) -> Result<()> {
        self.raw
            .get_mut(at..at.saturating_add(2))
            .ok_or_else(|| other("inode"))?
            .copy_from_slice(&v.to_le_bytes());
        Ok(())
    }

    fn put32(&mut self, at: usize, v: u32) -> Result<()> {
        self.raw
            .get_mut(at..at.saturating_add(4))
            .ok_or_else(|| other("inode"))?
            .copy_from_slice(&v.to_le_bytes());
        Ok(())
    }

    /// Bytes after the 128-byte core that this inode's extra fields cover.
    fn extra(&self) -> usize {
        if self.raw.len() > CORE {
            let n = usize::from(le16(&self.raw, 0x80).unwrap_or(0));
            if n.is_multiple_of(4) && CORE.saturating_add(n) <= self.raw.len() {
                return n;
            }
        }
        0
    }

    fn has(&self, end: usize) -> bool {
        CORE.saturating_add(self.extra()) >= end
    }

    pub fn mode(&self) -> u16 {
        le16(&self.raw, 0).unwrap_or(0)
    }

    pub fn set_mode(&mut self, v: u16) -> Result<()> {
        self.put16(0, v)
    }

    pub fn set_owner(&mut self, uid: u32, gid: u32) -> Result<()> {
        let [a, b, c, d] = uid.to_le_bytes();
        let [e, f, g, h] = gid.to_le_bytes();
        self.put16(2, u16::from_le_bytes([a, b]))?;
        self.put16(0x78, u16::from_le_bytes([c, d]))?;
        self.put16(0x18, u16::from_le_bytes([e, f]))?;
        self.put16(0x7A, u16::from_le_bytes([g, h]))
    }

    /// The project id; 0 when the extra fields do not reach it.
    pub fn projid(&self) -> u32 {
        if self.has(0xA0) {
            le32(&self.raw, 0x9C).unwrap_or(0)
        } else {
            0
        }
    }

    /// A new inode made in folder `parent`: a folder that hands its project
    /// on (`PROJINHERIT`) gives every child its project id, and folders the
    /// flag too (measured: the kernel does so).
    pub fn inherit_project(&mut self, parent: &Self) -> Result<()> {
        if !parent.is(flags::PROJINHERIT) {
            return Ok(());
        }
        if !self.has(0xA0) {
            return Err(Error::Unsupported(
                "a project folder on a volume whose inodes have no room for a project id".into(),
            ));
        }
        self.put32(0x9C, parent.projid())?;
        if self.mode() & 0xF000 == 0x4000 {
            let f = self.flags() | flags::PROJINHERIT;
            self.set_flags(f)?;
        }
        Ok(())
    }

    /// The owning user and group.
    pub fn owner(&self) -> (u32, u32) {
        let low = |a: usize, b: usize| {
            (
                u32::from(le16(&self.raw, a).unwrap_or(0)),
                u32::from(le16(&self.raw, b).unwrap_or(0)),
            )
        };
        let (uid_lo, uid_hi) = low(2, 0x78);
        let (gid_lo, gid_hi) = low(0x18, 0x7A);
        (uid_lo | (uid_hi << 16), gid_lo | (gid_hi << 16))
    }

    pub fn flags(&self) -> u32 {
        le32(&self.raw, 0x20).unwrap_or(0)
    }

    pub fn set_flags(&mut self, v: u32) -> Result<()> {
        self.put32(0x20, v)
    }

    pub fn is(&self, flag: u32) -> bool {
        self.flags() & flag != 0
    }

    pub fn size(&self) -> u64 {
        let lo = u64::from(le32(&self.raw, 4).unwrap_or(0));
        // Folders keep their length in the low word unless `largedir` is on:
        // the reader knows; here only files use the high word.
        let kind = self.mode() & 0xF000;
        if kind == 0x8000 || (kind == 0x4000 && self.largedir) {
            lo | (u64::from(le32(&self.raw, 0x6C).unwrap_or(0)) << 32)
        } else {
            lo
        }
    }

    pub fn set_size(&mut self, size: u64) -> Result<()> {
        let [a, b, c, d, e, f, g, h] = size.to_le_bytes();
        let kind = self.mode() & 0xF000;
        let wide = kind == 0x8000 || (kind == 0x4000 && self.largedir);
        if !wide && (e, f, g, h) != (0, 0, 0, 0) {
            return Err(invalid("size of an inode", size));
        }
        self.put32(4, u32::from_le_bytes([a, b, c, d]))?;
        if wide {
            self.put32(0x6C, u32::from_le_bytes([e, f, g, h]))?;
        }
        Ok(())
    }

    pub fn links(&self) -> u16 {
        le16(&self.raw, 0x1A).unwrap_or(0)
    }

    pub fn set_links(&mut self, v: u16) -> Result<()> {
        self.put16(0x1A, v)
    }

    /// The 60 bytes of `i_block`.
    pub fn block(&self) -> &[u8] {
        self.raw.get(0x28..0x64).unwrap_or_default()
    }

    pub fn block_mut(&mut self) -> Result<&mut [u8]> {
        self.raw.get_mut(0x28..0x64).ok_or_else(|| other("inode"))
    }

    /// 512-byte sectors the inode holds.
    pub fn sectors(&self) -> u64 {
        let lo = u64::from(le32(&self.raw, 0x1C).unwrap_or(0));
        lo | (u64::from(le16(&self.raw, 0x74).unwrap_or(0)) << 32)
    }

    pub fn set_sectors(&mut self, vol: &Volume, sectors: u64) -> Result<()> {
        let [a, b, c, d, e, f, ..] = sectors.to_le_bytes();
        let high = u16::from_le_bytes([e, f]);
        if sectors >> 48 != 0 || (high != 0 && !vol.sb.has_ro(ro_compat::HUGE_FILE)) {
            return Err(invalid("blocks of an inode", sectors));
        }
        // Counted in sectors, so the HUGE_FILE inode flag stays clear.
        if self.is(flags::HUGE_FILE) {
            return Err(invalid("a huge_file inode", u64::from(self.number)));
        }
        self.put32(0x1C, u32::from_le_bytes([a, b, c, d]))?;
        self.put16(0x74, high)
    }

    /// Sets the times as they stand: `all` sets the creation time too.
    pub fn set_times(&mut self, now: Timestamp, all: bool) -> Result<()> {
        self.set_time(0x10, 0x88, now)?;
        self.set_time(0xC, 0x84, now)?;
        if all {
            self.set_time(8, 0x8C, now)?;
            self.set_time(0x90, 0x94, now)?;
        }
        Ok(())
    }

    /// Writes seconds, and the extra word where the inode has one: two bits of
    /// epoch above 30 bits of nanoseconds.
    pub(super) fn set_time(&mut self, at: usize, extra_at: usize, t: Timestamp) -> Result<()> {
        // The format reaches from 1901 to 2446; anything outside is held at its edge.
        let secs = t
            .unix_seconds()
            .clamp(-(1i64 << 31), (1i64 << 31) + (3i64 << 32) + 0xFFFF_FFFF);
        let low = u32::try_from(secs & 0xFFFF_FFFF).unwrap_or(0);
        // The low 32 bits as a signed number, and what is left above them.
        let signed = i64::from(low.cast_signed());
        let epoch = u32::try_from((secs.saturating_sub(signed) >> 32) & 3).unwrap_or(0);
        if at == 0x90 && !self.has(0x98) {
            return Ok(());
        }
        self.put32(at, low)?;
        if self.has(extra_at.saturating_add(4)) {
            self.put32(extra_at, (t.subsec_nanos() << 2) | epoch)?;
        }
        Ok(())
    }

    /// Marks the inode deleted: no links, and the time it went.
    pub fn set_deleted(&mut self, now: Timestamp) -> Result<()> {
        self.put16(0x1A, 0)?;
        let secs = u32::try_from(now.unix_seconds()).unwrap_or(u32::MAX);
        self.put32(0x14, secs.max(1))
    }

    /// Whether the inode names an external attribute block (`i_file_acl`).
    pub fn has_acl_block(&self) -> bool {
        le32(&self.raw, 0x68).unwrap_or(0) != 0 || le16(&self.raw, 0x76).unwrap_or(0) != 0
    }

    /// The block of external attributes (`i_file_acl`), 0 for none.
    pub fn acl_block(&self) -> u64 {
        u64::from(le32(&self.raw, 0x68).unwrap_or(0))
            | (u64::from(le16(&self.raw, 0x76).unwrap_or(0)) << 32)
    }

    /// Names `block` as the block of external attributes.
    pub fn set_acl_block(&mut self, block: u64) -> Result<()> {
        if block >> 48 != 0 {
            return Err(invalid("i_file_acl", block));
        }
        let [a, b, c, d, e, f, ..] = block.to_le_bytes();
        self.put32(0x68, u32::from_le_bytes([a, b, c, d]))?;
        self.put16(0x76, u16::from_le_bytes([e, f]))
    }

    /// As [`Self::set_acl_block`], for the tests.
    #[cfg(test)]
    pub fn set_acl_block_for_test(&mut self, block: u64) -> Result<()> {
        self.set_acl_block(block)
    }

    /// Forgets the block of external attributes.
    pub fn clear_acl_block(&mut self) -> Result<()> {
        self.put32(0x68, 0)?;
        self.put16(0x76, 0)
    }

    /// The deletion time; on the orphan list, the next inode on it.
    pub fn dtime(&self) -> Result<u32> {
        le32(&self.raw, 0x14)
    }

    pub fn set_dtime(&mut self, v: u32) -> Result<()> {
        self.put32(0x14, v)
    }

    /// The change counter: increased on every store of a changed inode.
    pub fn bump_version(&mut self) -> Result<()> {
        let next = le32(&self.raw, 0x24)?.wrapping_add(1);
        self.put32(0x24, next)?;
        if next == 0 && self.has(0x9C) {
            let hi = le32(&self.raw, 0x98)?.wrapping_add(1);
            self.put32(0x98, hi)?;
        }
        Ok(())
    }

    /// The bytes after the extra fields, where in-inode attributes live.
    pub fn tail(&self) -> &[u8] {
        let from = CORE.saturating_add(self.extra());
        self.raw.get(from..).unwrap_or_default()
    }

    pub fn tail_mut(&mut self) -> Result<&mut [u8]> {
        let from = CORE.saturating_add(self.extra());
        self.raw.get_mut(from..).ok_or_else(|| other("inode"))
    }

    /// Renews the checksum.
    pub fn seal(&mut self) -> Result<()> {
        if !self.csum {
            return Ok(());
        }
        let high = self.has(0x84);
        self.put16(0x7C, 0)?;
        if high {
            self.put16(0x82, 0)?;
        }
        let mut c = crc32c(self.seed, slice(&self.raw, 0, 0x7C)?);
        c = crc32c(c, &[0, 0]);
        if high {
            c = crc32c(c, slice(&self.raw, 0x7E, 4)?);
            c = crc32c(c, &[0, 0]);
            c = crc32c(c, self.raw.get(0x84..).unwrap_or_default());
        } else {
            c = crc32c(c, self.raw.get(0x7E..).unwrap_or_default());
        }
        let [a, b, x, y] = c.to_le_bytes();
        self.put16(0x7C, u16::from_le_bytes([a, b]))?;
        if high {
            self.put16(0x82, u16::from_le_bytes([x, y]))?;
        }
        Ok(())
    }

    /// The reader's view of this inode, as it would be stored.
    pub fn view(&mut self, vol: &Volume) -> Result<Inode> {
        self.seal()?;
        Inode::parse(&vol.sb, self.number, &self.raw)
    }

    /// Stages the slot, checksum renewed. The table block is edited, so every
    /// other inode in it is kept.
    pub fn store(&mut self, vol: &Volume, txn: &mut Txn) -> Result<()> {
        self.seal()?;
        let (block, at) = Self::table_slot(vol, txn, self.number)?;
        let len = self.raw.len();
        txn.edit(vol, block)?
            .get_mut(at..at.saturating_add(len))
            .ok_or_else(|| other("inode table"))?
            .copy_from_slice(&self.raw);
        txn.touch_inode(self.number);
        Ok(())
    }

    /// The checksum seed, for the node checksums of this inode's extent tree.
    pub fn seed(&self) -> u32 {
        self.seed
    }
}
