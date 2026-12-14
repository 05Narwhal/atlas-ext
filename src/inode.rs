// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! One inode as read from its table.

use atlas_fs_core::error::Result;
use atlas_fs_core::fs::{NodeKind, Timestamp};

use crate::bytes::{bad_sum, le16, le32, slice, take, wide};
use crate::crc::crc32c;
use crate::sb::{Superblock, incompat, ro_compat};

pub(crate) mod flags {
    pub const ENCRYPT: u32 = 0x800;
    pub const INDEX: u32 = 0x1000;
    pub const HUGE_FILE: u32 = 0x4_0000;
    pub const EXTENTS: u32 = 0x8_0000;
    pub const EA_INODE: u32 = 0x20_0000;
    pub const INLINE_DATA: u32 = 0x1000_0000;
    pub const CASEFOLD: u32 = 0x4000_0000;
    /// Children take this folder's project id (`EXT4_PROJINHERIT_FL`).
    pub const PROJINHERIT: u32 = 0x2000_0000;
}

#[derive(Debug, Clone)]
pub(crate) struct Inode {
    pub number: u32,
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub links: u16,
    pub flags: u32,
    /// The 60 bytes of `i_block`: block map, extent root, link or inline data.
    pub block: [u8; 60],
    /// Space the inode holds, in 512-byte units.
    pub sectors: u64,
    /// The block of external extended attributes, or 0.
    pub xattr_block: u64,
    /// The project id (`i_projid`), 0 when the extra fields do not reach it.
    pub projid: u32,
    pub atime: Timestamp,
    pub mtime: Timestamp,
    pub crtime: Option<Timestamp>,
    /// Where this inode's metadata checksums start.
    pub seed: u32,
    /// The bytes after the 128-byte core and `i_extra_isize`: in-inode attributes.
    pub tail: Vec<u8>,
}

/// Seconds and the `*_extra` word: two epoch bits above 30 bits of nanoseconds.
fn time(seconds: u32, extra: u32) -> Timestamp {
    let secs = i64::from(seconds.cast_signed()).saturating_add(i64::from(extra & 3) << 32);
    Timestamp::from_unix(secs, extra >> 2)
}

impl Inode {
    /// Parses `raw` (`inode_size` bytes) of inode `number`, checking its checksum.
    pub fn parse(sb: &Superblock, number: u32, raw: &[u8]) -> Result<Self> {
        let raw = slice(raw, 0, usize::try_from(sb.inode_size).unwrap_or(128))?;
        let generation = le32(raw, 0x64)?;
        let extra = if raw.len() > 128 {
            usize::from(le16(raw, 0x80)?)
        } else {
            0
        };
        let extra_end = 128usize.saturating_add(extra);
        let extra_ok = extra_end <= raw.len() && extra % 4 == 0;
        let has = |end: usize| extra_ok && end <= extra_end;
        let seed = crc32c(
            crc32c(sb.csum_seed, &number.to_le_bytes()),
            &generation.to_le_bytes(),
        );
        let mode = le16(raw, 0)?;
        // A never-used inode is all zeros and carries no checksum.
        if sb.metadata_csum() && raw.iter().any(|&b| b != 0) {
            let high = has(0x84);
            let mut c = crc32c(seed, slice(raw, 0, 0x7C)?);
            c = crc32c(c, &[0, 0]);
            if high {
                c = crc32c(c, slice(raw, 0x7E, 4)?);
                c = crc32c(c, &[0, 0]);
                c = crc32c(c, raw.get(0x84..).unwrap_or_default());
            } else {
                c = crc32c(c, raw.get(0x7E..).unwrap_or_default());
            }
            let mut stored = u32::from(le16(raw, 0x7C)?);
            if high {
                stored |= u32::from(le16(raw, 0x82)?) << 16;
            } else {
                c &= 0xFFFF;
            }
            if c != stored {
                return Err(bad_sum("ext inode", u64::from(number)));
            }
        }
        let flags = le32(raw, 0x20)?;
        let mut size = u64::from(le32(raw, 4)?);
        let kind = mode & 0xF000;
        if kind == 0x8000 || (kind == 0x4000 && sb.has_incompat(incompat::LARGEDIR)) {
            size = wide(le32(raw, 4)?, le32(raw, 0x6C)?);
        }
        let huge = sb.has_ro(ro_compat::HUGE_FILE);
        let mut sectors = u64::from(le32(raw, 0x1C)?);
        if huge {
            sectors |= u64::from(le16(raw, 0x74)?) << 32;
            if flags & flags::HUGE_FILE != 0 {
                sectors = sectors.saturating_mul(u64::from(sb.block_size / 512));
            }
        }
        let mut xattr_block = u64::from(le32(raw, 0x68)?);
        if sb.has_incompat(incompat::BIT64) {
            xattr_block |= u64::from(le16(raw, 0x76)?) << 32;
        }
        let word = |at: usize| -> Result<u32> {
            if has(at.saturating_add(4)) {
                le32(raw, at)
            } else {
                Ok(0)
            }
        };
        let crtime = if has(0x98) {
            Some(time(le32(raw, 0x90)?, le32(raw, 0x94)?))
        } else {
            None
        };
        let tail = if extra_ok && raw.len() > 128 {
            raw.get(extra_end..).unwrap_or_default().to_vec()
        } else {
            Vec::new()
        };
        Ok(Self {
            number,
            mode,
            uid: u32::from(le16(raw, 2)?) | (u32::from(le16(raw, 0x78)?) << 16),
            gid: u32::from(le16(raw, 0x18)?) | (u32::from(le16(raw, 0x7A)?) << 16),
            size,
            links: le16(raw, 0x1A)?,
            flags,
            block: take(raw, 0x28)?,
            sectors,
            xattr_block,
            projid: word(0x9C)?,
            atime: time(le32(raw, 8)?, word(0x8C)?),
            mtime: time(le32(raw, 0x10)?, word(0x88)?),
            crtime,
            seed,
            tail,
        })
    }

    pub fn is(&self, flag: u32) -> bool {
        self.flags & flag != 0
    }

    pub fn kind(&self) -> NodeKind {
        match self.mode & 0xF000 {
            0x4000 => NodeKind::Directory,
            0x8000 => NodeKind::File,
            0xA000 => NodeKind::Symlink,
            _ => NodeKind::Other,
        }
    }

    pub fn is_dir(&self) -> bool {
        self.kind() == NodeKind::Directory
    }

    /// A symbolic link whose target sits in `i_block` itself.
    pub fn is_fast_link(&self, sb: &Superblock) -> bool {
        let xattr_sectors = if self.xattr_block != 0 {
            u64::from(sb.block_size / 512).saturating_mul(sb.cluster_ratio)
        } else {
            0
        };
        self.kind() == NodeKind::Symlink
            && !self.is(flags::INLINE_DATA)
            && self.size < 60
            && self.sectors <= xattr_sectors
    }
}
