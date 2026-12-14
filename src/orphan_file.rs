// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The orphan file (`orphan_file` feature): a file of reserved inode
//! `s_orphan_file_inum` whose blocks are tables of 4-byte inode numbers, `0`
//! for an empty slot. A kernel that crashes with files open and unlinked
//! leaves their numbers here and `orphan_present` set. Each block ends with a
//! magic and a checksum (measured, not read from any source: the checksum
//! chains the volume's seed over the file's inode number, its generation and
//! the block's number on disk as 8 bytes, then covers the slots).

use std::collections::HashSet;
use std::sync::Arc;

use atlas_fs_core::error::Result;

use crate::bytes::{bad_sum, invalid, le32, slice};
use crate::crc::crc32c;
use crate::sb::{compat, ro_compat};
use crate::{Volume, map};

const MAGIC: u32 = 0x0B10_CA04;
/// Most blocks of the file looked at.
const MAX_BLOCKS: u64 = 1 << 16;
/// Most inodes listed.
const MAX_SLOTS: usize = 1 << 20;

/// One filled slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Slot {
    pub inode: u32,
    /// The block of the orphan file on disk, and where the slot is in it.
    pub block: u64,
    pub at: usize,
}

/// The checksum a block of the file must carry; `data` is the whole block.
pub(crate) fn checksum(vol: &Volume, block: u64, data: &[u8]) -> Result<u32> {
    let number = vol.sb.orphan_file_inode;
    let (raw, off) = vol.inode_at(number)?;
    let generation = le32(&raw, off.saturating_add(0x64))?;
    let seed = crc32c(vol.sb.csum_seed, &number.to_le_bytes());
    let seed = crc32c(seed, &generation.to_le_bytes());
    let seed = crc32c(seed, &block.to_le_bytes());
    let end = data.len().saturating_sub(8);
    Ok(crc32c(seed, slice(data, 0, end)?))
}

/// The filled slots of the orphan file, read through `read` (a block as the
/// caller sees it). Empty when the volume has none or says none is used.
/// Everything is judged on the way: the file's inode, each block's magic and
/// checksum, the numbers, and none named twice.
pub(crate) fn slots(vol: &Volume, read: &dyn Fn(u64) -> Result<Arc<[u8]>>) -> Result<Vec<Slot>> {
    let sb = &vol.sb;
    if !sb.has_compat(compat::ORPHAN_FILE) || !sb.has_ro(ro_compat::ORPHAN_PRESENT) {
        return Ok(Vec::new());
    }
    let number = sb.orphan_file_inode;
    if number < 3 || number > sb.inodes {
        return Err(invalid("orphan file inode", u64::from(number)));
    }
    let inode = vol.inode(number)?;
    let bs = vol.block_len();
    let blocks = inode.size.checked_div(bs).unwrap_or(0);
    if blocks == 0 || inode.size.checked_rem(bs) != Some(0) || blocks > MAX_BLOCKS {
        return Err(invalid("orphan file size", inode.size));
    }
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for logical in 0..blocks {
        let run = map::map(vol, &inode, logical)?;
        let disk = run
            .disk
            .ok_or_else(|| invalid("orphan file has a hole", logical))?;
        let data = read(disk)?;
        let len = data.len();
        if le32(&data, len.saturating_sub(8))? != MAGIC {
            return Err(invalid("orphan file block", disk));
        }
        if sb.metadata_csum() && le32(&data, len.saturating_sub(4))? != checksum(vol, disk, &data)?
        {
            return Err(bad_sum("orphan file block", disk));
        }
        for at in (0..len.saturating_sub(8)).step_by(4) {
            let inode = le32(&data, at)?;
            if inode == 0 {
                continue;
            }
            if inode < sb.first_inode || inode > sb.inodes || !seen.insert(inode) {
                return Err(invalid("orphan file entry", u64::from(inode)));
            }
            if out.len() >= MAX_SLOTS {
                return Err(invalid("orphan file entries", MAX_SLOTS as u64));
            }
            out.push(Slot {
                inode,
                block: disk,
                at,
            });
        }
    }
    Ok(out)
}
