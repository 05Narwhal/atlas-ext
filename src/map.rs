// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Where a file's blocks are: extent trees (ext4) and block maps (ext2/3).

use atlas_fs_core::error::{CorruptKind, Location, Result};

use crate::Volume;
use crate::bytes::{bad_sum, corrupt, invalid, le16, le32, slice, to_usize, wide};
use crate::crc::crc32c;
use crate::inode::{Inode, flags};

const EXTENT_MAGIC: u16 = 0xF30A;
const MAX_DEPTH: u16 = 5;
/// An `ee_len` above this marks an extent that is allocated but unwritten.
const WRITTEN_MAX: u16 = 32768;
/// File block numbers are 32 bits.
const END: u64 = 1 << 32;

/// A stretch of file blocks starting at the one asked about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Run {
    /// First block on disk; `None` for a hole or unwritten space (reads as zeros).
    pub disk: Option<u64>,
    /// Blocks the stretch covers; at least 1.
    pub len: u64,
}

fn run(vol: &Volume, disk: u64, len: u64) -> Result<Run> {
    let end = disk.checked_add(len);
    if disk <= vol.sb.first_data_block || end.is_none_or(|e| e > vol.sb.blocks) {
        return Err(invalid("file block address", disk));
    }
    Ok(Run {
        disk: Some(disk),
        len,
    })
}

fn hole(from: u64, to: u64) -> Run {
    Run {
        disk: None,
        len: to.saturating_sub(from).max(1),
    }
}

/// Maps file block `at` of `inode`.
pub(crate) fn map(vol: &Volume, inode: &Inode, at: u64) -> Result<Run> {
    if at >= END {
        return Err(invalid("file block number", at));
    }
    if inode.is(flags::EXTENTS) {
        extent(vol, inode, at)
    } else {
        block_map(vol, inode, at)
    }
}

fn extent(vol: &Volume, inode: &Inode, at: u64) -> Result<Run> {
    let mut block: Option<std::sync::Arc<[u8]>> = None;
    let mut depth_above: Option<u16> = None;
    // The first file block that belongs to a later subtree.
    let mut end = END;
    loop {
        let node: &[u8] = match &block {
            Some(b) => b,
            None => &inode.block,
        };
        let magic = le16(node, 0)?;
        let entries = usize::from(le16(node, 2)?);
        let max = usize::from(le16(node, 4)?);
        let depth = le16(node, 6)?;
        let room = node.len().saturating_sub(12) / 12;
        if magic != EXTENT_MAGIC {
            return Err(corrupt(
                "ext extent node",
                Location::Object(u64::from(inode.number)),
                CorruptKind::BadSignature {
                    expected: u64::from(EXTENT_MAGIC),
                    found: u64::from(magic),
                },
            ));
        }
        if entries > max || max > room {
            return Err(invalid("eh_entries", u64::from(le16(node, 2)?)));
        }
        if depth > MAX_DEPTH || depth_above.is_some_and(|d| d.checked_sub(1) != Some(depth)) {
            return Err(invalid("eh_depth", u64::from(depth)));
        }
        if block.is_some() && vol.sb.metadata_csum() {
            let tail = 12usize.saturating_add(max.saturating_mul(12));
            if crc32c(inode.seed, slice(node, 0, tail)?) != le32(node, tail)? {
                return Err(bad_sum("ext extent node", u64::from(inode.number)));
            }
        }
        // The last entry starting at or before `at`, and where the next one starts.
        let (mut low, mut high) = (0usize, entries);
        while low < high {
            let mid = low.midpoint(high);
            if u64::from(le32(node, 12usize.saturating_add(mid.saturating_mul(12)))?) <= at {
                low = mid.saturating_add(1);
            } else {
                high = mid;
            }
        }
        if low < entries {
            let next = le32(node, 12usize.saturating_add(low.saturating_mul(12)))?;
            end = end.min(u64::from(next));
        }
        let Some(index) = low.checked_sub(1) else {
            return Ok(hole(at, end));
        };
        let entry = 12usize.saturating_add(index.saturating_mul(12));
        let first = u64::from(le32(node, entry)?);
        if depth == 0 {
            let raw = le16(node, entry.saturating_add(4))?;
            let written = raw <= WRITTEN_MAX;
            let len = u64::from(if written {
                raw
            } else {
                raw.saturating_sub(WRITTEN_MAX)
            });
            let disk = wide(
                le32(node, entry.saturating_add(8))?,
                u32::from(le16(node, entry.saturating_add(6))?),
            );
            let skip = at.saturating_sub(first);
            if skip >= len {
                return Ok(hole(at, end));
            }
            let left = len.saturating_sub(skip).min(end.saturating_sub(at)).max(1);
            if !written {
                return Ok(Run {
                    disk: None,
                    len: left,
                });
            }
            return run(vol, disk.saturating_add(skip), left);
        }
        let child = wide(
            le32(node, entry.saturating_add(4))?,
            u32::from(le16(node, entry.saturating_add(8))?),
        );
        depth_above = Some(depth);
        block = Some(vol.block(child)?);
    }
}

/// The stretch at `index` of a table of block pointers: consecutive blocks, or zeros.
fn pointers(vol: &Volume, table: &[u8], index: usize) -> Result<Run> {
    let count = table.len() / 4;
    let first = le32(table, index.saturating_mul(4))?;
    let mut len = 1u32;
    let mut next = index.saturating_add(1);
    while next < count {
        let want = if first == 0 {
            0
        } else {
            first.saturating_add(len)
        };
        if le32(table, next.saturating_mul(4))? != want {
            break;
        }
        len = len.saturating_add(1);
        next = next.saturating_add(1);
    }
    if first == 0 {
        Ok(Run {
            disk: None,
            len: u64::from(len),
        })
    } else {
        run(vol, u64::from(first), u64::from(len))
    }
}

fn block_map(vol: &Volume, inode: &Inode, at: u64) -> Result<Run> {
    let per = u64::from(vol.sb.block_size / 4);
    let direct = inode.block.get(..48).unwrap_or_default();
    if at < 12 {
        return pointers(vol, direct, to_usize(at)?);
    }
    let mut rest = at.saturating_sub(12);
    // Blocks covered by one entry of the top table at each level of indirection.
    let mut span = 1u64;
    for level in 0usize..3 {
        let covered = span.saturating_mul(per);
        if rest < covered {
            let mut next = le32(
                &inode.block,
                48usize.saturating_add(level.saturating_mul(4)),
            )?;
            let mut width = covered;
            loop {
                if next == 0 {
                    // The whole subtree below this pointer is a hole.
                    return Ok(hole(rest.checked_rem(width).unwrap_or(0), width));
                }
                let block = run(vol, u64::from(next), 1)?
                    .disk
                    .map_or(Err(invalid("indirect block", 0)), |b| vol.block(b))?;
                width = width.checked_div(per).unwrap_or(1).max(1);
                let entry = rest.checked_div(width).and_then(|e| e.checked_rem(per));
                let index = to_usize(entry.unwrap_or(0))?;
                if width == 1 {
                    return pointers(vol, &block, index);
                }
                next = le32(&block, index.saturating_mul(4))?;
                rest = rest.checked_rem(width.saturating_mul(per)).unwrap_or(0);
            }
        }
        rest = rest.saturating_sub(covered);
        span = covered;
    }
    Err(invalid("file block number", at))
}
