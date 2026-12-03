// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Julian A. Loy.

//! Where the file system's own blocks sit: the superblock copies, the
//! descriptor tables and the blocks reserved for them, and every group's
//! bitmaps and inode table. An allocator never hands one of them out, and a
//! group whose block bitmap was never written is described by them.

use std::ops::Range;

use atlas_fs_core::error::Result;

use crate::bytes::{invalid, other, overflow};
use crate::sb::{Superblock, incompat};

/// The blocks of group `g`.
pub(super) fn group_blocks(sb: &Superblock, g: u64) -> Result<Range<u64>> {
    if g >= sb.groups {
        return Err(invalid("group number", g));
    }
    let start = sb.group_first_block(g)?;
    let end = start
        .saturating_add(u64::from(sb.blocks_per_group))
        .min(sb.blocks);
    Ok(start..end)
}

/// The group holding `block`.
pub(super) fn group_of(sb: &Superblock, block: u64) -> Result<u64> {
    if block >= sb.blocks {
        return Err(invalid("block number", block));
    }
    block
        .checked_sub(sb.first_data_block)
        .and_then(|b| b.checked_div(u64::from(sb.blocks_per_group)))
        .ok_or_else(|| invalid("block number", block))
}

/// The allocation units of group `g`: clusters, which are blocks without
/// `bigalloc`.
pub(super) fn group_clusters(sb: &Superblock, g: u64) -> Result<u64> {
    let blocks = group_blocks(sb, g)?;
    Ok(blocks
        .end
        .saturating_sub(blocks.start)
        .div_ceil(sb.cluster_ratio.max(1)))
}

/// The superblock copy, descriptor blocks and reserved descriptor blocks at
/// the start of group `g`.
fn base(sb: &Superblock, g: u64) -> Result<Range<u64>> {
    let start = sb.group_first_block(g)?;
    let per = u64::from(sb.block_size.checked_div(sb.desc_size).unwrap_or(0).max(1));
    let has_super = sb.has_super(g);
    let meta = sb.has_incompat(incompat::META_BG)
        && g.checked_div(per).unwrap_or(0) >= u64::from(sb.first_meta_bg);
    let mut len = if meta {
        let at = g.checked_rem(per).unwrap_or(0);
        let descriptors = at == 0 || at == 1 || at == per.saturating_sub(1);
        u64::from(has_super).saturating_add(u64::from(descriptors))
    } else if has_super {
        let table = if sb.has_incompat(incompat::META_BG) {
            u64::from(sb.first_meta_bg)
        } else {
            sb.groups.div_ceil(per)
        };
        table
            .saturating_add(u64::from(sb.reserved_gdt))
            .saturating_add(1)
    } else {
        0
    };
    if g == 0 {
        len = len.saturating_add(sb.boot_blocks());
    }
    let end = start
        .checked_add(len)
        .filter(|&e| e <= sb.blocks)
        .ok_or_else(|| invalid("descriptor table", g))?;
    Ok(start..end)
}

/// The bitmaps and inode tables of every group.
pub(super) struct Layout {
    /// Sorted by start, disjoint.
    tables: Vec<Range<u64>>,
}

impl Layout {
    /// From the block bitmap, inode bitmap and inode table address of every
    /// group, in order.
    pub fn new(sb: &Superblock, groups: &[[u64; 3]]) -> Result<Self> {
        let table = u64::from(sb.inodes_per_group)
            .saturating_mul(u64::from(sb.inode_size))
            .div_ceil(u64::from(sb.block_size.max(1)));
        let mut tables = Vec::new();
        for &[blocks, inodes, first] in groups {
            for (start, len) in [(blocks, 1), (inodes, 1), (first, table)] {
                let end = start
                    .checked_add(len)
                    .filter(|&e| e <= sb.blocks)
                    .ok_or_else(|| invalid("group descriptor block address", start))?;
                tables.push(start..end);
            }
        }
        tables.sort_unstable_by_key(|r| r.start);
        let mut last = 0u64;
        for r in &tables {
            if r.start < last {
                return Err(other("bitmaps or inode tables overlap"));
            }
            last = r.end;
            // None of them may lie on a superblock or descriptor copy.
            let mut g = group_of(sb, r.start)?;
            let end = group_of(sb, r.end.saturating_sub(1))?;
            while g <= end {
                let kept = base(sb, g)?;
                if r.start < kept.end && kept.start < r.end {
                    return Err(other("a bitmap or inode table on the descriptors"));
                }
                g = g.checked_add(1).ok_or_else(|| overflow("group number"))?;
            }
        }
        Ok(Self { tables })
    }

    /// The tables that share a block with `range`.
    fn overlapping(&self, range: &Range<u64>) -> impl Iterator<Item = &Range<u64>> {
        let from = self.tables.partition_point(|t| t.end <= range.start);
        self.tables
            .get(from..)
            .unwrap_or_default()
            .iter()
            .take_while(|t| t.start < range.end)
    }

    /// The file system's own blocks inside group `g`, sorted and merged.
    pub fn metadata_in(&self, sb: &Superblock, g: u64) -> Result<Vec<Range<u64>>> {
        let blocks = group_blocks(sb, g)?;
        let mut found: Vec<Range<u64>> = self
            .overlapping(&blocks)
            .map(|t| t.start.max(blocks.start)..t.end.min(blocks.end))
            .collect();
        found.push(base(sb, g)?);
        found.retain(|r| r.start < r.end);
        found.sort_unstable_by_key(|r| r.start);
        let mut merged: Vec<Range<u64>> = Vec::with_capacity(found.len());
        for r in found {
            match merged.last_mut() {
                Some(last) if r.start <= last.end => last.end = last.end.max(r.end),
                _ => merged.push(r),
            }
        }
        Ok(merged)
    }

    /// Whether `range`, which lies in one group, holds any of the file
    /// system's own blocks.
    pub fn is_metadata(&self, sb: &Superblock, range: &Range<u64>) -> Result<bool> {
        let kept = base(sb, group_of(sb, range.start)?)?;
        Ok((range.start < kept.end && kept.start < range.end)
            || self.overlapping(range).next().is_some())
    }
}
