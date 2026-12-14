// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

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
                // A group with no copies has an empty range: a table that
                // flex_bg packs across the group boundary is not on it.
                if kept.start < kept.end && r.start < kept.end && kept.start < r.end {
                    return Err(invalid(
                        "bitmap or inode table on the descriptors of group",
                        g,
                    ));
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
        // A group with no copies has an empty `kept`, which holds nothing (a
        // range lies in one group, so this is only a guard).
        Ok(
            (kept.start < kept.end && range.start < kept.end && kept.start < range.end)
                || self.overlapping(range).next().is_some(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_image::fixture;

    /// The `groups` fixture's superblock: sparse_super, so groups 2 and 4 have
    /// no copies and 3 has one.
    fn sb() -> Superblock {
        let image = fixture("groups");
        Superblock::parse(image.get(1024..2048).unwrap()).unwrap()
    }

    /// One `[block bitmap, inode bitmap, inode table]` row per group, laid out
    /// from `at` onwards.
    fn rows(sb: &Superblock, at: u64) -> Vec<[u64; 3]> {
        let table =
            u64::from(sb.inodes_per_group) * u64::from(sb.inode_size) / u64::from(sb.block_size);
        let mut next = at;
        (0..sb.groups)
            .map(|_| {
                let row = [next, next + 1, next + 2];
                next += 2 + table.max(1);
                row
            })
            .collect()
    }

    #[test]
    fn a_table_across_a_group_without_copies_is_accepted() {
        let sb = sb();
        assert!(sb.groups > 5 && !sb.has_super(4) && sb.has_super(3));
        // The first table straddles the start of group 4 (no copies there).
        let start = sb.group_first_block(4).unwrap() - 2;
        let layout = Layout::new(&sb, &rows(&sb, start)).expect("flex_bg packing is valid");
        let g4 = group_blocks(&sb, 4).unwrap();
        assert!(layout.is_metadata(&sb, &(start..g4.start + 1)).unwrap());
        // A range that only straddles the group's start, away from the tables, is data.
        let far = g4.end - 4..g4.end - 2;
        assert!(!layout.is_metadata(&sb, &far).unwrap());
    }

    #[test]
    fn a_table_on_a_superblock_copy_is_refused_and_names_the_group() {
        let sb = sb();
        let mut groups = rows(&sb, 1000);
        // Group 3's first block holds a superblock copy.
        let on_copy = sb.group_first_block(3).unwrap();
        if let Some(row) = groups.get_mut(0) {
            row[0] = on_copy;
        }
        let err = Layout::new(&sb, &groups)
            .err()
            .expect("refused")
            .to_string();
        assert!(err.contains("descriptors of group"), "{err}");
    }
}
