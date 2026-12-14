// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The allocation part of the volume check: every bitmap and descriptor
//! agrees with its checksum and counts, the file system's own blocks are
//! marked used, and the superblock's totals are the sum of the groups'.

use atlas_fs_core::alloc::{BitOrder, Bitmap, SliceStore};
use atlas_fs_core::error::Result;

use super::alloc::Allocator;
use super::desc::{BLOCK_UNINIT, Desc, INODE_UNINIT};
use super::layout::{group_blocks, group_clusters};
use super::txn::Txn;
use crate::Volume;
use crate::bytes::{invalid, to_usize};
use crate::sb::ro_compat;

/// Whether every bit from `bits` to the end of the block is set.
fn padded(map: &mut [u8], bits: u64) -> Result<bool> {
    let all = (map.len() as u64).saturating_mul(8);
    let mut b = Bitmap::new(SliceStore::new(map), all, BitOrder::Lsb)?;
    b.is_set(bits.min(all)..all)
}

impl Allocator {
    /// Problems found, in words; none means the allocation structures agree.
    pub(crate) fn check_allocation(&self, vol: &Volume) -> Result<Vec<String>> {
        let sb = &vol.sb;
        let txn = Txn::new();
        let mut found = Vec::new();
        let (mut clusters, mut inodes) = (0u64, 0u64);
        for g in 0..sb.groups {
            let desc = match Desc::load(vol, &txn, g) {
                Ok(desc) => desc,
                Err(e) => {
                    found.push(format!("group {g}: {e}"));
                    continue;
                }
            };
            let counts = desc.counts()?;
            if counts != self.counts(&txn, g)? {
                found.push(format!("group {g}: counts changed underneath"));
            }
            clusters = clusters.saturating_add(u64::from(counts.free));
            inodes = inodes.saturating_add(u64::from(counts.free_inodes));
            let csums = sb.has_ro(ro_compat::GDT_CSUM | ro_compat::METADATA_CSUM);
            let flags = if csums { desc.flags()? } else { 0 };
            match self.block_bitmap(vol, &txn, &desc) {
                Ok(mut map) if flags & BLOCK_UNINIT == 0 => {
                    let bits = group_clusters(sb, g)?;
                    if !padded(&mut map, bits)? {
                        found.push(format!("group {g}: block bitmap padding"));
                    }
                    if let Some(block) = self.free_metadata(vol, &mut map, g)? {
                        found.push(format!(
                            "group {g}: block {block} of the system marked free"
                        ));
                    }
                }
                Ok(_) => {}
                Err(e) => found.push(format!("group {g}: {e}")),
            }
            match self.inode_bitmap(vol, &txn, &desc) {
                Ok(mut map) if flags & INODE_UNINIT == 0 => {
                    if !padded(&mut map, u64::from(sb.inodes_per_group))? {
                        found.push(format!("group {g}: inode bitmap padding"));
                    }
                }
                Ok(_) => {}
                Err(e) => found.push(format!("group {g}: {e}")),
            }
        }
        let fresh = match crate::superblock(&*vol.source) {
            Ok(fresh) => fresh,
            Err(e) => {
                found.push(format!("superblock: {e}"));
                return Ok(found);
            }
        };
        let blocks = clusters.saturating_mul(sb.cluster_ratio.max(1));
        if fresh.free_blocks != blocks {
            found.push(format!(
                "superblock counts {} free blocks, the groups {blocks}",
                fresh.free_blocks
            ));
        }
        if u64::from(fresh.free_inodes) != inodes {
            found.push(format!(
                "superblock counts {} free inodes, the groups {inodes}",
                fresh.free_inodes
            ));
        }
        Ok(found)
    }

    /// The first of the system's own blocks that `map` marks free.
    fn free_metadata(&self, vol: &Volume, map: &mut [u8], g: u64) -> Result<Option<u64>> {
        let sb = &vol.sb;
        let blocks = group_blocks(sb, g)?;
        let ratio = sb.cluster_ratio.max(1);
        let clusters = group_clusters(sb, g)?;
        let len = to_usize(clusters.div_ceil(8))?;
        let map = map
            .get_mut(..len)
            .ok_or_else(|| invalid("bitmap length", clusters))?;
        let mut bits = Bitmap::new(SliceStore::new(map), clusters, BitOrder::Lsb)?;
        for r in self.layout.metadata_in(sb, g)? {
            let from = r
                .start
                .saturating_sub(blocks.start)
                .checked_div(ratio)
                .unwrap_or(0);
            let to = r
                .end
                .saturating_sub(blocks.start)
                .div_ceil(ratio)
                .min(clusters);
            if let Some(bit) = bits.find(from..to, false)? {
                return Ok(Some(blocks.start.saturating_add(bit.saturating_mul(ratio))));
            }
        }
        Ok(None)
    }
}
