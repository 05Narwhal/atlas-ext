// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Blocks and inodes: the bitmaps, the group descriptors, the free counts.
//!
//! Blocks are handed out in clusters (one block without `bigalloc`). A group
//! whose bitmap was never written (`BLOCK_UNINIT`, `INODE_UNINIT`) gets one
//! the first time something is taken from it. Every bitmap read is checked
//! against its checksum and its group's free count before it is trusted, and
//! a free bit over one of the file system's own blocks is an error.

use std::ops::Range;

use atlas_fs_core::alloc::{BitOrder, Bitmap, Request, SliceStore};
use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::io::block::BlockTarget;

use super::desc::{BLOCK_UNINIT, Counts, Desc, INODE_UNINIT, INODE_ZEROED};
use super::layout::{Layout, group_blocks, group_clusters, group_of};
use super::txn::Txn;
use crate::Volume;
use crate::bytes::{bad_sum, invalid, other, overflow, to_usize};
use crate::crc::crc32c;
use crate::sb::{SB_LEN, SB_OFFSET, incompat, ro_compat};

const ROOT: u32 = 2;

/// What blocks are wanted for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Purpose {
    /// File contents: the reserved blocks are left alone.
    Data,
    /// The file system's structures, which an operation cannot do without.
    Metadata,
}

/// What a transaction leaves in the allocator once it is on the volume.
pub(super) struct Sealed {
    clusters: u64,
    inodes: u64,
    /// The transaction gives back space (blocks or inodes) on the whole.
    pub(super) gives_back: bool,
    changed: std::collections::BTreeMap<u64, Counts>,
}

pub(crate) struct Allocator {
    pub(super) layout: Layout,
    /// The counts of every group as last written.
    groups: Vec<Counts>,
    free_clusters: u64,
    free_inodes: u64,
    /// A write failed part way: nothing more may be written.
    failed: bool,
}

fn group_csums(vol: &Volume) -> bool {
    vol.sb
        .has_ro(ro_compat::GDT_CSUM | ro_compat::METADATA_CSUM)
}

fn bitmap_of(map: &mut [u8], bits: u64) -> Result<Bitmap<SliceStore<'_>>> {
    Bitmap::new(SliceStore::new(map), bits, BitOrder::Lsb)
}

/// The checksum of a bitmap of `bits` bits.
fn bitmap_sum(vol: &Volume, map: &[u8], bits: u32) -> Result<u32> {
    let len = to_usize(u64::from(bits / 8))?;
    Ok(crc32c(vol.sb.csum_seed, crate::bytes::slice(map, 0, len)?))
}

/// A bitmap with nothing used but the padding after `bits`.
fn empty_bitmap(vol: &Volume, bits: u64) -> Result<Vec<u8>> {
    let mut map = vec![0u8; to_usize(vol.block_len())?];
    let all = vol.block_len().saturating_mul(8);
    bitmap_of(&mut map, all)?.mark_used(bits.min(all)..all)?;
    Ok(map)
}

fn full(needed: u64, free: u64, what: &'static str) -> Error {
    Error::NoSpace { needed, free, what }
}

impl Allocator {
    /// Reads every group descriptor.
    pub fn open(vol: &Volume) -> Result<Self> {
        let sb = &vol.sb;
        let txn = Txn::new();
        let count = to_usize(sb.groups)?;
        // A descriptor is at least 32 bytes of the volume.
        if sb.groups.saturating_mul(32) > sb.blocks.saturating_mul(vol.block_len()) {
            return Err(invalid("group count", sb.groups));
        }
        let mut groups = Vec::with_capacity(count);
        let mut tables = Vec::with_capacity(count);
        let (mut free_clusters, mut free_inodes) = (0u64, 0u64);
        for g in 0..sb.groups {
            let desc = Desc::load(vol, &txn, g)?;
            let counts = desc.counts()?;
            if u64::from(counts.free) > group_clusters(sb, g)? {
                return Err(invalid("free blocks of a group", u64::from(counts.free)));
            }
            if counts.free_inodes > sb.inodes_per_group || counts.used_dirs > sb.inodes_per_group {
                return Err(invalid(
                    "inode counts of a group",
                    u64::from(counts.free_inodes),
                ));
            }
            free_clusters = free_clusters.saturating_add(u64::from(counts.free));
            free_inodes = free_inodes.saturating_add(u64::from(counts.free_inodes));
            groups.push(counts);
            tables.push([
                desc.block_bitmap()?,
                desc.inode_bitmap()?,
                desc.inode_table()?,
            ]);
        }
        Ok(Self {
            layout: Layout::new(sb, &tables)?,
            groups,
            free_clusters,
            free_inodes,
            failed: false,
        })
    }

    /// The counts of group `g` as `txn` sees them.
    pub fn counts(&self, txn: &Txn, g: u64) -> Result<Counts> {
        txn.counts
            .get(&g)
            .copied()
            .or_else(|| self.groups.get(usize::try_from(g).ok()?).copied())
            .ok_or_else(|| invalid("group number", g))
    }

    /// Free clusters and free inodes of the whole volume as `txn` sees them.
    pub fn totals(&self, txn: &Txn) -> (u64, u64) {
        let mut clusters = self.free_clusters;
        let mut inodes = self.free_inodes;
        for (&g, new) in &txn.counts {
            let old = usize::try_from(g).ok().and_then(|g| self.groups.get(g));
            if let Some(old) = old {
                clusters = clusters
                    .saturating_sub(u64::from(old.free))
                    .saturating_add(u64::from(new.free));
                inodes = inodes
                    .saturating_sub(u64::from(old.free_inodes))
                    .saturating_add(u64::from(new.free_inodes));
            }
        }
        (clusters, inodes)
    }

    /// Where the data of a new file with inode `number` should start looking.
    pub fn goal_of(&self, vol: &Volume, number: u32) -> Result<u64> {
        let g = number
            .saturating_sub(1)
            .checked_div(vol.sb.inodes_per_group)
            .unwrap_or(0);
        vol.sb.group_first_block(u64::from(g))
    }

    /// The block bitmap of a group as it is, or as it would be if it had been
    /// written, checked against the group's free count.
    pub(super) fn block_bitmap(&self, vol: &Volume, txn: &Txn, desc: &Desc) -> Result<Vec<u8>> {
        let sb = &vol.sb;
        let g = desc.group;
        let clusters = group_clusters(sb, g)?;
        let mut map = if group_csums(vol) && desc.flags()? & BLOCK_UNINIT != 0 {
            let start = group_blocks(sb, g)?.start;
            let ratio = sb.cluster_ratio.max(1);
            let mut map = empty_bitmap(vol, clusters)?;
            let mut bits = bitmap_of(&mut map, clusters)?;
            let mut done = 0u64;
            for r in self.layout.metadata_in(sb, g)? {
                let from = r
                    .start
                    .saturating_sub(start)
                    .checked_div(ratio)
                    .unwrap_or(0);
                let to = r.end.saturating_sub(start).div_ceil(ratio).min(clusters);
                // Two ranges may share a cluster.
                let from = from.max(done);
                if from < to {
                    bits.mark_used(from..to)?;
                    done = to;
                }
            }
            map
        } else {
            let map = txn.read(vol, desc.block_bitmap()?)?.to_vec();
            if sb.metadata_csum() {
                let sum = bitmap_sum(vol, &map, sb.clusters_per_group)?;
                if desc.kept(sum) != desc.block_bitmap_csum()? {
                    return Err(bad_sum("ext block bitmap", g));
                }
            }
            map
        };
        let free = bitmap_of(&mut map, clusters)?.count_clear(0..clusters)?;
        if free != u64::from(self.counts(txn, g)?.free) {
            return Err(invalid("free blocks of a group", free));
        }
        Ok(map)
    }

    /// Stages a block bitmap and the descriptor that goes with it.
    fn put_block_bitmap(
        &self,
        vol: &Volume,
        txn: &mut Txn,
        desc: &mut Desc,
        map: Vec<u8>,
        free: u32,
    ) -> Result<()> {
        if vol.sb.metadata_csum() {
            desc.set_block_bitmap_csum(bitmap_sum(vol, &map, vol.sb.clusters_per_group)?)?;
        }
        if group_csums(vol) {
            desc.set_flags(desc.flags()? & !BLOCK_UNINIT)?;
        }
        let mut counts = self.counts(txn, desc.group)?;
        counts.free = free;
        desc.set_counts(counts)?;
        txn.mark_allocation(desc.block_bitmap()?);
        txn.put(vol, desc.block_bitmap()?, map)?;
        desc.store(vol, txn)?;
        txn.counts.insert(desc.group, counts);
        Ok(())
    }

    /// Takes `want` clusters from group `g` in at most `most` runs, near
    /// `goal`. `None` when one run was asked for and the group has none.
    fn take_clusters(
        &self,
        vol: &Volume,
        txn: &mut Txn,
        g: u64,
        want: u64,
        most: usize,
        goal: u64,
    ) -> Result<Option<Vec<Range<u64>>>> {
        let sb = &vol.sb;
        let mut desc = Desc::load(vol, txn, g)?;
        let mut map = self.block_bitmap(vol, txn, &desc)?;
        let blocks = group_blocks(sb, g)?;
        let ratio = sb.cluster_ratio.max(1);
        let found = {
            let mut bits = bitmap_of(&mut map, group_clusters(sb, g)?)?;
            if blocks.contains(&goal) {
                bits.set_hint(
                    goal.saturating_sub(blocks.start)
                        .checked_div(ratio)
                        .unwrap_or(0),
                );
            }
            match bits.allocate(&Request::new(want).with_max_runs(most)) {
                Ok(found) => found,
                Err(Error::NoSpace { .. }) if most == 1 => return Ok(None),
                Err(e) => return Err(e),
            }
        };
        let mut runs = Vec::with_capacity(found.len());
        for r in found {
            let at = |cluster: u64| {
                blocks
                    .start
                    .saturating_add(cluster.saturating_mul(ratio))
                    .min(blocks.end)
            };
            let run = at(r.start)..at(r.end);
            if self.layout.is_metadata(sb, &run)? {
                return Err(other(
                    "a block bitmap marks the file system's own blocks free",
                ));
            }
            runs.push(run);
        }
        let free = u64::from(self.counts(txn, g)?.free)
            .checked_sub(want)
            .and_then(|f| u32::try_from(f).ok())
            .ok_or_else(|| other("group free count"))?;
        self.put_block_bitmap(vol, txn, &mut desc, map, free)?;
        Ok(Some(runs))
    }

    /// Takes at least `want` blocks (a whole number of clusters), starting the
    /// search at `goal`: one run when any group has one long enough, else
    /// pieces. On an error the transaction must be dropped.
    pub fn alloc_blocks(
        &self,
        vol: &Volume,
        txn: &mut Txn,
        goal: u64,
        want: u64,
        purpose: Purpose,
    ) -> Result<Vec<Range<u64>>> {
        let sb = &vol.sb;
        if want == 0 {
            return Ok(Vec::new());
        }
        let ratio = sb.cluster_ratio.max(1);
        let need = want.div_ceil(ratio);
        let (free, _) = self.totals(txn);
        let kept = match purpose {
            Purpose::Data => sb.reserved_blocks.div_ceil(ratio),
            Purpose::Metadata => 0,
        };
        let usable = free.saturating_sub(kept);
        if need > usable {
            return Err(full(want, usable.saturating_mul(ratio), "volume full"));
        }
        let goal = goal.clamp(sb.first_data_block, sb.blocks.saturating_sub(1));
        let first = group_of(sb, goal)?;
        let order = || (first..sb.groups).chain(0..first);
        if need <= u64::from(sb.clusters_per_group) {
            for g in order() {
                if u64::from(self.counts(txn, g)?.free) >= need
                    && let Some(runs) = self.take_clusters(vol, txn, g, need, 1, goal)?
                {
                    return Ok(runs);
                }
            }
        }
        let mut left = need;
        let mut runs = Vec::new();
        for g in order() {
            let take = u64::from(self.counts(txn, g)?.free).min(left);
            if take == 0 {
                continue;
            }
            let found = self.take_clusters(vol, txn, g, take, usize::MAX, goal)?;
            runs.extend(found.unwrap_or_default());
            left = left.saturating_sub(take);
            if left == 0 {
                return Ok(runs);
            }
        }
        Err(full(want, usable.saturating_mul(ratio), "volume full"))
    }

    /// Frees whole clusters when the transaction is sealed. `metadata` says
    /// the blocks held structures, which a journal has to revoke.
    pub fn free_blocks(
        &self,
        vol: &Volume,
        txn: &mut Txn,
        range: Range<u64>,
        metadata: bool,
    ) -> Result<()> {
        let sb = &vol.sb;
        if range.start >= range.end {
            return Ok(());
        }
        if range.start < sb.first_data_block || range.end > sb.blocks {
            return Err(invalid("freed block range", range.start));
        }
        let ratio = sb.cluster_ratio.max(1);
        let mut pieces = Vec::new();
        let mut at = range.start;
        while at < range.end {
            let g = group_of(sb, at)?;
            let blocks = group_blocks(sb, g)?;
            let piece = at..range.end.min(blocks.end);
            let from = piece.start.saturating_sub(blocks.start);
            let to = piece.end.saturating_sub(blocks.start);
            if from.checked_rem(ratio) != Some(0)
                || (to.checked_rem(ratio) != Some(0) && piece.end != blocks.end)
            {
                return Err(invalid("freed blocks inside a cluster", piece.start));
            }
            if self.layout.is_metadata(sb, &piece)? {
                return Err(invalid("freeing the file system's own blocks", piece.start));
            }
            let overlaps = txn
                .release
                .range(..piece.end)
                .next_back()
                .is_some_and(|(_, &end)| end > piece.start);
            if overlaps {
                return Err(invalid("block freed twice", piece.start));
            }
            let desc = Desc::load(vol, txn, g)?;
            let mut map = self.block_bitmap(vol, txn, &desc)?;
            let bits = from.checked_div(ratio).unwrap_or(0)..to.div_ceil(ratio);
            if !bitmap_of(&mut map, group_clusters(sb, g)?)?.is_set(bits)? {
                return Err(invalid("freeing a free block", piece.start));
            }
            at = piece.end;
            pieces.push(piece);
        }
        for piece in pieces {
            txn.forget(piece.clone(), metadata);
            txn.release.insert(piece.start, piece.end);
        }
        Ok(())
    }

    /// Clears the bits of everything the transaction frees.
    fn seal(&self, vol: &Volume, txn: &mut Txn) -> Result<()> {
        let sb = &vol.sb;
        let ratio = sb.cluster_ratio.max(1);
        let release = std::mem::take(&mut txn.release);
        let mut pieces = release.into_iter().peekable();
        while let Some(&(start, _)) = pieces.peek() {
            let g = group_of(sb, start)?;
            let blocks = group_blocks(sb, g)?;
            let mut desc = Desc::load(vol, txn, g)?;
            let mut map = self.block_bitmap(vol, txn, &desc)?;
            let mut free = u64::from(self.counts(txn, g)?.free);
            {
                let mut bits = bitmap_of(&mut map, group_clusters(sb, g)?)?;
                while let Some((from, to)) = pieces.next_if(|&(s, _)| s < blocks.end) {
                    let from = from.saturating_sub(blocks.start);
                    let to = to.saturating_sub(blocks.start);
                    let run = from.checked_div(ratio).unwrap_or(0)..to.div_ceil(ratio);
                    free = free.saturating_add(run.end.saturating_sub(run.start));
                    bits.mark_free(run)?;
                }
            }
            let free = u32::try_from(free).map_err(|_| overflow("group free count"))?;
            self.put_block_bitmap(vol, txn, &mut desc, map, free)?;
        }
        Ok(())
    }

    /// The inode bitmap of group `g` as `txn` sees it.
    pub(super) fn inode_bitmap_of(&self, vol: &Volume, txn: &Txn, g: u64) -> Result<Vec<u8>> {
        let desc = Desc::load(vol, txn, g)?;
        self.inode_bitmap(vol, txn, &desc)
    }

    /// The inode bitmap of a group, checked like the block bitmap.
    pub(super) fn inode_bitmap(&self, vol: &Volume, txn: &Txn, desc: &Desc) -> Result<Vec<u8>> {
        let sb = &vol.sb;
        let per = u64::from(sb.inodes_per_group);
        let mut map = if group_csums(vol) && desc.flags()? & INODE_UNINIT != 0 {
            empty_bitmap(vol, per)?
        } else {
            let map = txn.read(vol, desc.inode_bitmap()?)?.to_vec();
            if sb.metadata_csum() {
                let sum = bitmap_sum(vol, &map, sb.inodes_per_group)?;
                if desc.kept(sum) != desc.inode_bitmap_csum()? {
                    return Err(bad_sum("ext inode bitmap", desc.group));
                }
            }
            map
        };
        let free = bitmap_of(&mut map, per)?.count_clear(0..per)?;
        if free != u64::from(self.counts(txn, desc.group)?.free_inodes) {
            return Err(invalid("free inodes of a group", free));
        }
        Ok(map)
    }

    fn put_inode_bitmap(
        &self,
        vol: &Volume,
        txn: &mut Txn,
        desc: &mut Desc,
        map: Vec<u8>,
        counts: Counts,
    ) -> Result<()> {
        if vol.sb.metadata_csum() {
            desc.set_inode_bitmap_csum(bitmap_sum(vol, &map, vol.sb.inodes_per_group)?)?;
        }
        if group_csums(vol) {
            desc.set_flags(desc.flags()? & !INODE_UNINIT)?;
        }
        desc.set_counts(counts)?;
        txn.mark_allocation(desc.inode_bitmap()?);
        txn.put(vol, desc.inode_bitmap()?, map)?;
        desc.store(vol, txn)?;
        txn.counts.insert(desc.group, counts);
        Ok(())
    }

    /// Writes the bitmaps a group has been going without.
    pub(super) fn materialise(&self, vol: &Volume, txn: &mut Txn, g: u64) -> Result<()> {
        if !group_csums(vol) {
            return Ok(());
        }
        let mut desc = Desc::load(vol, txn, g)?;
        if desc.flags()? & BLOCK_UNINIT != 0 {
            let map = self.block_bitmap(vol, txn, &desc)?;
            let free = self.counts(txn, g)?.free;
            self.put_block_bitmap(vol, txn, &mut desc, map, free)?;
        }
        if desc.flags()? & INODE_UNINIT != 0 {
            let map = self.inode_bitmap(vol, txn, &desc)?;
            let counts = self.counts(txn, g)?;
            self.put_inode_bitmap(vol, txn, &mut desc, map, counts)?;
        }
        Ok(())
    }

    /// The group a new inode should come from: a folder at the root goes where
    /// folders are few and room is plenty, another folder near its parent
    /// unless that group is crowded with folders, a file with its folder.
    fn preferred(&self, vol: &Volume, txn: &Txn, parent: u32, folder: bool) -> Result<Option<u64>> {
        let sb = &vol.sb;
        let groups = sb.groups.max(1);
        let home = u64::from(
            parent
                .saturating_sub(1)
                .checked_div(sb.inodes_per_group)
                .unwrap_or(0),
        )
        .min(groups.saturating_sub(1));
        let (clusters, inodes) = self.totals(txn);
        let average_clusters = clusters.checked_div(groups).unwrap_or(0);
        let average_inodes = inodes.checked_div(groups).unwrap_or(0);
        let order = || (home..sb.groups).chain(0..home);
        if !folder {
            let flex = 1u64 << u32::from(sb.log_groups_per_flex.min(31));
            let first = home.saturating_sub(home.checked_rem(flex).unwrap_or(0));
            let siblings = first..first.saturating_add(flex).min(sb.groups);
            for g in std::iter::once(home).chain(siblings).chain(order()) {
                let c = self.counts(txn, g)?;
                if c.free_inodes > 0 && c.free > 0 {
                    return Ok(Some(g));
                }
            }
            return Ok(None);
        }
        let roomy = |c: &Counts, share: u64| {
            u64::from(c.free_inodes) >= average_inodes.checked_div(share).unwrap_or(0).max(1)
                && u64::from(c.free) >= average_clusters.checked_div(share).unwrap_or(0)
        };
        if parent == ROOT {
            let mut best: Option<(u32, u64)> = None;
            for g in 0..sb.groups {
                let c = self.counts(txn, g)?;
                if roomy(&c, 1) && best.is_none_or(|(dirs, _)| c.used_dirs < dirs) {
                    best = Some((c.used_dirs, g));
                }
            }
            return Ok(best.map(|(_, g)| g));
        }
        let mut dirs = 0u64;
        for g in 0..sb.groups {
            dirs = dirs.saturating_add(u64::from(self.counts(txn, g)?.used_dirs));
        }
        let most = dirs
            .checked_div(groups)
            .unwrap_or(0)
            .saturating_add(u64::from(sb.inodes_per_group / 16));
        for g in order() {
            let c = self.counts(txn, g)?;
            if u64::from(c.used_dirs) <= most && roomy(&c, 4) {
                return Ok(Some(g));
            }
        }
        Ok(None)
    }

    /// Takes the first free inode of group `g`, if it has one.
    fn take_inode(&self, vol: &Volume, txn: &mut Txn, g: u64, folder: bool) -> Result<Option<u32>> {
        let sb = &vol.sb;
        if self.counts(txn, g)?.free_inodes == 0 {
            return Ok(None);
        }
        let mut desc = Desc::load(vol, txn, g)?;
        let uninit = group_csums(vol) && desc.flags()? & INODE_UNINIT != 0;
        let mut map = self.inode_bitmap(vol, txn, &desc)?;
        let per = u64::from(sb.inodes_per_group);
        // The first inodes belong to the file system.
        let from = if g == 0 {
            u64::from(sb.first_inode.saturating_sub(1))
        } else {
            0
        };
        let index = {
            let mut bits = bitmap_of(&mut map, per)?;
            let Some(index) = bits.find(from.min(per)..per, false)? else {
                return Ok(None);
            };
            bits.mark_used(index..index.saturating_add(1))?;
            index
        };
        let number = g
            .checked_mul(per)
            .and_then(|n| n.checked_add(index))
            .and_then(|n| n.checked_add(1))
            .and_then(|n| u32::try_from(n).ok())
            .filter(|&n| n <= sb.inodes)
            .ok_or_else(|| invalid("inode number", index))?;
        if group_csums(vol) {
            // Nothing has been taken from a group without block bitmap yet, but
            // a group with inodes in use should have both.
            if desc.flags()? & BLOCK_UNINIT != 0 {
                let blocks = self.block_bitmap(vol, txn, &desc)?;
                let free = self.counts(txn, g)?.free;
                self.put_block_bitmap(vol, txn, &mut desc, blocks, free)?;
            }
            let unused = if uninit {
                per
            } else {
                u64::from(desc.unused_inodes()?)
            };
            let used = per
                .checked_sub(unused)
                .ok_or_else(|| invalid("unused inodes of a group", unused))?;
            if index >= used {
                if desc.flags()? & INODE_ZEROED == 0 {
                    self.zero_inodes(vol, txn, &desc, used..index.saturating_add(1))?;
                }
                let left = per.saturating_sub(index).saturating_sub(1);
                desc.set_unused_inodes(u32::try_from(left).map_err(|_| overflow("inodes"))?)?;
            }
        }
        let mut counts = self.counts(txn, g)?;
        counts.free_inodes = counts
            .free_inodes
            .checked_sub(1)
            .ok_or_else(|| other("group free inode count"))?;
        counts.used_dirs = counts.used_dirs.saturating_add(u32::from(folder));
        self.put_inode_bitmap(vol, txn, &mut desc, map, counts)?;
        Ok(Some(number))
    }

    /// Clears table slots that were never initialised.
    fn zero_inodes(
        &self,
        vol: &Volume,
        txn: &mut Txn,
        desc: &Desc,
        slots: Range<u64>,
    ) -> Result<()> {
        let size = u64::from(vol.sb.inode_size);
        let block_len = vol.block_len();
        let table = desc.inode_table()?;
        let mut at = slots.start.saturating_mul(size);
        let end = slots.end.saturating_mul(size);
        while at < end {
            let block = table.saturating_add(at.checked_div(block_len).unwrap_or(0));
            let within = at.checked_rem(block_len).unwrap_or(0);
            let len = block_len.saturating_sub(within).min(end.saturating_sub(at));
            let from = to_usize(within)?;
            txn.edit(vol, block)?
                .get_mut(from..from.saturating_add(to_usize(len)?))
                .ok_or_else(|| other("inode table"))?
                .fill(0);
            at = at.saturating_add(len.max(1));
        }
        Ok(())
    }

    /// Takes an inode for a new entry of the folder `parent`. The caller
    /// writes the inode itself.
    pub fn alloc_inode(
        &self,
        vol: &Volume,
        txn: &mut Txn,
        parent: u32,
        folder: bool,
    ) -> Result<u32> {
        let sb = &vol.sb;
        if let Some(g) = self.preferred(vol, txn, parent, folder)?
            && let Some(number) = self.take_inode(vol, txn, g, folder)?
        {
            txn.touch_inode(number);
            return Ok(number);
        }
        for g in 0..sb.groups {
            if let Some(number) = self.take_inode(vol, txn, g, folder)? {
                txn.touch_inode(number);
                return Ok(number);
            }
        }
        Err(full(1, self.totals(txn).1, "no free inodes"))
    }

    /// Whether the inode bitmap, as `txn` sees it, calls inode `number` used.
    pub fn inode_in_use(&self, vol: &Volume, txn: &Txn, number: u32) -> Result<bool> {
        let sb = &vol.sb;
        if number == 0 || number > sb.inodes {
            return Err(invalid("inode number", u64::from(number)));
        }
        let index = number.saturating_sub(1);
        let per = sb.inodes_per_group.max(1);
        let g = u64::from(index.checked_div(per).unwrap_or(0));
        let slot = to_usize(u64::from(index.checked_rem(per).unwrap_or(0)))?;
        let desc = Desc::load(vol, txn, g)?;
        let map = self.inode_bitmap(vol, txn, &desc)?;
        let byte = map
            .get(slot / 8)
            .copied()
            .ok_or_else(|| other("inode bitmap"))?;
        Ok(byte >> (slot % 8) & 1 == 1)
    }

    /// Frees an inode. The caller marks the inode itself deleted.
    pub fn free_inode(&self, vol: &Volume, txn: &mut Txn, number: u32, folder: bool) -> Result<()> {
        let sb = &vol.sb;
        if number < sb.first_inode || number > sb.inodes {
            return Err(invalid("freed inode number", u64::from(number)));
        }
        let index = number.saturating_sub(1);
        let per = sb.inodes_per_group.max(1);
        let g = u64::from(index.checked_div(per).unwrap_or(0));
        let slot = u64::from(index.checked_rem(per).unwrap_or(0));
        let mut desc = Desc::load(vol, txn, g)?;
        let mut map = self.inode_bitmap(vol, txn, &desc)?;
        bitmap_of(&mut map, u64::from(per))?.mark_free(slot..slot.saturating_add(1))?;
        txn.touch_inode(number);
        let mut counts = self.counts(txn, g)?;
        counts.free_inodes = counts.free_inodes.saturating_add(1);
        if folder {
            counts.used_dirs = counts
                .used_dirs
                .checked_sub(1)
                .ok_or_else(|| other("group folder count"))?;
        }
        self.put_inode_bitmap(vol, txn, &mut desc, map, counts)
    }

    /// Stages the superblock with the free counts `txn` arrives at.
    fn put_totals(&self, vol: &Volume, txn: &mut Txn) -> Result<()> {
        let sb = &vol.sb;
        let (clusters, inodes) = self.totals(txn);
        let blocks = clusters.saturating_mul(sb.cluster_ratio.max(1));
        let inodes = u32::try_from(inodes).map_err(|_| overflow("free inodes"))?;
        let at = to_usize(SB_OFFSET.checked_rem(vol.block_len()).unwrap_or(0))?;
        let block = sb.superblock_block();
        txn.mark_allocation(block);
        let raw = txn
            .edit(vol, block)?
            .get_mut(at..at.saturating_add(SB_LEN))
            .ok_or_else(|| other("superblock"))?;
        let mut set = |at: usize, value: u32| -> Result<()> {
            raw.get_mut(at..at.saturating_add(4))
                .ok_or_else(|| other("superblock"))?
                .copy_from_slice(&value.to_le_bytes());
            Ok(())
        };
        let [a, b, c, d, e, f, g, h] = blocks.to_le_bytes();
        set(0x0C, u32::from_le_bytes([a, b, c, d]))?;
        if sb.has_incompat(incompat::BIT64) {
            set(0x158, u32::from_le_bytes([e, f, g, h]))?;
        }
        set(0x10, inodes)?;
        if sb.metadata_csum() {
            let sum = crc32c(!0, crate::bytes::slice(raw, 0, 0x3FC)?);
            raw.get_mut(0x3FC..0x400)
                .ok_or_else(|| other("superblock"))?
                .copy_from_slice(&sum.to_le_bytes());
        }
        Ok(())
    }

    /// Turns what `txn` freed into bitmap changes and stages the superblock
    /// with the new totals: `txn` is then everything that is to be written.
    /// `None` when there is nothing to write. Nothing of the allocator
    /// changes until [`Allocator::applied`].
    pub(super) fn prepare(&self, vol: &Volume, txn: &mut Txn) -> Result<Option<Sealed>> {
        if self.failed {
            return Err(Error::Unsupported(
                "writing after a failed write: open the volume again".into(),
            ));
        }
        self.seal(vol, txn)?;
        if txn.counts.is_empty() && txn.is_empty() {
            return Ok(None);
        }
        if !txn.counts.is_empty() {
            self.put_totals(vol, txn)?;
        }
        let (clusters, inodes) = self.totals(txn);
        let changed = std::mem::take(&mut txn.counts);
        Ok(Some(Sealed {
            gives_back: clusters > self.free_clusters || inodes > self.free_inodes,
            clusters,
            inodes,
            changed,
        }))
    }

    /// Takes over the counts of a transaction that is now on the volume.
    pub(super) fn applied(&mut self, sealed: Sealed) {
        for (g, counts) in sealed.changed {
            if let Some(slot) = usize::try_from(g).ok().and_then(|g| self.groups.get_mut(g)) {
                *slot = counts;
            }
        }
        (self.free_clusters, self.free_inodes) = (sealed.clusters, sealed.inodes);
    }

    /// A write failed part way: no more writes through this allocator.
    pub(super) fn fail(&mut self) {
        self.failed = true;
    }

    /// Writes everything `txn` changed, straight home (no journal).
    pub fn commit(&mut self, vol: &Volume, target: &dyn BlockTarget, mut txn: Txn) -> Result<()> {
        let Some(sealed) = self.prepare(vol, &mut txn)? else {
            return Ok(());
        };
        if let Err(e) = txn.write_home(vol, target) {
            self.failed = true;
            return Err(e);
        }
        self.applied(sealed);
        Ok(())
    }
}
