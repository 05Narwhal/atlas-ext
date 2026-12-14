// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A file's extent tree, loaded whole into a run list, edited there, and
//! stored again: the shallowest tree that holds the runs, packed into the
//! node blocks the file already had, with blocks taken or given back only
//! when the count changes. One `ExtentMap` serves one operation, so a long
//! write loads and stores once.
//!
//! With `bigalloc` a logical cluster is one physical cluster, and a block sits
//! at the same place inside both. A cluster is taken when the first of its
//! blocks is mapped and given back when the last one is unmapped.

use std::collections::BTreeSet;
use std::ops::Range;

use atlas_fs_core::error::{CorruptKind, Location, Result};

use super::Ctx;
use super::alloc::Purpose;
use super::inode::WInode;
use crate::bytes::{bad_sum, corrupt, invalid, le16, le32, limit, other, slice, to_usize, wide};
use crate::crc::crc32c;

const MAGIC: u16 = 0xF30A;
/// File block numbers are 32 bits.
pub(crate) const END: u64 = 1 << 32;
/// Longest run an extent holds, written and unwritten.
const WRITTEN_MAX: u64 = 32768;
const UNWRITTEN_MAX: u64 = 32767;
/// Entries and nodes one tree may hold before it is refused.
const MAX_RUNS: usize = 1 << 22;
const MAX_DEPTH: u16 = 5;
/// Entries the inode itself holds.
const ROOT_ENTRIES: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Ext {
    pub lblk: u64,
    pub len: u64,
    pub pblk: u64,
    pub unwritten: bool,
}

impl Ext {
    pub fn end(&self) -> u64 {
        self.lblk.saturating_add(self.len)
    }

    fn end_on_disk(&self) -> u64 {
        self.pblk.saturating_add(self.len)
    }

    fn longest(&self) -> u64 {
        if self.unwritten {
            UNWRITTEN_MAX
        } else {
            WRITTEN_MAX
        }
    }
}

pub(crate) struct ExtentMap {
    pub list: Vec<Ext>,
    /// The tree's blocks below the root, in no particular order.
    nodes: Vec<u64>,
    /// Clusters taken (positive) or given back (negative) since loading.
    pub delta: i64,
    dirty: bool,
}

fn node_room(vol: &crate::Volume) -> usize {
    to_usize(vol.block_len().saturating_sub(12) / 12).unwrap_or(0)
}

/// The entries of one node, checked: `(depth, entries)`.
fn parse_node(ctx: &Ctx<'_>, node: &[u8], seed: u32, root: bool) -> Result<(u16, Vec<[u8; 12]>)> {
    let magic = le16(node, 0)?;
    let entries = usize::from(le16(node, 2)?);
    let max = usize::from(le16(node, 4)?);
    let depth = le16(node, 6)?;
    if magic != MAGIC {
        return Err(corrupt(
            "ext extent node",
            Location::Object(0),
            CorruptKind::BadSignature {
                expected: u64::from(MAGIC),
                found: u64::from(magic),
            },
        ));
    }
    let room = node.len().saturating_sub(12) / 12;
    if entries > max || max > room || depth > MAX_DEPTH || (root && max > ROOT_ENTRIES) {
        return Err(invalid("eh_entries", entries as u64));
    }
    if !root && ctx.vol.sb.metadata_csum() {
        let tail = 12usize.saturating_add(max.saturating_mul(12));
        if crc32c(seed, slice(node, 0, tail)?) != le32(node, tail)? {
            return Err(bad_sum("ext extent node", 0));
        }
    }
    let mut out = Vec::with_capacity(entries);
    for i in 0..entries {
        let at = 12usize.saturating_add(i.saturating_mul(12));
        out.push(crate::bytes::take::<12>(node, at)?);
    }
    Ok((depth, out))
}

impl ExtentMap {
    /// An empty map, for an inode that holds no blocks yet.
    pub fn empty() -> Self {
        Self {
            list: Vec::new(),
            nodes: Vec::new(),
            delta: 0,
            dirty: true,
        }
    }

    /// The map is about to belong to another inode: its nodes are written again
    /// (their checksums name the owner) and nothing was taken or given back.
    pub fn rehome(&mut self) {
        self.dirty = true;
        self.delta = 0;
    }

    pub fn load(ctx: &Ctx<'_>, ino: &WInode) -> Result<Self> {
        let vol = ctx.vol;
        let (depth, root) = parse_node(ctx, ino.block(), ino.seed(), true)?;
        let mut list: Vec<Ext> = Vec::new();
        let mut nodes = Vec::new();
        // Nodes still to read, with the depth each must have; the next one to
        // read is at the end.
        let mut todo: Vec<(u64, u16)> = Vec::new();
        let mut take =
            |entries: &[[u8; 12]], depth: u16, todo: &mut Vec<(u64, u16)>| -> Result<()> {
                if depth == 0 {
                    for e in entries {
                        let raw = u64::from(le16(e, 4)?);
                        let unwritten = raw > WRITTEN_MAX;
                        let len = if unwritten {
                            raw.saturating_sub(WRITTEN_MAX)
                        } else {
                            raw
                        };
                        let ext = Ext {
                            lblk: u64::from(le32(e, 0)?),
                            len,
                            pblk: wide(le32(e, 8)?, u32::from(le16(e, 6)?)),
                            unwritten,
                        };
                        let after = list.last().map_or(0, Ext::end);
                        let ok = len > 0
                            && ext.lblk >= after
                            && ext.end() <= END
                            && ext.pblk >= vol.sb.first_data_block
                            && ext
                                .pblk
                                .checked_add(len)
                                .is_some_and(|e| e <= vol.sb.blocks);
                        if !ok || ctx.on_structures(ext.pblk..ext.end_on_disk())? {
                            return Err(invalid("extent", ext.lblk));
                        }
                        list.push(ext);
                        if list.len() > MAX_RUNS {
                            return Err(limit("extents of a file", MAX_RUNS as u64));
                        }
                    }
                } else {
                    for e in entries.iter().rev() {
                        let child = wide(le32(e, 4)?, u32::from(le16(e, 8)?));
                        todo.push((child, depth.saturating_sub(1)));
                    }
                }
                Ok(())
            };
        take(&root, depth, &mut todo)?;
        while let Some((block, want)) = todo.pop() {
            if block < vol.sb.first_data_block
                || block >= vol.sb.blocks
                || nodes.contains(&block)
                || ctx.on_structures(block..block.saturating_add(1))?
            {
                return Err(invalid("extent node address", block));
            }
            if nodes.len() >= MAX_RUNS {
                return Err(limit("extent nodes of a file", MAX_RUNS as u64));
            }
            nodes.push(block);
            let data = ctx.txn.read(vol, block)?;
            let (found, entries) = parse_node(ctx, &data, ino.seed(), false)?;
            if found != want || (want > 0 && entries.is_empty()) {
                return Err(invalid("eh_depth", u64::from(found)));
            }
            take(&entries, want, &mut todo)?;
        }
        Ok(Self {
            list,
            nodes,
            delta: 0,
            dirty: false,
        })
    }

    fn ratio(ctx: &Ctx<'_>) -> u64 {
        ctx.vol.sb.cluster_ratio.max(1)
    }

    /// The physical cluster holding blocks of logical cluster `lc`, if any
    /// of its blocks is mapped.
    fn cluster_of(&self, ratio: u64, lc: u64) -> Option<u64> {
        let first = lc.saturating_mul(ratio);
        let i = self.list.partition_point(|e| e.end() <= first);
        let e = self.list.get(i)?;
        if e.lblk >= first.saturating_add(ratio) {
            return None;
        }
        let at = e.lblk.max(first);
        e.pblk
            .saturating_add(at.saturating_sub(e.lblk))
            .checked_div(ratio)
    }

    fn put(&mut self, e: Ext) {
        let i = self.list.partition_point(|x| x.end() <= e.lblk);
        let joins = |a: &Ext, b: &Ext| {
            a.end() == b.lblk
                && a.pblk.saturating_add(a.len) == b.pblk
                && a.unwritten == b.unwritten
                && a.len.saturating_add(b.len) <= a.longest()
        };
        let mut at = i;
        let mut e = e;
        if let Some(prev) = i.checked_sub(1).and_then(|p| self.list.get_mut(p))
            && joins(prev, &e)
        {
            prev.len = prev.len.saturating_add(e.len);
            e = *prev;
            at = i.saturating_sub(1);
        } else {
            self.list.insert(i, e);
        }
        if let Some(next) = self.list.get(at.saturating_add(1)).copied()
            && joins(&e, &next)
            && let Some(cur) = self.list.get_mut(at)
        {
            cur.len = cur.len.saturating_add(next.len);
            self.list.remove(at.saturating_add(1));
        }
        self.dirty = true;
    }

    /// The mapped stretches of `[from, to)`, clipped to it.
    pub fn runs(&self, from: u64, to: u64) -> Vec<Ext> {
        let i = self.list.partition_point(|e| e.end() <= from);
        let mut out = Vec::new();
        for e in self.list.iter().skip(i) {
            if e.lblk >= to {
                break;
            }
            let a = e.lblk.max(from);
            let b = e.end().min(to);
            out.push(Ext {
                lblk: a,
                len: b.saturating_sub(a),
                pblk: e.pblk.saturating_add(a.saturating_sub(e.lblk)),
                unwritten: e.unwritten,
            });
        }
        out
    }

    /// Maps every unmapped block of `[from, from + count)`. Returns the
    /// stretches that are new: they hold whatever the disk held.
    pub fn map_range(
        &mut self,
        ctx: &mut Ctx<'_>,
        from: u64,
        count: u64,
        mut goal: u64,
    ) -> Result<Vec<Ext>> {
        let r = Self::ratio(ctx);
        let end = from
            .checked_add(count)
            .filter(|&e| e <= END)
            .ok_or_else(|| invalid("file block number", from))?;
        let mut fresh = Vec::new();
        let mut cur = from;
        while cur < end {
            let i = self.list.partition_point(|e| e.end() <= cur);
            if let Some(e) = self.list.get(i)
                && e.lblk <= cur
            {
                cur = e.end().min(end);
                continue;
            }
            let gap_end = end.min(self.list.get(i).map_or(END, |e| e.lblk));
            while cur < gap_end {
                let lc = cur.checked_div(r).unwrap_or(0);
                let cluster_end = lc.saturating_add(1).saturating_mul(r).min(gap_end);
                if let Some(pcl) = self.cluster_of(r, lc) {
                    let e = Ext {
                        lblk: cur,
                        len: cluster_end.saturating_sub(cur),
                        pblk: pcl
                            .saturating_mul(r)
                            .saturating_add(cur.checked_rem(r).unwrap_or(0)),
                        unwritten: false,
                    };
                    self.put(e);
                    fresh.push(e);
                    cur = cluster_end;
                    continue;
                }
                // Whole unmapped clusters up to the gap's end, or up to the
                // cluster the next extent starts in.
                let mut stop = gap_end;
                if stop.checked_rem(r) != Some(0)
                    && self
                        .cluster_of(r, stop.checked_div(r).unwrap_or(0))
                        .is_some()
                {
                    stop = stop.checked_div(r).unwrap_or(0).saturating_mul(r);
                }
                let clusters = stop.div_ceil(r).saturating_sub(lc);
                let want = clusters.saturating_mul(r);
                let ranges = ctx
                    .alloc
                    .alloc_blocks(ctx.vol, ctx.txn, goal, want, Purpose::Data)?;
                self.delta = self
                    .delta
                    .saturating_add(i64::try_from(clusters).unwrap_or(0));
                let mut at = cur;
                for rg in ranges {
                    let lstart = at.checked_div(r).unwrap_or(0).saturating_mul(r);
                    let take_end = stop.min(lstart.saturating_add(rg.end.saturating_sub(rg.start)));
                    let e = Ext {
                        lblk: at,
                        len: take_end.saturating_sub(at),
                        pblk: rg.start.saturating_add(at.saturating_sub(lstart)),
                        unwritten: false,
                    };
                    if e.len == 0 {
                        return Err(other("extent allocation"));
                    }
                    self.put(e);
                    fresh.push(e);
                    at = take_end;
                    goal = rg.end;
                }
                if at != stop {
                    return Err(other("extent allocation fell short"));
                }
                cur = stop;
            }
        }
        Ok(fresh)
    }

    /// Makes the blocks of `[from, to)` that are written-as-zero real data, so
    /// that what is written to them reads back.
    pub fn convert_written(&mut self, from: u64, to: u64) {
        let mut out = Vec::with_capacity(self.list.len());
        for e in self.list.drain(..) {
            if !e.unwritten || e.end() <= from || e.lblk >= to {
                out.push(e);
                continue;
            }
            let (a, b) = (e.lblk.max(from), e.end().min(to));
            let piece = |lo: u64, hi: u64, unwritten: bool| Ext {
                lblk: lo,
                len: hi.saturating_sub(lo),
                pblk: e.pblk.saturating_add(lo.saturating_sub(e.lblk)),
                unwritten,
            };
            if a > e.lblk {
                out.push(piece(e.lblk, a, true));
            }
            out.push(piece(a, b, false));
            if b < e.end() {
                out.push(piece(b, e.end(), true));
            }
        }
        self.list = out;
        self.dirty = true;
    }

    /// Unmaps `[from, to)` and gives back the clusters nothing maps any more.
    pub fn unmap_range(
        &mut self,
        ctx: &mut Ctx<'_>,
        from: u64,
        to: u64,
        metadata: bool,
    ) -> Result<()> {
        let to = to.min(END);
        if from >= to {
            return Ok(());
        }
        let r = Self::ratio(ctx);
        let mut kept = Vec::with_capacity(self.list.len());
        let mut gone: Vec<Ext> = Vec::new();
        for e in std::mem::take(&mut self.list) {
            if e.end() <= from || e.lblk >= to {
                kept.push(e);
                continue;
            }
            let (a, b) = (e.lblk.max(from), e.end().min(to));
            if a > e.lblk {
                kept.push(Ext {
                    len: a.saturating_sub(e.lblk),
                    ..e
                });
            }
            let removed = Ext {
                lblk: a,
                len: b.saturating_sub(a),
                pblk: e.pblk.saturating_add(a.saturating_sub(e.lblk)),
                unwritten: e.unwritten,
            };
            gone.push(removed);
            if b < e.end() {
                kept.push(Ext {
                    lblk: b,
                    len: e.end().saturating_sub(b),
                    pblk: e.pblk.saturating_add(b.saturating_sub(e.lblk)),
                    unwritten: e.unwritten,
                });
            }
        }
        self.list = kept;
        self.dirty = true;
        // Physical clusters nothing maps any more.
        let mut free: BTreeSet<u64> = BTreeSet::new();
        for g in &gone {
            let first = g.lblk.checked_div(r).unwrap_or(0);
            let last = g.end().saturating_sub(1).checked_div(r).unwrap_or(0);
            for lc in first..=last {
                if self.cluster_of(r, lc).is_none() {
                    let at = g.lblk.max(lc.saturating_mul(r));
                    let p = g.pblk.saturating_add(at.saturating_sub(g.lblk));
                    free.insert(p.checked_div(r).unwrap_or(0));
                }
            }
        }
        self.delta = self
            .delta
            .saturating_sub(i64::try_from(free.len()).unwrap_or(0));
        give_back(ctx, &free, r, metadata)
    }

    /// Writes the tree: the root into `ino`, the nodes into the transaction.
    pub fn store(&mut self, ctx: &mut Ctx<'_>, ino: &mut WInode, goal: u64) -> Result<()> {
        if !self.dirty {
            return Ok(());
        }
        let vol = ctx.vol;
        let max = node_room(vol);
        let r = Self::ratio(ctx);
        if max < 2 {
            return Err(other("block size"));
        }
        // How many nodes each level needs, leaves first.
        let mut sizes: Vec<usize> = Vec::new();
        let mut count = self.list.len();
        while count > ROOT_ENTRIES {
            let n = count.div_ceil(max);
            sizes.push(n);
            count = n;
        }
        let needed: usize = sizes.iter().sum();
        let mut pool = std::mem::take(&mut self.nodes);
        pool.sort_unstable();
        let mut fresh: BTreeSet<u64> = BTreeSet::new();
        let mut gained = pool.len();
        while pool.len() < needed {
            let got = ctx
                .alloc
                .alloc_blocks(vol, ctx.txn, goal, r, Purpose::Metadata)?;
            let block = got
                .first()
                .map(|g| g.start)
                .ok_or_else(|| other("node allocation"))?;
            pool.push(block);
            fresh.insert(block);
            self.delta = self.delta.saturating_add(1);
            gained = gained.saturating_add(1);
        }
        let _ = gained;
        let surplus = pool.split_off(needed);
        // A cluster that still holds a node the tree keeps stays taken.
        let kept: BTreeSet<u64> = pool.iter().map(|b| b.checked_div(r).unwrap_or(0)).collect();
        let clusters: BTreeSet<u64> = surplus
            .iter()
            .map(|b| b.checked_div(r).unwrap_or(0))
            .filter(|c| !kept.contains(c))
            .collect();
        self.delta = self
            .delta
            .saturating_sub(i64::try_from(clusters.len()).unwrap_or(0));
        give_back(ctx, &clusters, r, true)?;
        self.nodes = pool.clone();

        let csum = vol.sb.metadata_csum();
        let block_len = to_usize(vol.block_len())?;
        let mut blocks = pool.into_iter();
        // The entries of the level being built: key, bytes of the entry.
        let mut level: Vec<(u64, [u8; 12])> =
            self.list.iter().map(|e| (e.lblk, leaf_entry(e))).collect();
        for (depth, n) in sizes.iter().enumerate() {
            let mut upper = Vec::with_capacity(*n);
            for chunk in level.chunks(max) {
                let block = blocks.next().ok_or_else(|| other("node blocks"))?;
                let bytes = node_bytes(
                    block_len,
                    max,
                    u16::try_from(depth).map_err(|_| other("depth"))?,
                    chunk.iter().map(|c| c.1),
                    csum.then_some(ino.seed()),
                )?;
                let same = !fresh.contains(&block) && *ctx.txn.read(vol, block)? == *bytes;
                if !same {
                    ctx.txn.put(vol, block, bytes)?;
                }
                let key = chunk.first().map_or(0, |c| c.0);
                upper.push((key, index_entry(key, block)));
            }
            level = upper;
        }
        let depth = u16::try_from(sizes.len()).map_err(|_| other("depth"))?;
        let root = node_bytes(60, ROOT_ENTRIES, depth, level.iter().map(|c| c.1), None)?;
        ino.block_mut()?.copy_from_slice(&root);
        self.dirty = false;
        Ok(())
    }
}

fn leaf_entry(e: &Ext) -> [u8; 12] {
    let mut out = [0u8; 12];
    let len = if e.unwritten {
        e.len.saturating_add(WRITTEN_MAX)
    } else {
        e.len
    };
    let lblk = u32::try_from(e.lblk).unwrap_or(0).to_le_bytes();
    let [a, b, c, d, f, g, ..] = e.pblk.to_le_bytes();
    let len = u16::try_from(len).unwrap_or(0).to_le_bytes();
    out[0..4].copy_from_slice(&lblk);
    out[4..6].copy_from_slice(&len);
    out[6..8].copy_from_slice(&[f, g]);
    out[8..12].copy_from_slice(&[a, b, c, d]);
    out
}

fn index_entry(key: u64, block: u64) -> [u8; 12] {
    let mut out = [0u8; 12];
    let [a, b, c, d, f, g, ..] = block.to_le_bytes();
    out[0..4].copy_from_slice(&u32::try_from(key).unwrap_or(0).to_le_bytes());
    out[4..8].copy_from_slice(&[a, b, c, d]);
    out[8..10].copy_from_slice(&[f, g]);
    out
}

/// A node of `len` bytes holding `entries`. `csum` is the seed for the
/// checksum of a block that has one.
fn node_bytes(
    len: usize,
    max: usize,
    depth: u16,
    entries: impl Iterator<Item = [u8; 12]>,
    csum: Option<u32>,
) -> Result<Vec<u8>> {
    let mut out = vec![0u8; len];
    let mut n = 0usize;
    for e in entries {
        let at = 12usize.saturating_add(n.saturating_mul(12));
        out.get_mut(at..at.saturating_add(12))
            .ok_or_else(|| other("extent node"))?
            .copy_from_slice(&e);
        n = n.saturating_add(1);
    }
    if n > max {
        return Err(other("extent node entries"));
    }
    out.get_mut(0..2)
        .ok_or_else(|| other("extent node"))?
        .copy_from_slice(&MAGIC.to_le_bytes());
    let head = [
        u16::try_from(n).unwrap_or(0),
        u16::try_from(max).unwrap_or(0),
        depth,
    ];
    for (i, v) in head.iter().enumerate() {
        let at = 2usize.saturating_add(i.saturating_mul(2));
        out.get_mut(at..at.saturating_add(2))
            .ok_or_else(|| other("extent node"))?
            .copy_from_slice(&v.to_le_bytes());
    }
    if let Some(seed) = csum {
        let tail = 12usize.saturating_add(max.saturating_mul(12));
        let sum = crc32c(seed, slice(&out, 0, tail)?);
        out.get_mut(tail..tail.saturating_add(4))
            .ok_or_else(|| other("extent node"))?
            .copy_from_slice(&sum.to_le_bytes());
    }
    Ok(out)
}

/// Gives back whole physical clusters, joining neighbours into one call.
pub(super) fn give_back(
    ctx: &mut Ctx<'_>,
    clusters: &BTreeSet<u64>,
    ratio: u64,
    metadata: bool,
) -> Result<()> {
    let mut run: Option<Range<u64>> = None;
    for &c in clusters {
        let start = c.saturating_mul(ratio);
        let end = start.saturating_add(ratio).min(ctx.vol.sb.blocks);
        run = match run {
            Some(rg) if rg.end == start => Some(rg.start..end),
            Some(rg) => {
                ctx.alloc.free_blocks(ctx.vol, ctx.txn, rg, metadata)?;
                Some(start..end)
            }
            None => Some(start..end),
        };
    }
    if let Some(rg) = run {
        ctx.alloc.free_blocks(ctx.vol, ctx.txn, rg, metadata)?;
    }
    Ok(())
}
