// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The block maps of ext2 and ext3 files: twelve direct pointers and three
//! levels of indirect blocks, edited one pointer at a time through the
//! transaction. An indirect block is taken when the first pointer below it is
//! set and given back when the last one is cleared.

use atlas_fs_core::error::Result;

use super::Ctx;
use super::alloc::Purpose;
use super::extent::{END, Ext};
use super::inode::WInode;
use crate::bytes::{invalid, le32, other, to_usize};

/// Blocks a pointer holds below 2^32.
const MAX_POINTER: u64 = 1 << 32;

pub(crate) struct PointerMap {
    /// Blocks taken (positive) or given back (negative) since the start,
    /// indirect blocks included.
    pub delta: i64,
}

enum Place {
    Inode(usize),
    Block(u64, usize),
}

/// Which `i_block` entry a file block is under, and the entry numbers inside
/// the indirect blocks below it.
fn path(per: u64, lblk: u64) -> Result<(usize, Vec<usize>)> {
    let small = |v: u64| to_usize(v);
    if lblk < 12 {
        return Ok((small(lblk)?, Vec::new()));
    }
    let mut rest = lblk.saturating_sub(12);
    if rest < per {
        return Ok((12, vec![small(rest)?]));
    }
    rest = rest.saturating_sub(per);
    let sq = per.saturating_mul(per);
    if rest < sq {
        return Ok((
            13,
            vec![
                small(rest.checked_div(per).unwrap_or(0))?,
                small(rest.checked_rem(per).unwrap_or(0))?,
            ],
        ));
    }
    rest = rest.saturating_sub(sq);
    if rest < sq.saturating_mul(per) {
        let mid = rest.checked_div(per).unwrap_or(0);
        return Ok((
            14,
            vec![
                small(mid.checked_div(per).unwrap_or(0))?,
                small(mid.checked_rem(per).unwrap_or(0))?,
                small(rest.checked_rem(per).unwrap_or(0))?,
            ],
        ));
    }
    Err(invalid("file block number", lblk))
}

fn checked(ctx: &Ctx<'_>, ptr: u32) -> Result<u32> {
    let p = u64::from(ptr);
    if ptr != 0
        && (p < ctx.vol.sb.first_data_block
            || p >= ctx.vol.sb.blocks
            || ctx.on_structures(p..p.saturating_add(1))?)
    {
        return Err(invalid("block map pointer", p));
    }
    Ok(ptr)
}

impl PointerMap {
    pub fn new() -> Self {
        Self { delta: 0 }
    }

    fn per(ctx: &Ctx<'_>) -> u64 {
        u64::from(ctx.vol.sb.block_size / 4)
    }

    /// The disk block of file block `lblk`, or 0.
    pub fn get(ctx: &Ctx<'_>, ino: &WInode, lblk: u64) -> Result<u64> {
        let (slot, idxs) = path(Self::per(ctx), lblk)?;
        let mut ptr = checked(ctx, le32(ino.block(), slot.saturating_mul(4))?)?;
        for idx in idxs {
            if ptr == 0 {
                return Ok(0);
            }
            ptr = ctx
                .txn
                .view(ctx.vol, u64::from(ptr), |b| le32(b, idx.saturating_mul(4)))?;
            checked(ctx, ptr)?;
        }
        Ok(u64::from(ptr))
    }

    fn write(ctx: &mut Ctx<'_>, ino: &mut WInode, place: &Place, value: u32) -> Result<()> {
        let bytes = value.to_le_bytes();
        let dst = match *place {
            Place::Inode(at) => ino.block_mut()?.get_mut(at..at.saturating_add(4)),
            Place::Block(b, at) => ctx.txn.edit(ctx.vol, b)?.get_mut(at..at.saturating_add(4)),
        };
        dst.ok_or_else(|| other("block map"))?
            .copy_from_slice(&bytes);
        Ok(())
    }

    /// Points file block `lblk` at `pblk`, taking indirect blocks as needed.
    fn set(
        &mut self,
        ctx: &mut Ctx<'_>,
        ino: &mut WInode,
        lblk: u64,
        pblk: u32,
        goal: u64,
    ) -> Result<()> {
        let (slot, idxs) = path(Self::per(ctx), lblk)?;
        let mut place = Place::Inode(slot.saturating_mul(4));
        let mut ptr = checked(ctx, le32(ino.block(), slot.saturating_mul(4))?)?;
        for idx in idxs {
            if ptr == 0 {
                let got = ctx
                    .alloc
                    .alloc_blocks(ctx.vol, ctx.txn, goal, 1, Purpose::Metadata)?;
                let b = got
                    .first()
                    .map(|g| g.start)
                    .ok_or_else(|| other("block map"))?;
                let b32 = u32::try_from(b).map_err(|_| invalid("block map pointer", b))?;
                ctx.txn
                    .put(ctx.vol, b, vec![0u8; to_usize(ctx.vol.block_len())?])?;
                Self::write(ctx, ino, &place, b32)?;
                self.delta = self.delta.saturating_add(1);
                ptr = b32;
            }
            let at = idx.saturating_mul(4);
            place = Place::Block(u64::from(ptr), at);
            ptr = ctx.txn.view(ctx.vol, u64::from(ptr), |b| le32(b, at))?;
            checked(ctx, ptr)?;
        }
        Self::write(ctx, ino, &place, pblk)
    }

    /// Maps every unmapped block of `[from, from + count)`; returns the new
    /// stretches.
    pub fn map_range(
        &mut self,
        ctx: &mut Ctx<'_>,
        ino: &mut WInode,
        from: u64,
        count: u64,
        mut goal: u64,
    ) -> Result<Vec<Ext>> {
        let end = from
            .checked_add(count)
            .filter(|&e| e <= END)
            .ok_or_else(|| invalid("file block number", from))?;
        let mut fresh: Vec<Ext> = Vec::new();
        let mut cur = from;
        while cur < end {
            if Self::get(ctx, ino, cur)? != 0 {
                cur = cur.saturating_add(1);
                continue;
            }
            let mut stop = cur.saturating_add(1);
            while stop < end && Self::get(ctx, ino, stop)? == 0 {
                stop = stop.saturating_add(1);
            }
            let ranges = ctx.alloc.alloc_blocks(
                ctx.vol,
                ctx.txn,
                goal,
                stop.saturating_sub(cur),
                Purpose::Data,
            )?;
            for rg in ranges {
                if rg.end > MAX_POINTER {
                    return Err(crate::bytes::limit(
                        "a block map's block number",
                        MAX_POINTER,
                    ));
                }
                for p in rg.clone() {
                    let p32 = u32::try_from(p).map_err(|_| invalid("block map pointer", p))?;
                    self.set(ctx, ino, cur, p32, goal)?;
                    self.delta = self.delta.saturating_add(1);
                    match fresh.last_mut() {
                        Some(l) if l.end() == cur && l.pblk.saturating_add(l.len) == p => {
                            l.len = l.len.saturating_add(1);
                        }
                        _ => fresh.push(Ext {
                            lblk: cur,
                            len: 1,
                            pblk: p,
                            unwritten: false,
                        }),
                    }
                    cur = cur.saturating_add(1);
                }
                goal = rg.end;
            }
            if cur != stop {
                return Err(other("block map allocation fell short"));
            }
        }
        Ok(fresh)
    }

    /// The mapped stretches of `[from, to)`.
    pub fn runs(ctx: &Ctx<'_>, ino: &WInode, from: u64, to: u64) -> Result<Vec<Ext>> {
        let mut out: Vec<Ext> = Vec::new();
        for lblk in from..to.min(END) {
            let p = Self::get(ctx, ino, lblk)?;
            if p == 0 {
                continue;
            }
            match out.last_mut() {
                Some(l) if l.end() == lblk && l.pblk.saturating_add(l.len) == p => {
                    l.len = l.len.saturating_add(1);
                }
                _ => out.push(Ext {
                    lblk,
                    len: 1,
                    pblk: p,
                    unwritten: false,
                }),
            }
        }
        Ok(out)
    }

    /// Clears the pointers of `[from, to)` and gives their blocks back,
    /// indirect blocks that end up empty included.
    pub fn unmap_range(
        &mut self,
        ctx: &mut Ctx<'_>,
        ino: &mut WInode,
        from: u64,
        to: u64,
    ) -> Result<()> {
        let to = to.min(END);
        if from >= to {
            return Ok(());
        }
        let folder = ino.mode() & 0xF000 == 0x4000;
        let per = Self::per(ctx);
        let mut data: Vec<u64> = Vec::new();
        let mut meta: Vec<u64> = Vec::new();
        let mut base = 12u64;
        let mut span = per;
        for slot in 0usize..15 {
            let (level, start, width) = if slot < 12 {
                (0u32, slot as u64, 1u64)
            } else {
                let s = base;
                let w = span;
                base = base.saturating_add(w);
                span = span.saturating_mul(per);
                (u32::try_from(slot.saturating_sub(11)).unwrap_or(1), s, w)
            };
            let at = slot.saturating_mul(4);
            let ptr = checked(ctx, le32(ino.block(), at)?)?;
            let new = free_entry(
                ctx,
                ptr,
                level,
                start,
                width,
                per,
                (from, to),
                &mut data,
                &mut meta,
            )?;
            if new != ptr {
                Self::write(ctx, ino, &Place::Inode(at), new)?;
            }
        }
        data.sort_unstable();
        self.delta = self
            .delta
            .saturating_sub(i64::try_from(data.len().saturating_add(meta.len())).unwrap_or(0));
        let mut i = 0usize;
        while let Some(&first) = data.get(i) {
            let mut end = first.saturating_add(1);
            i = i.saturating_add(1);
            while data.get(i) == Some(&end) {
                end = end.saturating_add(1);
                i = i.saturating_add(1);
            }
            ctx.alloc
                .free_blocks(ctx.vol, ctx.txn, first..end, folder)?;
        }
        for b in meta {
            ctx.alloc
                .free_blocks(ctx.vol, ctx.txn, b..b.saturating_add(1), true)?;
        }
        Ok(())
    }
}

/// Clears what lies in `range` below one pointer that covers `width` file
/// blocks from `start`. Returns the pointer's new value.
#[allow(clippy::too_many_arguments)]
fn free_entry(
    ctx: &mut Ctx<'_>,
    ptr: u32,
    level: u32,
    start: u64,
    width: u64,
    per: u64,
    range: (u64, u64),
    data: &mut Vec<u64>,
    meta: &mut Vec<u64>,
) -> Result<u32> {
    let (from, to) = range;
    if ptr == 0 || start.saturating_add(width) <= from || start >= to {
        return Ok(ptr);
    }
    if level == 0 {
        data.push(u64::from(ptr));
        return Ok(0);
    }
    let child = width.checked_div(per).unwrap_or(1).max(1);
    let mut table = ctx.txn.read(ctx.vol, u64::from(ptr))?.to_vec();
    let mut changed = false;
    for i in 0..to_usize(per)? {
        let lo = start.saturating_add((i as u64).saturating_mul(child));
        if lo.saturating_add(child) <= from || lo >= to {
            continue;
        }
        let at = i.saturating_mul(4);
        let e = checked(ctx, le32(&table, at)?)?;
        let n = free_entry(
            ctx,
            e,
            level.saturating_sub(1),
            lo,
            child,
            per,
            range,
            data,
            meta,
        )?;
        if n != e {
            table
                .get_mut(at..at.saturating_add(4))
                .ok_or_else(|| other("block map"))?
                .copy_from_slice(&n.to_le_bytes());
            changed = true;
        }
    }
    if table.iter().all(|&b| b == 0) {
        meta.push(u64::from(ptr));
        return Ok(0);
    }
    if changed {
        ctx.txn.put(ctx.vol, u64::from(ptr), table)?;
    }
    Ok(ptr)
}
