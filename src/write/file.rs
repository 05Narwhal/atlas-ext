// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! One regular file held for changing: its inode, its block map and, for a
//! small file, its inline data. File contents go straight to the volume (the
//! journal orders them before the metadata that names them); everything else
//! goes through the transaction.

use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::fs::Timestamp;
use atlas_fs_core::io::block::BlockTarget;

use super::Ctx;
use super::blockmap::PointerMap;
use super::extent::{END, Ext, ExtentMap};
use super::ibody::{self, Entry};
use super::inode::WInode;
use crate::bytes::{invalid, limit, other, to_usize};
use crate::inode::flags;
use crate::sb::{incompat, ro_compat};

/// Bytes `i_block` holds of an inline file.
const INLINE_BLOCK: usize = 60;
/// A file of 2 GiB or more needs `large_file`.
const LARGE: u64 = 1 << 31;

enum Kind {
    Extents(ExtentMap),
    Pointers(PointerMap),
    Inline,
}

pub(crate) struct File {
    pub ino: WInode,
    kind: Kind,
    /// An inode with no name that the orphan list holds: its data is never
    /// kept inline.
    orphan: bool,
}

/// Forgets cached copies of blocks that are about to hold file data.
fn forget(ctx: &Ctx<'_>, from: u64, count: u64) {
    ctx.vol.drop_range(from, count);
}

impl File {
    /// A regular file.
    pub fn open(ctx: &Ctx<'_>, ino: WInode) -> Result<Self> {
        Self::open_kind(ctx, ino, 0x8000)
    }

    /// A folder, for the folder writer: its blocks are a file's blocks.
    pub fn open_folder(ctx: &Ctx<'_>, ino: WInode) -> Result<Self> {
        Self::open_kind(ctx, ino, 0x4000)
    }

    /// A regular file that may have no name any more (on the orphan list).
    pub fn open_unnamed(ctx: &Ctx<'_>, ino: WInode) -> Result<Self> {
        Self::open_inner(ctx, ino, 0x8000, true)
    }

    /// A symbolic link whose target is in a block of its own. Its data is
    /// never kept inline.
    pub fn open_link(ctx: &Ctx<'_>, ino: WInode) -> Result<Self> {
        let mut file = Self::open_inner(ctx, ino, 0xA000, true)?;
        file.orphan = true;
        Ok(file)
    }

    fn open_kind(ctx: &Ctx<'_>, ino: WInode, kind: u16) -> Result<Self> {
        Self::open_inner(ctx, ino, kind, false)
    }

    fn open_inner(ctx: &Ctx<'_>, ino: WInode, kind: u16, unnamed: bool) -> Result<Self> {
        // Anything else keeps something other than a block map in `i_block`.
        let reserved = ino.number < ctx.vol.sb.first_inode && ino.number != 2;
        if ino.mode() & 0xF000 != kind || reserved || (ino.links() == 0 && !unnamed) {
            return Err(Error::Unsupported(
                "not a file or folder this can change".into(),
            ));
        }
        let orphan = unnamed && ino.links() == 0;
        Self::with_map(ctx, ino, orphan)
    }

    /// A quota file: a reserved (or superblock-named) regular file whose
    /// blocks hold metadata the caller stages. Never inline.
    pub(super) fn open_quota(ctx: &Ctx<'_>, ino: WInode) -> Result<Self> {
        if ino.mode() & 0xF000 != 0x8000 || ino.is(flags::INLINE_DATA) {
            return Err(Error::Unsupported(
                "a quota file that is not a plain file".into(),
            ));
        }
        Self::with_map(ctx, ino, false)
    }

    fn with_map(ctx: &Ctx<'_>, ino: WInode, orphan: bool) -> Result<Self> {
        let kind = if ino.is(flags::INLINE_DATA) {
            Kind::Inline
        } else if ino.is(flags::EXTENTS) {
            Kind::Extents(ExtentMap::load(ctx, &ino)?)
        } else if ctx.vol.sb.cluster_ratio > 1 {
            return Err(Error::Unsupported(
                "a block-mapped file on a bigalloc volume".into(),
            ));
        } else {
            Kind::Pointers(PointerMap::new())
        };
        if ino.is(flags::ENCRYPT) {
            return Err(Error::Unsupported("an encrypted file".into()));
        }
        Ok(Self { ino, kind, orphan })
    }

    /// A new empty regular file in a freshly built inode.
    pub fn create(ctx: &Ctx<'_>, mut ino: WInode) -> Result<Self> {
        let kind = if ctx.vol.sb.has_incompat(incompat::EXTENTS) {
            let f = ino.flags() | flags::EXTENTS;
            ino.set_flags(f)?;
            Kind::Extents(ExtentMap::empty())
        } else {
            Kind::Pointers(PointerMap::new())
        };
        Ok(Self {
            ino,
            kind,
            orphan: false,
        })
    }

    /// A new empty symbolic link whose target will be in a block of its own.
    pub fn create_link(ctx: &Ctx<'_>, ino: WInode) -> Result<Self> {
        let mut file = Self::create(ctx, ino)?;
        file.orphan = true;
        Ok(file)
    }

    /// Swaps what two files hold: their block maps, sizes and block counts.
    /// An inline file must have left its inline form first
    /// ([`Self::drop_inline`]). Both are then to be finished.
    pub fn swap_data(ctx: &Ctx<'_>, a: &mut Self, b: &mut Self) -> Result<()> {
        if matches!(a.kind, Kind::Inline) || matches!(b.kind, Kind::Inline) {
            return Err(other("swapping an inline file"));
        }
        let (blocks_a, blocks_b) = (a.ino.block().to_vec(), b.ino.block().to_vec());
        a.ino.block_mut()?.copy_from_slice(&blocks_b);
        b.ino.block_mut()?.copy_from_slice(&blocks_a);
        let (fa, fb) = (a.ino.flags(), b.ino.flags());
        let ext = flags::EXTENTS;
        a.ino.set_flags((fa & !ext) | (fb & ext))?;
        b.ino.set_flags((fb & !ext) | (fa & ext))?;
        std::mem::swap(&mut a.kind, &mut b.kind);
        let (sa, sb) = (a.ino.size(), b.ino.size());
        a.ino.set_size(sb)?;
        b.ino.set_size(sa)?;
        // `i_blocks` counts the external attribute block too, which stays
        // with its inode.
        let unit = ctx
            .vol
            .sb
            .cluster_ratio
            .max(1)
            .saturating_mul(ctx.vol.block_len() / 512);
        let held = |f: &Self| if f.ino.has_acl_block() { unit } else { 0 };
        let (ea_a, ea_b) = (held(a), held(b));
        let (ka, kb) = (
            a.ino.sectors().saturating_sub(ea_a),
            b.ino.sectors().saturating_sub(ea_b),
        );
        a.ino.set_sectors(ctx.vol, kb.saturating_add(ea_a))?;
        b.ino.set_sectors(ctx.vol, ka.saturating_add(ea_b))?;
        a.rehome_map();
        b.rehome_map();
        Ok(())
    }

    fn rehome_map(&mut self) {
        if let Kind::Extents(m) = &mut self.kind {
            m.rehome();
        }
    }

    pub fn size(&self) -> u64 {
        self.ino.size()
    }

    fn block_len(ctx: &Ctx<'_>) -> u64 {
        ctx.vol.block_len()
    }

    /// The mapped stretches of `[from, to)`.
    pub fn runs(&self, ctx: &Ctx<'_>, from: u64, to: u64) -> Result<Vec<Ext>> {
        match &self.kind {
            Kind::Extents(m) => Ok(m.runs(from, to)),
            Kind::Pointers(_) => PointerMap::runs(ctx, &self.ino, from, to),
            Kind::Inline => Ok(Vec::new()),
        }
    }

    fn has_blocks(&self) -> bool {
        match &self.kind {
            Kind::Extents(m) => !m.list.is_empty(),
            Kind::Pointers(_) => self.ino.block().iter().any(|&b| b != 0),
            Kind::Inline => false,
        }
    }

    /// Bytes of inline data the inode can hold, given its other attributes.
    pub(super) fn inline_capacity(&self) -> Result<usize> {
        let mut entries = ibody::parse(self.ino.tail())?;
        entries.retain(|e| !e.is_data());
        let room = self.ino.tail().len();
        let base = ibody::needed(&entries);
        let base = if base == 0 { 8 } else { base };
        // The `system.data` entry itself: 16 bytes and the name, padded.
        let entry = 20usize;
        Ok(INLINE_BLOCK.saturating_add(room.saturating_sub(base).saturating_sub(entry) & !3))
    }

    /// The inline data as it is.
    pub(super) fn inline_bytes(&self) -> Result<Vec<u8>> {
        let mut out = self.ino.block().to_vec();
        for e in ibody::parse(self.ino.tail())? {
            if e.is_data() {
                out.extend_from_slice(&e.value);
            }
        }
        let size = to_usize(self.size())?;
        if size > out.len() {
            return Err(invalid("size of an inline file", self.size()));
        }
        out.truncate(size);
        Ok(out)
    }

    /// Replaces the inline data, keeping other attributes. `false` when it
    /// does not fit.
    pub(super) fn set_inline(&mut self, data: &[u8]) -> Result<bool> {
        let mut entries = ibody::parse(self.ino.tail())?;
        let old = entries.iter().position(Entry::is_data);
        let head = data.get(..INLINE_BLOCK.min(data.len())).unwrap_or_default();
        let rest = data.get(INLINE_BLOCK.min(data.len())..).unwrap_or_default();
        let entry = Entry {
            index: ibody::SYSTEM,
            name: ibody::DATA.to_vec(),
            value: rest.to_vec(),
            inum: 0,
            size: 0,
            hash: 0,
        };
        match old {
            Some(i) => {
                if let Some(slot) = entries.get_mut(i) {
                    *slot = entry;
                }
            }
            None => entries.insert(0, entry),
        }
        if !ibody::serialize(self.ino.tail_mut()?, &entries)? {
            return Ok(false);
        }
        let block = self.ino.block_mut()?;
        block.fill(0);
        if let Some(dst) = block.get_mut(..head.len()) {
            dst.copy_from_slice(head);
        }
        self.ino.set_size(data.len() as u64)?;
        Ok(true)
    }

    /// Turns an inline file into an ordinary one holding the same bytes.
    fn leave_inline(
        &mut self,
        ctx: &mut Ctx<'_>,
        target: &dyn BlockTarget,
        now: Timestamp,
    ) -> Result<()> {
        let data = self.inline_bytes()?;
        self.drop_inline(ctx)?;
        self.write_blocks(ctx, target, 0, &data)?;
        let _ = now;
        Ok(())
    }

    /// Forgets the inline data: an empty file with a block map remains.
    pub(super) fn drop_inline(&mut self, ctx: &Ctx<'_>) -> Result<()> {
        let mut entries = ibody::parse(self.ino.tail())?;
        entries.retain(|e| !e.is_data());
        ibody::serialize(self.ino.tail_mut()?, &entries)?;
        self.ino.block_mut()?.fill(0);
        let extents = ctx.vol.sb.has_incompat(incompat::EXTENTS);
        let f = (self.ino.flags() & !flags::INLINE_DATA) | if extents { flags::EXTENTS } else { 0 };
        self.ino.set_flags(f)?;
        self.kind = if extents {
            Kind::Extents(ExtentMap::empty())
        } else {
            Kind::Pointers(PointerMap::new())
        };
        self.ino.set_size(0)
    }

    /// Keeps `data` inside the inode of a file that has no blocks. `false`,
    /// and nothing changed, when it does not fit.
    pub(super) fn start_inline(&mut self, data: &[u8]) -> Result<bool> {
        let before = self.ino.flags();
        self.ino
            .set_flags((before & !flags::EXTENTS) | flags::INLINE_DATA)?;
        if self.set_inline(data)? {
            self.kind = Kind::Inline;
            return Ok(true);
        }
        self.ino.set_flags(before)?;
        Ok(false)
    }

    /// The volume block behind block `lblk`; `None` for a hole. For folders,
    /// whose blocks must all hold what was written.
    pub(super) fn physical(&self, ctx: &Ctx<'_>, lblk: u64) -> Result<Option<u64>> {
        let runs = self.runs(ctx, lblk, lblk.saturating_add(1))?;
        let Some(run) = runs.first() else {
            return Ok(None);
        };
        if run.unwritten {
            return Err(invalid("an unwritten folder block", lblk));
        }
        Ok(Some(run.pblk.saturating_add(lblk.saturating_sub(run.lblk))))
    }

    /// Block `lblk` of a file whose contents are metadata staged in the
    /// transaction (a quota file): mapped when it is a hole. Returns the
    /// volume block and whether it is new; the caller stages a new block's
    /// contents and sets the size.
    pub(super) fn map_staged(&mut self, ctx: &mut Ctx<'_>, lblk: u64) -> Result<(u64, bool)> {
        if let Some(p) = self.physical(ctx, lblk)? {
            return Ok((p, false));
        }
        let goal = self.goal(ctx, lblk)?;
        match &mut self.kind {
            Kind::Extents(m) => {
                m.map_range(ctx, lblk, 1, goal)?;
            }
            Kind::Pointers(m) => {
                m.map_range(ctx, &mut self.ino, lblk, 1, goal)?;
            }
            Kind::Inline => return Err(other("a block for an inline file")),
        }
        let p = self
            .physical(ctx, lblk)?
            .ok_or_else(|| other("a block just mapped"))?;
        Ok((p, true))
    }

    /// Sets the size of a file whose blocks the caller keeps (see
    /// [`File::map_staged`]).
    pub(super) fn set_len(&mut self, size: u64) -> Result<()> {
        self.ino.set_size(size)
    }

    /// Maps one more block at the end of a folder and counts it in the size.
    /// The caller stages the block's contents.
    pub(super) fn append_block(&mut self, ctx: &mut Ctx<'_>) -> Result<u64> {
        let bs = Self::block_len(ctx);
        let size = self.size();
        if size.checked_rem(bs) != Some(0) {
            return Err(invalid("directory size", size));
        }
        let lblk = size.checked_div(bs).unwrap_or(0);
        let grown = size.saturating_add(bs);
        if grown > u64::from(u32::MAX) && !ctx.vol.sb.has_incompat(incompat::LARGEDIR) {
            return Err(Error::NoSpace {
                needed: 1,
                free: 0,
                what: "folder full",
            });
        }
        let goal = self.goal(ctx, lblk)?;
        match &mut self.kind {
            Kind::Extents(m) => {
                m.map_range(ctx, lblk, 1, goal)?;
            }
            Kind::Pointers(m) => {
                m.map_range(ctx, &mut self.ino, lblk, 1, goal)?;
            }
            Kind::Inline => return Err(other("a block for an inline folder")),
        }
        self.ino.set_size(grown)?;
        Ok(lblk)
    }

    fn goal(&self, ctx: &Ctx<'_>, before: u64) -> Result<u64> {
        // Just after the nearest block before the write.
        let last = match &self.kind {
            Kind::Extents(m) => {
                let i = m.list.partition_point(|e| e.lblk < before);
                i.checked_sub(1).and_then(|p| m.list.get(p)).map(|e| {
                    e.pblk
                        .saturating_add(before.min(e.end()).saturating_sub(e.lblk))
                })
            }
            Kind::Pointers(_) => {
                let mut found = None;
                for back in 1..=32u64 {
                    let Some(at) = before.checked_sub(back) else {
                        break;
                    };
                    let p = PointerMap::get(ctx, &self.ino, at)?;
                    if p != 0 {
                        found = Some(p.saturating_add(1));
                        break;
                    }
                }
                found
            }
            Kind::Inline => None,
        };
        match last {
            Some(g) => Ok(g),
            None => ctx.alloc.goal_of(ctx.vol, self.ino.number),
        }
    }

    /// Writes `data` at `offset` into mapped blocks. The size and the inode's
    /// block count are the caller's.
    fn write_blocks(
        &mut self,
        ctx: &mut Ctx<'_>,
        target: &dyn BlockTarget,
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let bs = Self::block_len(ctx);
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| invalid("file offset", offset))?;
        let first = offset.checked_div(bs).unwrap_or(0);
        let last = end.saturating_sub(1).checked_div(bs).unwrap_or(0);
        if last >= END {
            return Err(limit("file size", END.saturating_mul(bs)));
        }
        let count = last.saturating_sub(first).saturating_add(1);
        let goal = self.goal(ctx, first)?;
        let fresh = match &mut self.kind {
            Kind::Extents(m) => m.map_range(ctx, first, count, goal)?,
            Kind::Pointers(m) => m.map_range(ctx, &mut self.ino, first, count, goal)?,
            Kind::Inline => return Err(other("inline file written as blocks")),
        };
        let zero_base = |b: u64, runs: &[Ext]| {
            fresh.iter().any(|e| e.lblk <= b && b < e.end())
                || runs
                    .iter()
                    .any(|e| e.unwritten && e.lblk <= b && b < e.end())
        };
        let runs = self.runs(ctx, first, last.saturating_add(1))?;
        let mapped: u64 = runs.iter().map(|e| e.len).sum();
        if mapped != count {
            return Err(other("a block of the write is not mapped"));
        }
        let bsz = to_usize(bs)?;
        for run in &runs {
            forget(ctx, run.pblk, run.len);
            let a = run.lblk;
            let b = run.end();
            let mut at = a;
            while at < b {
                let lo = at.saturating_mul(bs);
                let partial_head = at == first && offset > lo;
                let partial_tail = at == last && end < lo.saturating_add(bs);
                if partial_head || partial_tail {
                    let mut buf = vec![0u8; bsz];
                    if !zero_base(at, &runs) {
                        let disk = run.pblk.saturating_add(at.saturating_sub(run.lblk));
                        ctx.vol.source.read_at(disk.saturating_mul(bs), &mut buf)?;
                    }
                    let from = to_usize(offset.max(lo).saturating_sub(lo))?;
                    let upto = to_usize(end.min(lo.saturating_add(bs)).saturating_sub(lo))?;
                    let src_at = to_usize(offset.max(lo).saturating_sub(offset))?;
                    let len = upto.saturating_sub(from);
                    let src = data
                        .get(src_at..src_at.saturating_add(len))
                        .ok_or_else(|| other("file data"))?;
                    buf.get_mut(from..upto)
                        .ok_or_else(|| other("file data"))?
                        .copy_from_slice(src);
                    let disk = run.pblk.saturating_add(at.saturating_sub(run.lblk));
                    target.write_at(disk.saturating_mul(bs), &buf)?;
                    at = at.saturating_add(1);
                    continue;
                }
                // Whole blocks up to the next edge block of this run.
                let tail_partial = end < last.saturating_add(1).saturating_mul(bs);
                let stop = if tail_partial && last >= at && last < b {
                    last
                } else {
                    b
                };
                let lo_b = at.saturating_mul(bs);
                let hi_b = stop.saturating_mul(bs).min(end);
                let from = to_usize(lo_b.saturating_sub(offset))?;
                let to = to_usize(hi_b.saturating_sub(offset))?;
                let src = data.get(from..to).ok_or_else(|| other("file data"))?;
                let disk = run.pblk.saturating_add(at.saturating_sub(run.lblk));
                target.write_at(disk.saturating_mul(bs), src)?;
                at = stop;
            }
        }
        if let Kind::Extents(m) = &mut self.kind {
            m.convert_written(first, last.saturating_add(1));
        }
        Ok(())
    }

    /// Writes `data` at `offset`, growing the file when it ends beyond it.
    pub fn write_at(
        &mut self,
        ctx: &mut Ctx<'_>,
        target: &dyn BlockTarget,
        offset: u64,
        data: &[u8],
        now: Timestamp,
    ) -> Result<()> {
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| invalid("file offset", offset))?;
        let old = self.size();
        let inline_ok = ctx.vol.sb.has_incompat(incompat::INLINE_DATA);
        // A new empty file takes its first write inline when it fits.
        if inline_ok
            && !self.orphan
            && matches!(self.kind, Kind::Extents(_))
            && old == 0
            && !self.has_blocks()
            && end > 0
            && offset <= INLINE_BLOCK as u64
        {
            let cap = self.inline_capacity()?;
            if to_usize(end)? <= cap {
                let mut all = vec![0u8; to_usize(end)?];
                all.get_mut(to_usize(offset)?..)
                    .ok_or_else(|| other("file data"))?
                    .copy_from_slice(data);
                if self.start_inline(&all)? {
                    self.touch(now)?;
                    return Ok(());
                }
            }
        }
        if matches!(self.kind, Kind::Inline) {
            let cap = self.inline_capacity()?;
            if to_usize(end)? <= cap && offset <= old {
                let mut all = self.inline_bytes()?;
                all.resize(to_usize(end.max(old))?, 0);
                let at = to_usize(offset)?;
                all.get_mut(at..at.saturating_add(data.len()))
                    .ok_or_else(|| other("file data"))?
                    .copy_from_slice(data);
                if self.set_inline(&all)? {
                    self.touch(now)?;
                    return Ok(());
                }
            }
            self.leave_inline(ctx, target, now)?;
        }
        if end >= LARGE {
            self.need_large(ctx)?;
        }
        self.write_blocks(ctx, target, offset, data)?;
        if end > old {
            self.ino.set_size(end)?;
        }
        self.touch(now)
    }

    pub(super) fn touch(&mut self, now: Timestamp) -> Result<()> {
        self.ino.set_times(now, false)?;
        self.ino.bump_version()
    }

    /// A file of 2 GiB or more needs the `large_file` feature on.
    fn need_large(&self, ctx: &mut Ctx<'_>) -> Result<()> {
        if !ctx.vol.sb.has_ro(ro_compat::LARGE_FILE) {
            ctx.set_ro_compat(ro_compat::LARGE_FILE)?;
        }
        Ok(())
    }

    /// Zeros the bytes of the last block that lie beyond `size`.
    fn zero_tail(&mut self, ctx: &Ctx<'_>, target: &dyn BlockTarget, size: u64) -> Result<()> {
        let bs = Self::block_len(ctx);
        let within = size.checked_rem(bs).unwrap_or(0);
        if within == 0 {
            return Ok(());
        }
        let b = size.checked_div(bs).unwrap_or(0);
        let runs = self.runs(ctx, b, b.saturating_add(1))?;
        let Some(run) = runs.first() else {
            return Ok(());
        };
        if run.unwritten {
            return Ok(());
        }
        let at = run.pblk.saturating_mul(bs);
        let mut buf = vec![0u8; to_usize(bs)?];
        ctx.vol.source.read_at(at, &mut buf)?;
        buf.get_mut(to_usize(within)?..)
            .ok_or_else(|| other("file data"))?
            .fill(0);
        forget(ctx, run.pblk, 1);
        target.write_at(at, &buf)
    }

    /// Sets the file's length: blocks past it are given back, a longer file
    /// gets a hole.
    pub fn truncate(
        &mut self,
        ctx: &mut Ctx<'_>,
        target: &dyn BlockTarget,
        size: u64,
        now: Timestamp,
    ) -> Result<()> {
        let old = self.size();
        if let Kind::Inline = self.kind {
            let cap = self.inline_capacity()?;
            if to_usize(size)? <= cap {
                let mut all = self.inline_bytes()?;
                all.resize(to_usize(size)?, 0);
                if self.set_inline(&all)? {
                    return self.touch(now);
                }
            }
            self.leave_inline(ctx, target, now)?;
        }
        if size >= LARGE {
            self.need_large(ctx)?;
        }
        if size < old {
            let bs = Self::block_len(ctx);
            let keep = size.div_ceil(bs);
            let folder = self.ino.mode() & 0xF000 == 0x4000;
            match &mut self.kind {
                Kind::Extents(m) => m.unmap_range(ctx, keep, END, folder)?,
                Kind::Pointers(m) => m.unmap_range(ctx, &mut self.ino, keep, END)?,
                Kind::Inline => {}
            }
            self.zero_tail(ctx, target, size)?;
        }
        self.ino.set_size(size)?;
        self.touch(now)
    }

    /// Gives back the blocks inside `[offset, offset + len)`; the bytes of a
    /// block it only partly covers are zeroed. The size stays.
    pub fn punch(
        &mut self,
        ctx: &mut Ctx<'_>,
        target: &dyn BlockTarget,
        offset: u64,
        len: u64,
        now: Timestamp,
    ) -> Result<()> {
        let size = self.size();
        let end = offset.saturating_add(len).min(size);
        if offset >= end {
            return Ok(());
        }
        if matches!(self.kind, Kind::Inline) {
            let mut all = self.inline_bytes()?;
            all.get_mut(to_usize(offset)?..to_usize(end)?)
                .ok_or_else(|| other("file data"))?
                .fill(0);
            self.set_inline(&all)?;
            return self.touch(now);
        }
        let bs = Self::block_len(ctx);
        let first_whole = offset.div_ceil(bs);
        let last_whole = end.checked_div(bs).unwrap_or(0);
        // Partial edges are zeroed by writing zeros over them.
        let edge =
            |a: u64, b: u64| -> Vec<(u64, u64)> { if a < b { vec![(a, b)] } else { Vec::new() } };
        let mut zero = Vec::new();
        if first_whole <= last_whole {
            zero.extend(edge(offset, first_whole.saturating_mul(bs).min(end)));
            zero.extend(edge(last_whole.saturating_mul(bs).max(offset), end));
        } else {
            zero.extend(edge(offset, end));
        }
        for (a, b) in zero {
            let n = to_usize(b.saturating_sub(a))?;
            let mapped = !self
                .runs(
                    ctx,
                    a.checked_div(bs).unwrap_or(0),
                    a.checked_div(bs).unwrap_or(0).saturating_add(1),
                )?
                .is_empty();
            if mapped {
                self.write_blocks(ctx, target, a, &vec![0u8; n])?;
            }
        }
        if first_whole < last_whole {
            let folder = self.ino.mode() & 0xF000 == 0x4000;
            match &mut self.kind {
                Kind::Extents(m) => m.unmap_range(ctx, first_whole, last_whole, folder)?,
                Kind::Pointers(m) => m.unmap_range(ctx, &mut self.ino, first_whole, last_whole)?,
                Kind::Inline => {}
            }
        }
        self.touch(now)
    }

    /// Reads `len` bytes at `offset` as this file now has them.
    pub fn read(&self, ctx: &Ctx<'_>, offset: u64, len: usize) -> Result<Vec<u8>> {
        let size = self.size();
        let end = offset.saturating_add(len as u64).min(size);
        if offset >= end {
            return Ok(Vec::new());
        }
        if matches!(self.kind, Kind::Inline) {
            let all = self.inline_bytes()?;
            return Ok(all
                .get(to_usize(offset)?..to_usize(end)?)
                .unwrap_or_default()
                .to_vec());
        }
        let bs = Self::block_len(ctx);
        let mut out = vec![0u8; to_usize(end.saturating_sub(offset))?];
        let first = offset.checked_div(bs).unwrap_or(0);
        let last = end.saturating_sub(1).checked_div(bs).unwrap_or(0);
        for run in self.runs(ctx, first, last.saturating_add(1))? {
            if run.unwritten {
                continue;
            }
            let lo = run.lblk.saturating_mul(bs).max(offset);
            let hi = run.end().saturating_mul(bs).min(end);
            let disk = run
                .pblk
                .saturating_mul(bs)
                .saturating_add(lo.saturating_sub(run.lblk.saturating_mul(bs)));
            let dst = out
                .get_mut(to_usize(lo.saturating_sub(offset))?..to_usize(hi.saturating_sub(offset))?)
                .ok_or_else(|| other("file read"))?;
            ctx.vol.source.read_at(disk, dst)?;
        }
        Ok(out)
    }

    /// Stores the block map and the inode; returns the inode.
    pub fn finish(mut self, ctx: &mut Ctx<'_>) -> Result<WInode> {
        let goal = ctx.alloc.goal_of(ctx.vol, self.ino.number)?;
        let delta = match &mut self.kind {
            Kind::Extents(m) => {
                m.store(ctx, &mut self.ino, goal)?;
                m.delta
            }
            Kind::Pointers(m) => m.delta,
            Kind::Inline => 0,
        };
        let unit = ctx
            .vol
            .sb
            .cluster_ratio
            .max(1)
            .saturating_mul(ctx.vol.block_len() / 512);
        let old = i64::try_from(self.ino.sectors()).unwrap_or(0);
        let step = delta.saturating_mul(i64::try_from(unit).unwrap_or(0));
        let new = u64::try_from(old.saturating_add(step)).map_err(|_| other("block count"))?;
        self.ino.set_sectors(ctx.vol, new)?;
        self.ino.store(ctx.vol, ctx.txn)?;
        Ok(self.ino)
    }
}
