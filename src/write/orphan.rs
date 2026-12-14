// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The orphan list: inodes that have no name and are not finished with.
//!
//! `s_last_orphan` names the newest; an inode on the list has no links and its
//! deletion time field holds the next one. A mount of the kernel and
//! `e2fsck -fy` both finish what is on it (measured, also on volumes with the
//! `orphan_file` feature: the list of the superblock is read there too), so
//! an operation that cannot be done in one transaction lets a cut leave only
//! something that gets finished, never a half-made change.
//!
//! The writer uses it to replace a file's data: the new data is written into
//! a nameless inode on the list, one transaction swaps the two block maps,
//! and the inode now holding the old data is freed. A cancel, a failing
//! source or a cut before the swap leaves the file as it was.

use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::fs::Timestamp;

use super::Ctx;
use super::file::File;
use super::inode::WInode;
use super::journal::is_too_big;
use super::ops;
use super::session::Session;
use crate::bytes::{invalid, le32, other, to_usize};
use crate::crc::crc32c;
use crate::orphan_file::{self, Slot};
use crate::sb::{SB_LEN, SB_OFFSET, ro_compat};

const LAST_ORPHAN: usize = 0xE8;
/// Most inodes one list is followed through.
const MAX_CHAIN: usize = 1 << 16;

fn at_in_block(ctx: &Ctx<'_>) -> Result<usize> {
    to_usize(SB_OFFSET.checked_rem(ctx.vol.block_len()).unwrap_or(0))
}

/// The newest inode on the list, `0` for none, as this transaction sees it.
pub(crate) fn head(ctx: &Ctx<'_>) -> Result<u32> {
    let at = at_in_block(ctx)?;
    ctx.txn.view(ctx.vol, ctx.vol.sb.superblock_block(), |b| {
        le32(b, at.saturating_add(LAST_ORPHAN))
    })
}

pub(crate) fn set_head(ctx: &mut Ctx<'_>, number: u32) -> Result<()> {
    let at = at_in_block(ctx)?;
    let block = ctx.vol.sb.superblock_block();
    ctx.txn.mark_allocation(block);
    let csum = ctx.vol.sb.metadata_csum();
    let raw = ctx
        .txn
        .edit(ctx.vol, block)?
        .get_mut(at..at.saturating_add(SB_LEN))
        .ok_or_else(|| other("superblock"))?;
    raw.get_mut(LAST_ORPHAN..LAST_ORPHAN + 4)
        .ok_or_else(|| other("superblock"))?
        .copy_from_slice(&number.to_le_bytes());
    if csum {
        let sum = crc32c(!0, crate::bytes::slice(raw, 0, 0x3FC)?);
        raw.get_mut(0x3FC..0x400)
            .ok_or_else(|| other("superblock"))?
            .copy_from_slice(&sum.to_le_bytes());
    }
    Ok(())
}

/// A new empty regular file with no name, put on the list when the volume
/// has a journal. Its data is never kept inline.
///
/// Without a journal the list buys nothing (a cut leaves a volume this
/// program refuses until `e2fsck -fy` has run, and that frees a nameless
/// inode with no links anyway) and costs a repair: measured on a volume with
/// quotas, a cut that leaves a bitmap and its checksum apart while an inode
/// is listed makes `e2fsck -fy` stop before it starts ("Error initializing
/// quota context"), as `tune2fs -O ^quota` does; with nothing listed it
/// repairs the same cut.
pub(crate) fn begin(ctx: &mut Ctx<'_>, near: u32, generation: u32, now: Timestamp) -> Result<u32> {
    let number = ctx.alloc.alloc_inode(ctx.vol, ctx.txn, near, false)?;
    let mut ino = WInode::fresh(ctx.vol, number, 0o100_600, generation, now)?;
    let listed = journaled(ctx);
    if listed {
        ino.set_dtime(head(ctx)?)?;
    }
    File::create(ctx, ino)?.finish(ctx)?;
    if listed {
        set_head(ctx, number)?;
    }
    Ok(number)
}

fn journaled(ctx: &Ctx<'_>) -> bool {
    ctx.vol.sb.has_compat(crate::sb::compat::HAS_JOURNAL)
}

/// Puts `ino`, whose last name is gone and whose links are 0, at the head of
/// the list. The caller stores the inode in the same transaction.
pub(crate) fn push(ctx: &mut Ctx<'_>, ino: &mut WInode) -> Result<()> {
    if ino.links() != 0 {
        return Err(other("listing an inode that still has names"));
    }
    ino.set_dtime(head(ctx)?)?;
    set_head(ctx, ino.number)
}

/// Takes `number` off the list.
fn unlist(ctx: &mut Ctx<'_>, number: u32) -> Result<()> {
    let next = WInode::load(ctx.vol, ctx.txn, number)?.dtime()?;
    let mut cur = head(ctx)?;
    if cur == number {
        return set_head(ctx, next);
    }
    for _ in 0..MAX_CHAIN {
        if cur == 0 {
            break;
        }
        let mut c = WInode::load(ctx.vol, ctx.txn, cur)?;
        let after = c.dtime()?;
        if after == number {
            c.set_dtime(next)?;
            return c.store(ctx.vol, ctx.txn);
        }
        cur = after;
    }
    // Without a journal `begin` does not list its inode.
    if cur == 0 && !journaled(ctx) && next == 0 {
        return Ok(());
    }
    Err(invalid("orphan list", u64::from(number)))
}

/// Finishes inode `number` of the list: its blocks go back, it leaves the
/// list and is freed. A big one is cut down in steps first; every step
/// leaves a volume that is whole, with the inode still on the list.
pub(crate) fn release(s: &mut Session, number: u32, now: Timestamp) -> Result<()> {
    release_from(s, number, now, None)
}

/// Empties `slot` of the orphan file (the block's checksum follows).
fn clear_slot(ctx: &mut Ctx<'_>, slot: &Slot) -> Result<()> {
    let vol = ctx.vol;
    let csum = vol.sb.metadata_csum();
    let block = ctx.txn.edit(vol, slot.block)?;
    let end = block.len().saturating_sub(4);
    let entry = block
        .get_mut(slot.at..slot.at.saturating_add(4))
        .ok_or_else(|| other("orphan file block"))?;
    if entry != slot.inode.to_le_bytes() {
        return Err(invalid("orphan file entry", u64::from(slot.inode)));
    }
    entry.fill(0);
    if csum {
        let sum = orphan_file::checksum(vol, slot.block, block)?;
        block
            .get_mut(end..)
            .ok_or_else(|| other("orphan file block"))?
            .copy_from_slice(&sum.to_le_bytes());
    }
    Ok(())
}

/// As [`release`]; `slot` says the inode is listed in the orphan file instead
/// of on the list of the superblock.
fn release_from(s: &mut Session, number: u32, now: Timestamp, slot: Option<Slot>) -> Result<()> {
    let last = |ctx: &mut Ctx<'_>, target: &dyn atlas_fs_core::io::block::BlockTarget| {
        let ino = WInode::load(ctx.vol, ctx.txn, number)?;
        if ino.links() != 0 {
            return Err(Error::Unsupported(
                "an unfinished truncation on the orphan list: check the volume".into(),
            ));
        }
        let mut file = File::open_unnamed(ctx, ino)?;
        file.truncate(ctx, target, 0, now)?;
        let mut ino = file.finish(ctx)?;
        ops::drop_attribute_block(ctx, &mut ino)?;
        match &slot {
            Some(slot) => clear_slot(ctx, slot)?,
            None => unlist(ctx, number)?,
        }
        // The list's link is gone: the field is the time of the deletion.
        ino.set_deleted(now)?;
        ino.store(ctx.vol, ctx.txn)?;
        ctx.alloc.free_inode(ctx.vol, ctx.txn, number, false)
    };
    match s.run(last) {
        Err(e) if is_too_big(&e) => {
            ops::shrink(s, number, now)?;
            s.run(last)
        }
        other => other,
    }
}

/// The list of the superblock, read and judged before anything is written:
/// every entry is a used inode of the user range, a regular file with no
/// links, and none is named twice. Hostile bytes end here, as a refusal.
pub(crate) fn checked_list(ctx: &Ctx<'_>) -> Result<Vec<u32>> {
    let sb = &ctx.vol.sb;
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    let mut cur = head(ctx)?;
    while cur != 0 {
        if out.len() >= MAX_CHAIN || !seen.insert(cur) {
            return Err(invalid("orphan list loops", u64::from(cur)));
        }
        if cur < sb.first_inode || cur > sb.inodes {
            return Err(invalid("orphan inode number", u64::from(cur)));
        }
        if !ctx.alloc.inode_in_use(ctx.vol, ctx.txn, cur)? {
            return Err(invalid(
                "orphan inode the bitmap calls free",
                u64::from(cur),
            ));
        }
        let ino = WInode::load(ctx.vol, ctx.txn, cur)?;
        if ino.links() != 0 || ino.mode() & 0xF000 != 0x8000 {
            return Err(Error::Unsupported(
                "an unfinished truncation or folder on the orphan list: check the volume".into(),
            ));
        }
        out.push(cur);
        cur = ino.dtime()?;
    }
    Ok(out)
}

/// What the orphan file lists, each entry judged as the list of the
/// superblock is: a used inode of the user range, a regular file, no links.
pub(crate) fn checked_file(ctx: &Ctx<'_>) -> Result<Vec<Slot>> {
    let slots = orphan_file::slots(ctx.vol, &|b| ctx.txn.read(ctx.vol, b))?;
    for slot in &slots {
        if !ctx.alloc.inode_in_use(ctx.vol, ctx.txn, slot.inode)? {
            return Err(invalid(
                "orphan inode the bitmap calls free",
                u64::from(slot.inode),
            ));
        }
        let ino = WInode::load(ctx.vol, ctx.txn, slot.inode)?;
        if ino.links() != 0 || ino.mode() & 0xF000 != 0x8000 {
            return Err(Error::Unsupported(
                "an unfinished truncation or folder in the orphan file: check the volume".into(),
            ));
        }
    }
    Ok(slots)
}

/// Finishes everything on the list of the superblock and in the orphan file.
/// A volume whose lists hold something this does not know how to finish is
/// left as it is. The `orphan_present` mark goes when the file is empty.
pub(crate) fn finish_all(s: &mut Session, now: Timestamp) -> Result<()> {
    // Judge both lists before anything is changed.
    let slots = s.run(|ctx, _| checked_file(ctx))?;
    let chain = s.run(|ctx, _| checked_list(ctx))?;
    // One inode in both lists would be freed twice.
    if let Some(twice) = chain.iter().find(|n| slots.iter().any(|s| s.inode == **n)) {
        return Err(invalid("orphan inode listed twice", u64::from(*twice)));
    }
    for slot in slots {
        release_from(s, slot.inode, now, Some(slot))?;
    }
    for number in chain {
        release(s, number, now)?;
    }
    s.run(|ctx, _| {
        if ctx.vol.sb.has_ro(ro_compat::ORPHAN_PRESENT)
            && orphan_file::slots(ctx.vol, &|b| ctx.txn.read(ctx.vol, b))?.is_empty()
        {
            ctx.clear_ro_compat(ro_compat::ORPHAN_PRESENT)?;
        }
        Ok(())
    })
}
