// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The operations a file explorer does: make a folder or a file, replace a
//! file's data, rename and move, remove, and change mode, owner and dates.
//! Each one is one journal transaction, except where a file's data makes it
//! several; every step of those leaves a volume `e2fsck` accepts:
//!
//! * a new file is made empty and named first, then filled; a failure or a
//!   cancel removes it again, a cut leaves it as long as it got;
//! * new data goes into a nameless inode on the orphan list, then one
//!   transaction swaps it with the file's own data (`orphan.rs`);
//! * a big file is removed by cutting it down in steps that fit the journal,
//!   then taking its name and freeing the inode in the last step.

use std::io::Read;
use std::ops::ControlFlow;

use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::fs::Timestamp;
use atlas_fs_core::io::block::BlockTarget;

use super::Ctx;
use super::dir::{FT_DIR, Folder, NewFolder, Target};
use super::file::File;
use super::inode::WInode;
use super::journal::is_too_big;
use super::orphan;
use super::session::Session;
use crate::bytes::{invalid, le32, other, to_usize};
use crate::crc::crc32c;
use crate::inode::flags;

/// The root folder's inode.
pub(crate) const ROOT: u32 = 2;
/// The file-type byte of a regular file's entry.
pub(crate) const FT_FILE: u8 = 1;
/// Removals that went through the orphan list (a count the tests look at).
#[cfg(test)]
pub(crate) static LISTED_REMOVALS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
/// The file-type byte of a symbolic link's entry.
pub(crate) const FT_SYMLINK: u8 = 7;
/// A fast symbolic link's target is shorter than `i_block`.
const FAST_LINK: usize = 60;
/// Longest target the kernel takes.
const PATH_MAX: usize = 4096;
/// Names one item can have at most (`EXT4_LINK_MAX`).
const LINK_MAX: u16 = 65_000;
/// The inode flags that forbid changes: immutable and append-only.
const LOCKED: u32 = 0x10 | 0x20;
/// Names the format allows are this long at most.
pub(crate) const MAX_NAME: usize = 255;
/// Folders a rename climbs while it checks that it does not move a folder
/// into itself.
const MAX_DEPTH: usize = 4096;

const MTIME: (usize, usize) = (0x10, 0x88);
const ATIME: (usize, usize) = (8, 0x8C);
pub(super) const CTIME: (usize, usize) = (0xC, 0x84);
const CRTIME: (usize, usize) = (0x90, 0x94);

pub(super) fn refuse(reason: &'static str) -> Error {
    Error::InvalidName {
        reason: reason.into(),
    }
}

/// A folder that hands its project on keeps its tree in that project: Linux
/// refuses to move or link an item of another project into it (`EXDEV`;
/// `mv` copies instead), so this does too.
fn same_project(dir: &Folder, ino: &WInode) -> Result<()> {
    let d = dir.inode();
    if d.is(flags::PROJINHERIT) && d.projid() != ino.projid() {
        return Err(Error::Unsupported(
            "an item of another project cannot move into a project folder: copy it instead".into(),
        ));
    }
    Ok(())
}

/// A name the volume can store, as the bytes it keeps.
pub(crate) fn valid_name(name: &str) -> Result<&[u8]> {
    if name.is_empty() || name == "." || name == ".." {
        return Err(refuse("a name cannot be empty, \".\" or \"..\""));
    }
    if name.contains(['/', '\0']) {
        return Err(refuse("a name cannot hold \"/\""));
    }
    if name.len() > MAX_NAME {
        return Err(refuse("a name can be 255 bytes long at most"));
    }
    Ok(name.as_bytes())
}

/// The dates a new item is given.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Dates {
    pub created: Option<Timestamp>,
    pub modified: Option<Timestamp>,
}

/// The mode (permission bits only) and owner a new item is given.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Meta {
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
}

fn generation(now: Timestamp, number: u32) -> u32 {
    let secs = u32::try_from(now.unix_seconds() & 0xFFFF_FFFF).unwrap_or(0);
    secs.rotate_left(7) ^ now.subsec_nanos() ^ number.wrapping_mul(0x9E37_79B1)
}

fn stamp(ino: &mut WInode, dates: &Dates) -> Result<()> {
    if let Some(t) = dates.created {
        ino.set_time(CRTIME.0, CRTIME.1, t)?;
    }
    if let Some(t) = dates.modified {
        ino.set_time(MTIME.0, MTIME.1, t)?;
    }
    Ok(())
}

pub(super) fn not_locked(ino: &WInode) -> Result<()> {
    if ino.flags() & LOCKED != 0 {
        return Err(Error::ReadOnly {
            reason: "it is marked immutable or append-only".into(),
        });
    }
    if ino.flags() & (flags::ENCRYPT | VERITY) != 0 {
        return Err(Error::ReadOnly {
            reason: "it is encrypted or protected by fs-verity".into(),
        });
    }
    Ok(())
}

/// `EXT4_VERITY_FL`.
const VERITY: u32 = 0x0010_0000;

/// A folder that may be changed.
fn open_folder(ctx: &Ctx<'_>, number: u32) -> Result<Folder> {
    let dir = Folder::open(ctx, number)?;
    not_locked(dir.inode())?;
    Ok(dir)
}

/// A new empty folder `name` in `parent`.
pub(crate) fn make_dir(
    s: &mut Session,
    parent: u32,
    name: &[u8],
    dates: &Dates,
    meta: Meta,
    now: Timestamp,
) -> Result<u32> {
    s.run(|ctx, _| {
        let mut dir = open_folder(ctx, parent)?;
        let new = NewFolder {
            mode: meta.mode,
            uid: meta.uid,
            gid: meta.gid,
            generation: generation(now, parent),
        };
        let number = dir.make_folder(ctx, name, &new, now)?;
        dir.finish(ctx)?;
        if dates.created.is_some() || dates.modified.is_some() {
            let mut ino = WInode::load(ctx.vol, ctx.txn, number)?;
            stamp(&mut ino, dates)?;
            ino.store(ctx.vol, ctx.txn)?;
        }
        Ok(number)
    })
}

/// Hands out the bytes of a reader at the offsets a streamed write asks for.
/// The write asks again for the start of a chunk it could not fit, with less,
/// so what was read and not yet written home is kept.
struct Feed<'a> {
    from: &'a mut dyn Read,
    held: Vec<u8>,
    /// File offset of `held[0]`.
    base: u64,
    len: u64,
    progress: &'a mut dyn FnMut(u64) -> ControlFlow<()>,
}

impl Feed<'_> {
    fn fill(&mut self, at: u64, out: &mut [u8]) -> Result<()> {
        // What came before `at` is written.
        let drop = to_usize(at.saturating_sub(self.base).min(self.held.len() as u64))?;
        self.held.drain(..drop);
        self.base = self.base.saturating_add(drop as u64);
        let want = to_usize(at.saturating_sub(self.base))?.saturating_add(out.len());
        if self.held.len() < want {
            let old = self.held.len();
            self.held.resize(want, 0);
            if let Some(tail) = self.held.get_mut(old..) {
                self.from.read_exact(tail).map_err(|e| {
                    Error::io(
                        atlas_fs_core::error::IoContext::Read {
                            offset: self.base.saturating_add(old as u64),
                            len: want.saturating_sub(old) as u64,
                        },
                        e,
                    )
                })?;
            }
        }
        let skip = to_usize(at.saturating_sub(self.base))?;
        let piece = self
            .held
            .get(skip..skip.saturating_add(out.len()))
            .ok_or(Error::Cancelled)?;
        out.copy_from_slice(piece);
        let done = at.saturating_add(out.len() as u64).min(self.len);
        if (self.progress)(done).is_break() {
            return Err(Error::Cancelled);
        }
        Ok(())
    }
}

/// A new file `name` in `parent` with `len` bytes from `data`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn make_file(
    s: &mut Session,
    parent: u32,
    name: &[u8],
    len: u64,
    data: &mut dyn Read,
    dates: &Dates,
    meta: Meta,
    progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    now: Timestamp,
) -> Result<u32> {
    let number = s.run(|ctx, _| {
        let mut dir = open_folder(ctx, parent)?;
        // The name first: a taken name must not cost an inode.
        dir.check_vacant(ctx, name)?;
        let number = ctx.alloc.alloc_inode(ctx.vol, ctx.txn, parent, false)?;
        let mut ino = WInode::fresh(
            ctx.vol,
            number,
            0o100_000 | (meta.mode & 0o7777),
            generation(now, number),
            now,
        )?;
        ino.set_links(1)?;
        ino.set_owner(meta.uid, meta.gid)?;
        ino.inherit_project(dir.inode())?;
        stamp(&mut ino, dates)?;
        File::create(ctx, ino)?.finish(ctx)?;
        dir.insert(
            ctx,
            name,
            Target {
                inode: number,
                file_type: FT_FILE,
            },
            now,
        )?;
        dir.finish(ctx)?;
        Ok(number)
    })?;
    if len == 0 {
        return Ok(number);
    }
    let mut feed = Feed {
        from: data,
        held: Vec::new(),
        base: 0,
        len,
        progress,
    };
    let written = s.write_stream(
        number,
        0,
        len,
        &mut |at, out| feed.fill(at, out),
        dates.modified.unwrap_or(now),
    );
    if let Err(e) = written {
        // The half-written file goes again; if that fails too, the first
        // error is the one to show.
        let _ = unlink(s, parent, name, now);
        return Err(e);
    }
    Ok(number)
}

/// Replaces the data of file `number` with `len` bytes from `data`.
///
/// The new bytes go into a nameless inode on the orphan list; one transaction
/// then swaps the two block maps and the inode that now holds the old data is
/// freed. A cancel, a failing source or a cut before the swap leaves the file
/// as it was (a cut leaves the nameless inode for the next open to finish).
pub(crate) fn replace_data(
    s: &mut Session,
    number: u32,
    len: u64,
    data: &mut dyn Read,
    dates: &Dates,
    progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    now: Timestamp,
) -> Result<()> {
    s.run(|ctx, _| {
        let ino = WInode::load(ctx.vol, ctx.txn, number)?;
        not_locked(&ino)?;
        File::open(ctx, ino).map(|_| ())
    })?;
    let mtime = dates.modified.unwrap_or(now);
    let tmp = s.run(|ctx, _| orphan::begin(ctx, number, generation(now, number), now))?;
    let filled = if len > 0 {
        let mut feed = Feed {
            from: data,
            held: Vec::new(),
            base: 0,
            len,
            progress,
        };
        s.write_stream(tmp, 0, len, &mut |at, out| feed.fill(at, out), mtime)
    } else {
        Ok(())
    };
    let swapped = filled.and_then(|()| {
        s.run(|ctx, _| {
            let ino = WInode::load(ctx.vol, ctx.txn, number)?;
            not_locked(&ino)?;
            let inline = ino.is(flags::INLINE_DATA);
            let mut file = File::open(ctx, ino)?;
            let mut fresh = File::open_unnamed(ctx, WInode::load(ctx.vol, ctx.txn, tmp)?)?;
            if inline {
                file.drop_inline(ctx)?;
            }
            File::swap_data(ctx, &mut file, &mut fresh)?;
            file.ino.set_time(MTIME.0, MTIME.1, mtime)?;
            file.ino.set_time(CTIME.0, CTIME.1, mtime)?;
            stamp(&mut file.ino, dates)?;
            file.finish(ctx)?;
            fresh.finish(ctx).map(|_| ())
        })
    });
    match swapped {
        // The inode holding the old data goes.
        Ok(()) => orphan::release(s, tmp, now),
        Err(e) => {
            // The file is as it was; if the nameless inode cannot go now,
            // the next open finishes it, and the first error is the one to show.
            let _ = orphan::release(s, tmp, now);
            Err(e)
        }
    }
}

/// Cuts file `number` down to nothing in steps the journal takes.
pub(super) fn shrink(s: &mut Session, number: u32, now: Timestamp) -> Result<()> {
    let bs = s.vol.block_len();
    let size_of =
        |s: &mut Session| s.run(|ctx, _| Ok(WInode::load(ctx.vol, ctx.txn, number)?.size()));
    let mut cur = size_of(s)?;
    let mut to = 0u64;
    while cur > 0 {
        let cut = s.run(|ctx, target| {
            let mut file = File::open_unnamed(ctx, WInode::load(ctx.vol, ctx.txn, number)?)?;
            file.truncate(ctx, target, to, now)?;
            file.finish(ctx).map(|_| ())
        });
        match cut {
            Ok(()) => {
                cur = to;
                to = 0;
            }
            Err(e) if is_too_big(&e) => {
                let next = cur.saturating_sub(cur.saturating_sub(to) / 2);
                let next = next.saturating_sub(next.checked_rem(bs).unwrap_or(0));
                if next <= to || next >= cur {
                    return Err(e);
                }
                to = next;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// What removing `ino` must do about its block of external attributes, judged
/// without changing anything: `None` for no block, otherwise the block and how
/// many inodes name it. Everything that would make the removal fail later is
/// refused here, so that a removal that has taken the name out cannot be
/// refused afterwards.
fn attribute_plan(ctx: &Ctx<'_>, ino: &WInode) -> Result<Option<(u64, u32)>> {
    let at = ino.acl_block();
    if at == 0 {
        return Ok(None);
    }
    if at < ctx.vol.sb.first_data_block || at >= ctx.vol.sb.blocks {
        return Err(invalid("i_file_acl", at));
    }
    // Values kept in inodes of their own would be left behind.
    let shown = ctx.vol.inode(ino.number)?;
    if crate::xattr::list(ctx.vol, &shown)?
        .iter()
        .any(|x| matches!(x.value, crate::xattr::Value::Inode { .. }))
    {
        return Err(Error::Unsupported(
            "removing an item whose attribute values are in inodes of their own".into(),
        ));
    }
    let block = ctx.txn.read(ctx.vol, at)?;
    let owners = le32(&block, 4)?;
    if le32(&block, 0)? != 0xEA02_0000 || owners == 0 {
        return Err(invalid("extended attribute block header", at));
    }
    if owners == 1 {
        // The block goes back with its whole cluster, and must be file space.
        let ratio = ctx.vol.sb.cluster_ratio.max(1);
        if at.checked_rem(ratio) != Some(0) || ctx.on_structures(at..at.saturating_add(ratio))? {
            return Err(invalid("i_file_acl", at));
        }
    }
    Ok(Some((at, owners)))
}

/// Gives back the block of external attributes `ino` names: one owner fewer,
/// and the block goes with the last one. [`attribute_plan`] has judged it.
pub(super) fn drop_attribute_block(ctx: &mut Ctx<'_>, ino: &mut WInode) -> Result<()> {
    let Some((at, owners)) = attribute_plan(ctx, ino)? else {
        return Ok(());
    };
    if owners > 1 {
        let csum = ctx.vol.sb.metadata_csum();
        let seed = ctx.vol.sb.csum_seed;
        let edit = ctx.txn.edit(ctx.vol, at)?;
        edit.get_mut(4..8)
            .ok_or_else(|| other("attribute block"))?
            .copy_from_slice(&owners.saturating_sub(1).to_le_bytes());
        if csum {
            edit.get_mut(16..20)
                .ok_or_else(|| other("attribute block"))?
                .fill(0);
            let sum = crc32c(crc32c(seed, &at.to_le_bytes()), edit);
            edit.get_mut(16..20)
                .ok_or_else(|| other("attribute block"))?
                .copy_from_slice(&sum.to_le_bytes());
        }
    } else {
        let ratio = ctx.vol.sb.cluster_ratio.max(1);
        ctx.alloc
            .free_blocks(ctx.vol, ctx.txn, at..at.saturating_add(ratio), true)?;
    }
    ino.clear_acl_block()
}

/// Frees what is left of an inode no folder names any more.
fn discard(ctx: &mut Ctx<'_>, target: &dyn BlockTarget, ino: WInode, now: Timestamp) -> Result<()> {
    let number = ino.number;
    let folder = ino.mode() & 0xF000 == 0x4000;
    let mode = ino.mode() & 0xF000;
    let mut ino = ino;
    if mode == 0x8000 || folder {
        let mut file = if folder {
            File::open_folder(ctx, ino)?
        } else {
            File::open(ctx, ino)?
        };
        file.truncate(ctx, target, 0, now)?;
        ino = file.finish(ctx)?;
    } else if mode == 0xA000 && ino.sectors() == 0 && !ino.is(flags::EXTENTS) {
        // A target kept in the inode: nothing to give back.
    } else if mode == 0xA000 {
        let mut file = File::open_link(ctx, ino)?;
        file.truncate(ctx, target, 0, now)?;
        ino = file.finish(ctx)?;
    } else if matches!(mode, 0x1000 | 0x2000 | 0x6000 | 0xC000) {
        // Devices, pipes and sockets own no blocks.
    } else {
        return Err(Error::Unsupported("removing this kind of item".into()));
    }
    drop_attribute_block(ctx, &mut ino)?;
    ino.set_deleted(now)?;
    ino.store(ctx.vol, ctx.txn)?;
    ctx.alloc.free_inode(ctx.vol, ctx.txn, number, folder)
}

/// Takes `name` out of `parent`; the item goes with its last name.
fn unlink_in(
    ctx: &mut Ctx<'_>,
    target: &dyn BlockTarget,
    parent: u32,
    name: &[u8],
    now: Timestamp,
) -> Result<()> {
    let mut dir = open_folder(ctx, parent)?;
    let found = dir.find(ctx, name)?.ok_or_else(|| Error::NotFound {
        node: u64::from(parent),
    })?;
    let ino = WInode::load(ctx.vol, ctx.txn, found.inode)?;
    not_locked(&ino)?;
    let folder = ino.mode() & 0xF000 == 0x4000;
    if folder || ino.links() <= 1 {
        // The last name takes the attribute block with it: judge that first.
        attribute_plan(ctx, &ino)?;
    }
    if folder {
        let child = Folder::open(ctx, found.inode)?;
        if !child.entries(ctx)?.is_empty() {
            return Err(Error::NotEmpty);
        }
    }
    dir.remove(ctx, name, now)?;
    if folder {
        dir.drop_subfolder()?;
    }
    dir.finish(ctx)?;
    if !folder && ino.links() > 1 {
        let mut ino = ino;
        let links = ino.links().saturating_sub(1);
        ino.set_links(links)?;
        ino.set_time(CTIME.0, CTIME.1, now)?;
        return ino.store(ctx.vol, ctx.txn);
    }
    discard(ctx, target, ino, now)
}

/// Removes `name` from `parent`: a file with its last name, or an empty folder.
pub(crate) fn unlink(s: &mut Session, parent: u32, name: &[u8], now: Timestamp) -> Result<()> {
    match s.run(|ctx, target| unlink_in(ctx, target, parent, name, now)) {
        Err(e) if is_too_big(&e) => {
            // Too much to give back at once: the last name goes and the file
            // is listed in one step, then it is cut down while it is listed.
            // A cut in between leaves a nameless file the next open finishes,
            // never a shorter file that still has its name.
            #[cfg(test)]
            LISTED_REMOVALS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let number = s.run(|ctx, _| {
                let mut dir = open_folder(ctx, parent)?;
                let found = dir.find(ctx, name)?.ok_or_else(|| Error::NotFound {
                    node: u64::from(parent),
                })?;
                let ino = WInode::load(ctx.vol, ctx.txn, found.inode)?;
                not_locked(&ino)?;
                if ino.mode() & 0xF000 != 0x8000 || ino.links() != 1 {
                    return Err(Error::Unsupported(super::journal::TOO_BIG.into()));
                }
                // Nothing the release would refuse may be left for after the name is gone.
                attribute_plan(ctx, &ino)?;
                dir.remove(ctx, name, now)?;
                dir.finish(ctx)?;
                let mut ino = WInode::load(ctx.vol, ctx.txn, found.inode)?;
                ino.set_links(0)?;
                ino.set_time(CTIME.0, CTIME.1, now)?;
                orphan::push(ctx, &mut ino)?;
                ino.store(ctx.vol, ctx.txn)?;
                Ok(found.inode)
            })?;
            orphan::release(s, number, now)
        }
        other => other,
    }
}

/// The type byte a folder entry gets for an inode of `mode`.
fn entry_type(mode: u16) -> u8 {
    match mode & 0xF000 {
        0x8000 => FT_FILE,
        0x4000 => FT_DIR,
        0x2000 => 3,
        0x6000 => 4,
        0x1000 => 5,
        0xC000 => 6,
        _ => FT_SYMLINK,
    }
}

/// One more name `name` in `to` for the item `number`: a hard link.
pub(crate) fn link(
    s: &mut Session,
    number: u32,
    to: u32,
    name: &[u8],
    now: Timestamp,
) -> Result<()> {
    s.run(|ctx, _| {
        let ino = WInode::load(ctx.vol, ctx.txn, number)?;
        not_locked(&ino)?;
        let mode = ino.mode();
        if mode & 0xF000 == 0x4000 {
            return Err(refuse("a folder cannot have a second name"));
        }
        if ino.links() == 0 || number < ctx.vol.sb.first_inode {
            return Err(Error::NotFound {
                node: u64::from(number),
            });
        }
        if ino.links() >= LINK_MAX {
            return Err(refuse("an item can have 65 000 names at most"));
        }
        let mut dir = open_folder(ctx, to)?;
        same_project(&dir, &ino)?;
        dir.insert(
            ctx,
            name,
            Target {
                inode: number,
                file_type: entry_type(mode),
            },
            now,
        )?;
        dir.finish(ctx)?;
        let mut ino = WInode::load(ctx.vol, ctx.txn, number)?;
        let links = ino.links().saturating_add(1);
        ino.set_links(links)?;
        ino.set_time(CTIME.0, CTIME.1, now)?;
        ino.store(ctx.vol, ctx.txn)
    })
}

/// A new symbolic link `name` in `parent` that points at `to`: kept in the
/// inode below 60 bytes, in a block of its own above.
pub(crate) fn make_symlink(
    s: &mut Session,
    parent: u32,
    name: &[u8],
    to: &[u8],
    dates: &Dates,
    meta: Meta,
    now: Timestamp,
) -> Result<u32> {
    let block = to_usize(s.vol.block_len())?;
    if to.is_empty() || to.contains(&0) {
        return Err(refuse("a link needs a target without NUL bytes"));
    }
    if to.len() >= block.min(PATH_MAX) {
        return Err(refuse("the target of a link is too long"));
    }
    s.run(|ctx, target| {
        let mut dir = open_folder(ctx, parent)?;
        dir.check_vacant(ctx, name)?;
        let number = ctx.alloc.alloc_inode(ctx.vol, ctx.txn, parent, false)?;
        let mut ino = WInode::fresh(
            ctx.vol,
            number,
            0o120_000 | 0o777,
            generation(now, number),
            now,
        )?;
        ino.set_links(1)?;
        ino.set_owner(meta.uid, meta.gid)?;
        ino.inherit_project(dir.inode())?;
        stamp(&mut ino, dates)?;
        let len = to.len() as u64;
        if to.len() < FAST_LINK {
            ino.block_mut()?
                .get_mut(..to.len())
                .ok_or_else(|| other("link target"))?
                .copy_from_slice(to);
            ino.set_size(len)?;
            ino.store(ctx.vol, ctx.txn)?;
        } else {
            let mut file = File::create_link(ctx, ino)?;
            // The whole block: what a reused block held must not stay.
            let mut buf = vec![0u8; block];
            buf.get_mut(..to.len())
                .ok_or_else(|| other("link target"))?
                .copy_from_slice(to);
            file.write_at(ctx, target, 0, &buf, now)?;
            file.ino.set_size(len)?;
            file.finish(ctx)?;
        }
        dir.insert(
            ctx,
            name,
            Target {
                inode: number,
                file_type: FT_SYMLINK,
            },
            now,
        )?;
        dir.finish(ctx)?;
        Ok(number)
    })
}

/// Moves and renames: `from_name` in `from` becomes `to_name` in `to`.
pub(crate) fn rename(
    s: &mut Session,
    from: u32,
    from_name: &[u8],
    to: u32,
    to_name: &[u8],
    now: Timestamp,
) -> Result<()> {
    s.run(|ctx, _| {
        let mut src = open_folder(ctx, from)?;
        let item = src.find(ctx, from_name)?.ok_or_else(|| Error::NotFound {
            node: u64::from(from),
        })?;
        let mut ino = WInode::load(ctx.vol, ctx.txn, item.inode)?;
        not_locked(&ino)?;
        let folder = ino.mode() & 0xF000 == 0x4000;
        if from == to && from_name == to_name {
            return Ok(());
        }
        if folder && (item.inode == to || is_inside(ctx, to, item.inode)?) {
            return Err(refuse("a folder cannot move into itself"));
        }
        if from == to {
            src.valid_name(ctx, to_name)?;
            // A name that differs only in case (casefold) finds the item itself.
            if src
                .find(ctx, to_name)?
                .is_some_and(|t| t.inode != item.inode)
            {
                return Err(Error::AlreadyExists {
                    name: String::from_utf8_lossy(to_name).into_owned(),
                });
            }
            src.remove(ctx, from_name, now)?;
            src.insert(ctx, to_name, item, now)?;
            src.finish(ctx)?;
        } else {
            let mut dst = open_folder(ctx, to)?;
            same_project(&dst, &ino)?;
            dst.insert(ctx, to_name, item, now)?;
            src.remove(ctx, from_name, now)?;
            if folder {
                let mut child = Folder::open(ctx, item.inode)?;
                child.set_parent(ctx, to, now)?;
                child.finish(ctx)?;
                src.drop_subfolder()?;
                dst.add_subfolder(ctx)?;
            }
            src.finish(ctx)?;
            dst.finish(ctx)?;
        }
        // The inode itself changed (its parent's name for it): the change time.
        ino = WInode::load(ctx.vol, ctx.txn, item.inode)?;
        ino.set_time(CTIME.0, CTIME.1, now)?;
        ino.store(ctx.vol, ctx.txn)
    })
}

/// Whether folder `of` is `inside` or below it, by its `..` chain.
fn is_inside(ctx: &Ctx<'_>, of: u32, inside: u32) -> Result<bool> {
    let mut at = of;
    for _ in 0..MAX_DEPTH {
        if at == inside {
            return Ok(true);
        }
        if at == ROOT {
            return Ok(false);
        }
        at = Folder::open(ctx, at)?.parent(ctx)?;
    }
    Err(Error::Unsupported("folders nested too deep".into()))
}

/// What `set_attributes`-like calls change on an inode.
pub(crate) enum Change {
    Mode(u16),
    Owner(u32, u32),
    Times(Dates, Option<Timestamp>, Option<Timestamp>),
}

/// Changes an inode's mode, owner or dates.
pub(crate) fn change(s: &mut Session, number: u32, what: &Change, now: Timestamp) -> Result<()> {
    s.run(|ctx, _| {
        let mut ino = WInode::load(ctx.vol, ctx.txn, number)?;
        not_locked(&ino)?;
        match what {
            Change::Mode(bits) => {
                let kept = ino.mode() & 0xF000;
                ino.set_mode(kept | (bits & 0o7777))?;
            }
            Change::Owner(uid, gid) => {
                let (old_uid, old_gid) = ino.owner();
                // As Linux: a file that changes hands loses its set-id bits.
                if ino.mode() & 0xF000 != 0x4000 && (old_uid != *uid || old_gid != *gid) {
                    let mode = ino.mode() & !0o6000;
                    ino.set_mode(mode)?;
                }
                ino.set_owner(*uid, *gid)?;
            }
            Change::Times(dates, accessed, changed) => {
                stamp(&mut ino, dates)?;
                if let Some(t) = accessed {
                    ino.set_time(ATIME.0, ATIME.1, *t)?;
                }
                if let Some(t) = changed {
                    ino.set_time(CTIME.0, CTIME.1, *t)?;
                }
                return ino.store(ctx.vol, ctx.txn);
            }
        }
        ino.set_time(CTIME.0, CTIME.1, now)?;
        ino.store(ctx.vol, ctx.txn)
    })
}

/// A folder entry of type "folder".
#[allow(dead_code)]
pub(crate) const FOLDER_ENTRY: u8 = FT_DIR;
