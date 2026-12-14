// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Folders on the write side: linear folders, folders kept inside their inode
//! and hashed (htree) folders, with their checksums.
//!
//! Folder blocks are metadata: they are staged in the transaction, never
//! written around it, so everything here reads through the transaction too. A
//! folder's shape is checked before its first change and every block of names
//! when it is read; what is not as it should be is refused, never repaired.
//! After an error, drop the handle together with the transaction.

use std::collections::BTreeSet;

use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::fs::Timestamp;

use super::Ctx;
use super::file::File;
use super::inode::WInode;
use crate::bytes::{bad_sum, invalid, le16, le32, other, slice, to_usize, u8_at};
use crate::crc::crc32c;
use crate::hash;
use crate::inode::flags;
use crate::sb::{compat, incompat, ro_compat};
use atlas_casefold::fold;

/// The file-type byte of a folder entry that names a folder.
pub(crate) const FT_DIR: u8 = 2;
/// The inode flag that forbids changes.
const IMMUTABLE: u32 = 0x10;
/// A leaf block's checksum entry.
const TAIL: usize = 12;
const TAIL_TYPE: u8 = 0xDE;
/// Where the index entries start in the root block and in other index blocks.
const ROOT_AT: usize = 0x20;
const NODE_AT: usize = 8;
/// Names a folder with more links than this stops counting them.
const LINK_MAX: u16 = 65_000;
/// Steps of making room before an insert gives up.
const ROUNDS: usize = 16;
/// Where an inline folder's two areas start.
const INLINE_FIRST: usize = 4;
const INLINE_SECOND: usize = 60;

/// What an entry names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Target {
    pub inode: u32,
    /// The type byte; ignored on volumes that keep none.
    pub file_type: u8,
}

/// One record of an entry area, in use or not.
#[derive(Debug, Clone, Copy)]
struct Rec {
    at: usize,
    len: usize,
    inode: u32,
    name_len: usize,
    file_type: u8,
}

impl Rec {
    fn live(&self) -> bool {
        self.inode != 0 && self.name_len != 0
    }

    fn used(&self) -> usize {
        if self.live() {
            needed(self.name_len)
        } else {
            0
        }
    }

    fn name<'a>(&self, area: &'a [u8]) -> Result<&'a [u8]> {
        slice(area, self.at.saturating_add(8), self.name_len)
    }

    fn target(&self) -> Target {
        Target {
            inode: self.inode,
            file_type: self.file_type,
        }
    }
}

/// Bytes a record with a name of this length takes.
fn needed(name_len: usize) -> usize {
    name_len.saturating_add(11) & !3
}

fn put(area: &mut [u8], at: usize, bytes: &[u8]) -> Result<()> {
    area.get_mut(at..at.saturating_add(bytes.len()))
        .ok_or_else(|| other("folder block"))?
        .copy_from_slice(bytes);
    Ok(())
}

fn put16(area: &mut [u8], at: usize, v: usize) -> Result<()> {
    let v = u16::try_from(v).map_err(|_| other("folder record length"))?;
    put(area, at, &v.to_le_bytes())
}

fn put32(area: &mut [u8], at: usize, v: u32) -> Result<()> {
    put(area, at, &v.to_le_bytes())
}

fn zero(area: &mut [u8], at: usize, len: usize) -> Result<()> {
    area.get_mut(at..at.saturating_add(len))
        .ok_or_else(|| other("folder block"))?
        .fill(0);
    Ok(())
}

/// Every record of `area`, which they must fill exactly.
fn records(ctx: &Ctx<'_>, area: &[u8]) -> Result<Vec<Rec>> {
    let sb = &ctx.vol.sb;
    let typed = sb.has_incompat(incompat::FILETYPE);
    let mut out = Vec::new();
    let mut at = 0usize;
    while at < area.len() {
        let inode = le32(area, at)?;
        let len = usize::from(le16(area, at.saturating_add(4))?);
        let (name_len, file_type) = if typed {
            (
                usize::from(u8_at(area, at.saturating_add(6))?),
                u8_at(area, at.saturating_add(7))?,
            )
        } else {
            (usize::from(le16(area, at.saturating_add(6))?), 0)
        };
        let end = at.saturating_add(len);
        if len < 8 || len % 4 != 0 || end > area.len() {
            return Err(invalid("directory rec_len", len as u64));
        }
        let rec = Rec {
            at,
            len,
            inode,
            name_len,
            file_type,
        };
        if rec.live() && (name_len > 255 || needed(name_len) > len) {
            return Err(invalid("directory name_len", name_len as u64));
        }
        if inode > sb.inodes {
            return Err(invalid("directory entry inode", u64::from(inode)));
        }
        out.push(rec);
        at = end;
    }
    Ok(out)
}

/// Writes a record of `len` bytes at `at`, clearing whatever it covers.
fn write_record(
    ctx: &Ctx<'_>,
    area: &mut [u8],
    at: usize,
    len: usize,
    name: &[u8],
    target: Target,
) -> Result<()> {
    zero(area, at, len)?;
    put32(area, at, target.inode)?;
    put16(area, at.saturating_add(4), len)?;
    let name_len = u8::try_from(name.len()).map_err(|_| other("name length"))?;
    let typed = ctx.vol.sb.has_incompat(incompat::FILETYPE);
    let file_type = if typed { target.file_type } else { 0 };
    put(area, at.saturating_add(6), &[name_len, file_type])?;
    put(area, at.saturating_add(8), name)
}

/// Puts an entry into the first room `area` has for it. `false` when there is
/// none.
fn place(ctx: &Ctx<'_>, area: &mut [u8], name: &[u8], target: Target) -> Result<bool> {
    let want = needed(name.len());
    for r in records(ctx, area)? {
        let used = r.used();
        if r.len.saturating_sub(used) < want {
            continue;
        }
        if used > 0 {
            put16(area, r.at.saturating_add(4), used)?;
        }
        write_record(
            ctx,
            area,
            r.at.saturating_add(used),
            r.len.saturating_sub(used),
            name,
            target,
        )?;
        return Ok(true);
    }
    Ok(false)
}

/// Removes the record at `at`: the one before it takes its room, and a first
/// record becomes an unused one.
fn delete(ctx: &Ctx<'_>, area: &mut [u8], at: usize) -> Result<()> {
    let all = records(ctx, area)?;
    let i = all
        .iter()
        .position(|r| r.at == at)
        .ok_or_else(|| other("folder record"))?;
    let len = all.get(i).map_or(0, |r| r.len);
    zero(area, at, len)?;
    match i.checked_sub(1).and_then(|p| all.get(p)) {
        Some(before) => put16(
            area,
            before.at.saturating_add(4),
            before.len.saturating_add(len),
        ),
        None => put16(area, at.saturating_add(4), len),
    }
}

/// An area of `size` bytes holding exactly `items`, in order.
fn pack(ctx: &Ctx<'_>, size: usize, items: &[(Vec<u8>, Target)]) -> Result<Vec<u8>> {
    let mut area = vec![0u8; size];
    let mut at = 0usize;
    for (i, (name, target)) in items.iter().enumerate() {
        let len = if i.saturating_add(1) == items.len() {
            size.saturating_sub(at)
        } else {
            needed(name.len())
        };
        if len < needed(name.len()) {
            return Err(other("folder entries do not fit a block"));
        }
        write_record(ctx, &mut area, at, len, name, *target)?;
        at = at.saturating_add(len);
    }
    if items.is_empty() {
        put16(&mut area, 4, size)?;
    }
    Ok(area)
}

/// One index block: its `(hash, block)` pairs. The first pair's hash is not
/// stored and counts as 0.
struct Node {
    lblk: u64,
    at: usize,
    entries: Vec<(u32, u32)>,
    data: Vec<u8>,
}

/// An index block on the way down and the pair taken in it.
struct Step {
    node: Node,
    taken: usize,
}

impl Step {
    fn child(&self) -> Result<u64> {
        self.node
            .entries
            .get(self.taken)
            .map(|e| u64::from(e.1))
            .ok_or_else(|| other("folder index path"))
    }
}

/// Where an entry sits: a block of the folder, or the start of an inline area,
/// and the record's place inside it.
struct Spot {
    home: u64,
    at: usize,
    target: Target,
}

pub(crate) struct Folder {
    file: File,
    checked: bool,
    /// Cuts name hashes down, so that tests can build chains of equal ones.
    #[cfg(test)]
    pub mask: u32,
}

impl Folder {
    pub fn open(ctx: &Ctx<'_>, number: u32) -> Result<Self> {
        let ino = WInode::load(ctx.vol, ctx.txn, number)?;
        let sb = &ctx.vol.sb;
        if ino.is(IMMUTABLE) {
            return Err(Error::Unsupported("a folder marked unchangeable".into()));
        }
        if ino.is(flags::INDEX) && !sb.has_compat(compat::DIR_INDEX) {
            return Err(invalid("folder index flag", u64::from(number)));
        }
        if ino.is(flags::CASEFOLD) && !sb.has_incompat(incompat::CASEFOLD) {
            return Err(invalid("folder casefold flag", u64::from(number)));
        }
        if ctx.vol.block_len() >= 65_536 {
            return Err(Error::Unsupported("folders with 64 KiB blocks".into()));
        }
        Ok(Self::over(File::open_folder(ctx, ino)?))
    }

    fn over(file: File) -> Self {
        Self {
            file,
            checked: false,
            #[cfg(test)]
            mask: !0,
        }
    }

    pub fn number(&self) -> u32 {
        self.file.ino.number
    }

    pub fn inode(&self) -> &WInode {
        &self.file.ino
    }

    /// The folder as the reader sees an inode.
    #[cfg(test)]
    pub fn view(&self, ctx: &Ctx<'_>) -> Result<crate::inode::Inode> {
        let mut ino = WInode::load(ctx.vol, ctx.txn, self.number())?;
        ino.view(ctx.vol)
    }

    /// Stores the block map and the inode; returns the inode.
    pub fn finish(self, ctx: &mut Ctx<'_>) -> Result<WInode> {
        self.file.finish(ctx)
    }

    fn is_inline(&self) -> bool {
        self.file.ino.is(flags::INLINE_DATA)
    }

    fn is_hashed(&self) -> bool {
        self.file.ino.is(flags::INDEX) && !self.is_inline()
    }

    fn casefolded(&self) -> bool {
        self.file.ino.is(flags::CASEFOLD)
    }

    // Names.

    /// Refuses a name that cannot be added: unusable, or already there (in
    /// the folder's own comparison, which folds case on a casefold folder).
    pub fn check_vacant(&self, ctx: &Ctx<'_>, name: &[u8]) -> Result<()> {
        self.valid_name(ctx, name)?;
        if self.locate(ctx, name)?.is_some() {
            return Err(Error::AlreadyExists {
                name: String::from_utf8_lossy(name).into_owned(),
            });
        }
        Ok(())
    }

    pub(super) fn valid_name(&self, ctx: &Ctx<'_>, name: &[u8]) -> Result<()> {
        let reason = if name.is_empty() {
            "an empty name"
        } else if name.len() > 255 {
            "a name over 255 bytes"
        } else if name.contains(&0) || name.contains(&b'/') {
            "a name with a slash or a zero byte"
        } else if name == b"." || name == b".." {
            "a reserved name"
        } else if self.casefolded()
            && ctx.vol.sb.encoding_strict
            && std::str::from_utf8(name).is_err()
        {
            "a name that is not UTF-8 in a folder that insists on it"
        } else {
            return Ok(());
        };
        Err(Error::InvalidName {
            reason: reason.into(),
        })
    }

    /// The form in which names are compared and hashed.
    fn key(&self, name: &[u8]) -> Vec<u8> {
        if self.casefolded() {
            fold(name)
        } else {
            name.to_vec()
        }
    }

    fn name_hash(&self, ctx: &Ctx<'_>, version: u8, name: &[u8]) -> Result<u32> {
        let (major, _) = hash::hash(version, ctx.vol.sb.hash_seed, &self.key(name))
            .ok_or_else(|| Error::Unsupported("this folder's name hash".into()))?;
        #[cfg(test)]
        let major = major & self.mask & !1;
        Ok(major)
    }

    // Blocks.

    fn blocks(&self, ctx: &Ctx<'_>) -> Result<u64> {
        let bs = ctx.vol.block_len();
        let size = self.file.size();
        let count = size.checked_div(bs).unwrap_or(0);
        if size.checked_rem(bs) != Some(0) || count == 0 || count > ctx.vol.sb.blocks {
            return Err(invalid("directory size", size));
        }
        Ok(count)
    }

    /// Bytes of a block that hold entries.
    fn room(ctx: &Ctx<'_>) -> Result<usize> {
        let bs = to_usize(ctx.vol.block_len())?;
        Ok(if ctx.vol.sb.metadata_csum() {
            bs.saturating_sub(TAIL)
        } else {
            bs
        })
    }

    pub(super) fn physical(&self, ctx: &Ctx<'_>, lblk: u64) -> Result<u64> {
        self.file
            .physical(ctx, lblk)?
            .ok_or_else(|| other("a hole in a folder"))
    }

    /// A block of entries, checksum and record chain verified.
    fn leaf(&self, ctx: &Ctx<'_>, lblk: u64) -> Result<Vec<u8>> {
        let data = ctx.txn.read(ctx.vol, self.physical(ctx, lblk)?)?.to_vec();
        let room = Self::room(ctx)?;
        if ctx.vol.sb.metadata_csum() {
            let tail = le32(&data, room)? == 0
                && le16(&data, room.saturating_add(4))? == 12
                && u8_at(&data, room.saturating_add(6))? == 0
                && u8_at(&data, room.saturating_add(7))? == TAIL_TYPE;
            let sum = crc32c(self.file.ino.seed(), slice(&data, 0, room)?);
            if !tail || sum != le32(&data, room.saturating_add(8))? {
                return Err(bad_sum("ext directory block", u64::from(self.number())));
            }
        }
        records(ctx, slice(&data, 0, room)?)?;
        Ok(data)
    }

    /// Stages a block of entries, its checksum renewed.
    fn put_leaf(&self, ctx: &mut Ctx<'_>, lblk: u64, mut data: Vec<u8>) -> Result<()> {
        if ctx.vol.sb.metadata_csum() {
            let room = Self::room(ctx)?;
            zero(&mut data, room, TAIL)?;
            put16(&mut data, room.saturating_add(4), TAIL)?;
            put(&mut data, room.saturating_add(7), &[TAIL_TYPE])?;
            let sum = crc32c(self.file.ino.seed(), slice(&data, 0, room)?);
            put32(&mut data, room.saturating_add(8), sum)?;
        }
        let at = self.physical(ctx, lblk)?;
        ctx.txn.put(ctx.vol, at, data)
    }

    /// A whole block holding `items`.
    fn leaf_of(ctx: &Ctx<'_>, items: &[(Vec<u8>, Target)]) -> Result<Vec<u8>> {
        let mut data = pack(ctx, Self::room(ctx)?, items)?;
        data.resize(to_usize(ctx.vol.block_len())?, 0);
        Ok(data)
    }

    /// The records of block `lblk` that name something, `.` and `..` included.
    fn listed(&self, ctx: &Ctx<'_>, lblk: u64) -> Result<Vec<(Vec<u8>, Target)>> {
        let data = self.leaf(ctx, lblk)?;
        let area = slice(&data, 0, Self::room(ctx)?)?;
        let mut out = Vec::new();
        for r in records(ctx, area)?.iter().filter(|r| r.live()) {
            out.push((r.name(area)?.to_vec(), r.target()));
        }
        Ok(out)
    }

    // The index.

    fn index_room(ctx: &Ctx<'_>, at: usize) -> Result<usize> {
        let bs = to_usize(ctx.vol.block_len())?;
        let tail = if ctx.vol.sb.metadata_csum() { 8 } else { 0 };
        Ok(bs.saturating_sub(at).saturating_sub(tail) / 8)
    }

    fn index_sum(&self, ctx: &Ctx<'_>, data: &[u8], at: usize, count: usize) -> Result<u32> {
        let tail = at.saturating_add(Self::index_room(ctx, at)?.saturating_mul(8));
        let used = at.saturating_add(count.saturating_mul(8));
        let c = crc32c(self.file.ino.seed(), slice(data, 0, used)?);
        let c = crc32c(c, slice(data, tail, 4)?);
        Ok(crc32c(c, &[0; 4]))
    }

    /// Index block `lblk` (0 is the root), checked.
    fn node(&self, ctx: &Ctx<'_>, lblk: u64) -> Result<Node> {
        let data = ctx.txn.read(ctx.vol, self.physical(ctx, lblk)?)?.to_vec();
        let bs = to_usize(ctx.vol.block_len())?;
        let at = if lblk == 0 { ROOT_AT } else { NODE_AT };
        let shaped = if lblk == 0 {
            le32(&data, 0)? == self.number()
                && le16(&data, 4)? == 12
                && usize::from(le16(&data, 0x10)?) == bs.saturating_sub(12)
                && u8_at(&data, 0x1D)? == 8
                && u8_at(&data, 0x1F)? == 0
        } else {
            le32(&data, 0)? == 0 && usize::from(le16(&data, 4)?) == bs && u8_at(&data, 6)? == 0
        };
        if !shaped {
            return Err(invalid("htree block", lblk));
        }
        let max = usize::from(le16(&data, at)?);
        let count = usize::from(le16(&data, at.saturating_add(2))?);
        if max != Self::index_room(ctx, at)? || count == 0 || count > max {
            return Err(invalid("htree count", count as u64));
        }
        if ctx.vol.sb.metadata_csum() {
            let tail = at.saturating_add(max.saturating_mul(8));
            if self.index_sum(ctx, &data, at, count)? != le32(&data, tail.saturating_add(4))? {
                return Err(bad_sum("ext directory index", u64::from(self.number())));
            }
        }
        let mut entries = Vec::with_capacity(count);
        entries.push((0, le32(&data, at.saturating_add(4))?));
        for i in 1..count {
            let slot = at.saturating_add(i.saturating_mul(8));
            let pair = (le32(&data, slot)?, le32(&data, slot.saturating_add(4))?);
            if entries.last().is_some_and(|e: &(u32, u32)| pair.0 < e.0) {
                return Err(invalid("htree hash order", u64::from(pair.0)));
            }
            entries.push(pair);
        }
        Ok(Node {
            lblk,
            at,
            entries,
            data,
        })
    }

    /// An index block with no entries yet, for the new block `lblk`.
    fn blank_node(ctx: &Ctx<'_>, lblk: u64, entries: Vec<(u32, u32)>) -> Result<Node> {
        let bs = to_usize(ctx.vol.block_len())?;
        let mut data = vec![0u8; bs];
        put16(&mut data, 4, bs)?;
        Ok(Node {
            lblk,
            at: NODE_AT,
            entries,
            data,
        })
    }

    /// Stages an index block with its entries as `node` now has them.
    fn put_node(&self, ctx: &mut Ctx<'_>, node: &Node) -> Result<()> {
        let mut data = node.data.clone();
        let at = node.at;
        let max = Self::index_room(ctx, at)?;
        let count = node.entries.len();
        if count == 0 || count > max {
            return Err(other("folder index entries"));
        }
        zero(&mut data, at, max.saturating_mul(8))?;
        put16(&mut data, at, max)?;
        put16(&mut data, at.saturating_add(2), count)?;
        for (i, &(h, block)) in node.entries.iter().enumerate() {
            let slot = at.saturating_add(i.saturating_mul(8));
            if i > 0 {
                put32(&mut data, slot, h)?;
            }
            put32(&mut data, slot.saturating_add(4), block)?;
        }
        if ctx.vol.sb.metadata_csum() {
            let tail = at.saturating_add(max.saturating_mul(8));
            zero(&mut data, tail, 8)?;
            let sum = self.index_sum(ctx, &data, at, count)?;
            put32(&mut data, tail.saturating_add(4), sum)?;
        }
        let home = self.physical(ctx, node.lblk)?;
        ctx.txn.put(ctx.vol, home, data)
    }

    fn max_depth(ctx: &Ctx<'_>) -> usize {
        if ctx.vol.sb.has_incompat(incompat::LARGEDIR) {
            2
        } else {
            1
        }
    }

    /// The root, how many index levels lie under it, and the hash it uses.
    fn root(&self, ctx: &Ctx<'_>) -> Result<(Node, usize, u8)> {
        let node = self.node(ctx, 0)?;
        let mut version = u8_at(&node.data, 0x1C)?;
        if version <= hash::TEA && ctx.vol.sb.unsigned_hash {
            version = version.saturating_add(hash::UNSIGNED);
        }
        let depth = usize::from(u8_at(&node.data, 0x1E)?);
        if depth > Self::max_depth(ctx) {
            return Err(invalid("htree depth", depth as u64));
        }
        Ok((node, depth, version))
    }

    fn child_node(&self, ctx: &Ctx<'_>, above: &Step) -> Result<Node> {
        let next = above.child()?;
        if next == 0 || next >= self.blocks(ctx)? {
            return Err(invalid("htree block number", next));
        }
        self.node(ctx, next)
    }

    /// The way down to the first leaf that can hold names hashing to `major`.
    fn probe(&self, ctx: &Ctx<'_>, root: Node, depth: usize, major: u32) -> Result<Vec<Step>> {
        let step = |node: Node| {
            let taken = node
                .entries
                .partition_point(|e| e.0 <= major)
                .saturating_sub(1);
            Step { node, taken }
        };
        let mut path = vec![step(root)];
        for _ in 0..depth {
            let above = path.last().ok_or_else(|| other("folder index path"))?;
            let node = self.child_node(ctx, above)?;
            path.push(step(node));
        }
        Ok(path)
    }

    /// Moves `path` to the next leaf, if that one continues the hash `major`.
    fn next(&self, ctx: &Ctx<'_>, path: &mut [Step], major: u32) -> Result<bool> {
        let mut up = path.len();
        loop {
            let Some(i) = up.checked_sub(1) else {
                return Ok(false);
            };
            up = i;
            let Some(step) = path.get_mut(i) else {
                return Ok(false);
            };
            if let Some(&(h, _)) = step.node.entries.get(step.taken.saturating_add(1)) {
                // The lowest bit of a boundary says the hash runs on.
                if h > (major | 1) {
                    return Ok(false);
                }
                step.taken = step.taken.saturating_add(1);
                break;
            }
        }
        for i in up.saturating_add(1)..path.len() {
            let above = path
                .get(i.saturating_sub(1))
                .ok_or_else(|| other("folder index path"))?;
            let node = self.child_node(ctx, above)?;
            if let Some(slot) = path.get_mut(i) {
                *slot = Step { node, taken: 0 };
            }
        }
        Ok(true)
    }

    /// Walks the whole index, every block used once, and returns the leaves.
    fn index_leaves(&self, ctx: &Ctx<'_>) -> Result<Vec<u64>> {
        let count = self.blocks(ctx)?;
        let (root, depth, _) = self.root(ctx)?;
        let mut seen = BTreeSet::new();
        let mut level: Vec<Node> = vec![root];
        for below in (0..=depth).rev() {
            let mut next = Vec::new();
            let mut leaves = Vec::new();
            for node in &level {
                for &(_, child) in &node.entries {
                    let child = u64::from(child);
                    if child == 0 || child >= count || !seen.insert(child) {
                        return Err(invalid("htree block number", child));
                    }
                    if below == 0 {
                        leaves.push(child);
                    } else {
                        next.push(self.node(ctx, child)?);
                    }
                }
            }
            if below == 0 {
                return Ok(leaves);
            }
            level = next;
        }
        Err(other("folder index"))
    }

    // The whole folder.

    fn leaves(&self, ctx: &Ctx<'_>) -> Result<Vec<u64>> {
        if self.is_hashed() {
            self.index_leaves(ctx)
        } else {
            Ok((0..self.blocks(ctx)?).collect())
        }
    }

    /// The areas of an inline folder: start and end within its bytes.
    fn areas(data: &[u8]) -> Result<Vec<(usize, usize)>> {
        if data.len() < INLINE_SECOND || !data.len().is_multiple_of(4) {
            return Err(invalid("inline folder size", data.len() as u64));
        }
        let mut out = vec![(INLINE_FIRST, INLINE_SECOND)];
        if data.len() > INLINE_SECOND {
            out.push((INLINE_SECOND, data.len()));
        }
        Ok(out)
    }

    /// Checks the folder's shape, once, before its first change: an inline
    /// folder's records; otherwise that no block is missing or used twice, the
    /// whole index, and `.` and `..`. A block of names is checked whenever it is
    /// read, so none is changed unchecked.
    pub fn check(&mut self, ctx: &Ctx<'_>) -> Result<()> {
        if self.checked {
            return Ok(());
        }
        if self.is_inline() {
            let data = self.file.inline_bytes()?;
            for (from, to) in Self::areas(&data)? {
                records(ctx, slice(&data, from, to.saturating_sub(from))?)?;
            }
        } else {
            let count = self.blocks(ctx)?;
            let mut next = 0u64;
            let mut homes = Vec::new();
            for run in self.file.runs(ctx, 0, count)? {
                if run.lblk != next || run.unwritten {
                    break;
                }
                next = run.end();
                homes.push((run.pblk, run.len));
            }
            if next != count {
                return Err(invalid("a hole or an unwritten block in a folder", next));
            }
            homes.sort_unstable();
            let mut free_from = 0u64;
            for (at, len) in homes {
                if at < free_from {
                    return Err(invalid("a folder block used twice", at));
                }
                free_from = at.saturating_add(len);
            }
            if self.is_hashed() {
                self.index_leaves(ctx)?;
            }
            self.parent_in_blocks(ctx)?;
        }
        self.checked = true;
        Ok(())
    }

    /// The inode `..` names in a folder with blocks, which must begin with `.`
    /// and `..`.
    fn parent_in_blocks(&self, ctx: &Ctx<'_>) -> Result<u32> {
        let data = ctx.txn.read(ctx.vol, self.physical(ctx, 0)?)?.to_vec();
        let dots = le32(&data, 0)? == self.number()
            && le16(&data, 4)? == 12
            && u8_at(&data, 6)? == 1
            && slice(&data, 8, 1)? == b"."
            && u8_at(&data, 18)? == 2
            && slice(&data, 20, 2)? == b"..";
        if !dots {
            return Err(invalid(
                "the first entries of a folder",
                u64::from(self.number()),
            ));
        }
        le32(&data, 12)
    }

    /// Where `name` (or a name that folds equal) is.
    fn locate(&self, ctx: &Ctx<'_>, name: &[u8]) -> Result<Option<Spot>> {
        let key = self.key(name);
        let same = |other: &[u8]| other == name || (self.casefolded() && fold(other) == key);
        let search = |area: &[u8], home: u64| -> Result<Option<Spot>> {
            for r in records(ctx, area)?.iter().filter(|r| r.live()) {
                let found = r.name(area)?;
                if found != b"." && found != b".." && same(found) {
                    return Ok(Some(Spot {
                        home,
                        at: r.at,
                        target: r.target(),
                    }));
                }
            }
            Ok(None)
        };
        if self.is_inline() {
            let data = self.file.inline_bytes()?;
            for (from, to) in Self::areas(&data)? {
                let area = slice(&data, from, to.saturating_sub(from))?;
                if let Some(spot) = search(area, from as u64)? {
                    return Ok(Some(spot));
                }
            }
            return Ok(None);
        }
        let block = |lblk: u64| -> Result<Option<Spot>> {
            let data = self.leaf(ctx, lblk)?;
            search(slice(&data, 0, Self::room(ctx)?)?, lblk)
        };
        if !self.is_hashed() {
            for lblk in 0..self.blocks(ctx)? {
                if let Some(spot) = block(lblk)? {
                    return Ok(Some(spot));
                }
            }
            return Ok(None);
        }
        let (root, depth, version) = self.root(ctx)?;
        let major = self.name_hash(ctx, version, name)?;
        let mut path = self.probe(ctx, root, depth, major)?;
        // Every block of the folder at most once.
        for _ in 0..self.blocks(ctx)? {
            let lblk = path
                .last()
                .ok_or_else(|| other("folder index path"))?
                .child()?;
            if lblk == 0 || lblk >= self.blocks(ctx)? {
                return Err(invalid("htree block number", lblk));
            }
            if let Some(spot) = block(lblk)? {
                return Ok(Some(spot));
            }
            if !self.next(ctx, &mut path, major)? {
                return Ok(None);
            }
        }
        Err(other("a folder index that never ends"))
    }

    /// What `name` names here.
    pub fn find(&self, ctx: &Ctx<'_>, name: &[u8]) -> Result<Option<Target>> {
        Ok(self.locate(ctx, name)?.map(|s| s.target))
    }

    /// Every entry but `.` and `..`.
    pub fn entries(&self, ctx: &Ctx<'_>) -> Result<Vec<(Vec<u8>, Target)>> {
        let mut out = Vec::new();
        if self.is_inline() {
            let data = self.file.inline_bytes()?;
            for (from, to) in Self::areas(&data)? {
                let area = slice(&data, from, to.saturating_sub(from))?;
                for r in records(ctx, area)?.iter().filter(|r| r.live()) {
                    out.push((r.name(area)?.to_vec(), r.target()));
                }
            }
        } else {
            for lblk in self.leaves(ctx)? {
                out.extend(self.listed(ctx, lblk)?);
            }
        }
        out.retain(|(n, _)| n != b"." && n != b"..");
        Ok(out)
    }

    /// The folder `..` names.
    pub fn parent(&self, ctx: &Ctx<'_>) -> Result<u32> {
        if self.is_inline() {
            le32(&self.file.inline_bytes()?, 0)
        } else {
            self.parent_in_blocks(ctx)
        }
    }

    /// Makes `..` name `parent`. The link counts are the caller's.
    pub fn set_parent(&mut self, ctx: &mut Ctx<'_>, parent: u32, now: Timestamp) -> Result<()> {
        if parent == 0 || parent > ctx.vol.sb.inodes {
            return Err(invalid("folder parent", u64::from(parent)));
        }
        self.check(ctx)?;
        if self.is_inline() {
            let mut data = self.file.inline_bytes()?;
            put32(&mut data, 0, parent)?;
            self.keep_inline(&data)?;
        } else if self.is_hashed() {
            let mut root = self.node(ctx, 0)?;
            put32(&mut root.data, 12, parent)?;
            self.put_node(ctx, &root)?;
        } else {
            let mut data = self.leaf(ctx, 0)?;
            put32(&mut data, 12, parent)?;
            self.put_leaf(ctx, 0, data)?;
        }
        self.file.touch(now)
    }

    // Inserting.

    /// Adds `name` naming `target`. The target's link count is the caller's.
    pub fn insert(
        &mut self,
        ctx: &mut Ctx<'_>,
        name: &[u8],
        target: Target,
        now: Timestamp,
    ) -> Result<()> {
        self.valid_name(ctx, name)?;
        if target.inode == 0 || target.inode > ctx.vol.sb.inodes {
            return Err(invalid("folder entry inode", u64::from(target.inode)));
        }
        self.check(ctx)?;
        if self.locate(ctx, name)?.is_some() {
            return Err(Error::AlreadyExists {
                name: String::from_utf8_lossy(name).into_owned(),
            });
        }
        let placed = self.is_inline() && self.insert_inline(ctx, name, target)?;
        if !placed {
            if self.is_inline() {
                self.leave_inline(ctx)?;
            }
            if self.is_hashed() {
                self.insert_hashed(ctx, name, target)?;
            } else {
                self.insert_linear(ctx, name, target)?;
            }
        }
        self.file.touch(now)
    }

    fn keep_inline(&mut self, data: &[u8]) -> Result<()> {
        if self.file.set_inline(data)? {
            Ok(())
        } else {
            Err(other("an inline folder that no longer fits its inode"))
        }
    }

    /// Inserts into the inode itself, growing its second area when there is
    /// room. `false` when the folder has to move to blocks.
    fn insert_inline(&mut self, ctx: &Ctx<'_>, name: &[u8], target: Target) -> Result<bool> {
        let mut data = self.file.inline_bytes()?;
        for (from, to) in Self::areas(&data)? {
            let area = data
                .get_mut(from..to)
                .ok_or_else(|| other("inline folder"))?;
            if place(ctx, area, name, target)? {
                self.keep_inline(&data)?;
                return Ok(true);
            }
        }
        let old = data.len();
        let most = self.file.inline_capacity()? & !3;
        if most < old.saturating_add(TAIL) {
            return Ok(false);
        }
        data.resize(most, 0);
        let area = data
            .get_mut(INLINE_SECOND..)
            .ok_or_else(|| other("inline folder"))?;
        if old == INLINE_SECOND {
            let len = area.len();
            put16(area, 4, len)?;
        } else {
            let before = old.saturating_sub(INLINE_SECOND);
            let head = area.get(..before).ok_or_else(|| other("inline folder"))?;
            let last = records(ctx, head)?
                .last()
                .copied()
                .ok_or_else(|| other("inline folder"))?;
            let len = area.len().saturating_sub(last.at);
            put16(area, last.at.saturating_add(4), len)?;
        }
        if !place(ctx, area, name, target)? {
            return Ok(false);
        }
        self.file.set_inline(&data)
    }

    /// Moves an inline folder into its first block.
    fn leave_inline(&mut self, ctx: &mut Ctx<'_>) -> Result<()> {
        let data = self.file.inline_bytes()?;
        let number = self.number();
        let parent = le32(&data, 0)?;
        let dir = |inode| Target {
            inode,
            file_type: FT_DIR,
        };
        let mut items = vec![(b".".to_vec(), dir(number)), (b"..".to_vec(), dir(parent))];
        items.extend(self.entries(ctx)?);
        // Fails before anything changes when one block cannot take them.
        let block = Self::leaf_of(ctx, &items)?;
        self.file.drop_inline(ctx)?;
        let lblk = self.file.append_block(ctx)?;
        self.put_leaf(ctx, lblk, block)
    }

    fn insert_linear(&mut self, ctx: &mut Ctx<'_>, name: &[u8], target: Target) -> Result<()> {
        let room = Self::room(ctx)?;
        let count = self.blocks(ctx)?;
        for lblk in 0..count {
            let mut data = self.leaf(ctx, lblk)?;
            let area = data.get_mut(..room).ok_or_else(|| other("folder block"))?;
            if place(ctx, area, name, target)? {
                return self.put_leaf(ctx, lblk, data);
            }
        }
        let sb = &ctx.vol.sb;
        if count == 1 && sb.has_compat(compat::DIR_INDEX) && sb.def_hash_version <= hash::TEA {
            self.build_index(ctx)?;
            return self.insert_hashed(ctx, name, target);
        }
        let block = Self::leaf_of(ctx, &[(name.to_vec(), target)])?;
        let lblk = self.file.append_block(ctx)?;
        self.put_leaf(ctx, lblk, block)
    }

    /// Turns a full one-block folder into a hashed one: the names move to a
    /// second block and the first becomes the index root.
    fn build_index(&mut self, ctx: &mut Ctx<'_>) -> Result<()> {
        let parent = self.parent_in_blocks(ctx)?;
        let mut items = self.listed(ctx, 0)?;
        items.retain(|(n, _)| n != b"." && n != b"..");
        let block = Self::leaf_of(ctx, &items)?;
        let lblk = self.file.append_block(ctx)?;
        self.put_leaf(ctx, lblk, block)?;
        let bs = to_usize(ctx.vol.block_len())?;
        let mut data = vec![0u8; bs];
        let dir = |inode| Target {
            inode,
            file_type: FT_DIR,
        };
        write_record(ctx, &mut data, 0, 12, b".", dir(self.number()))?;
        write_record(
            ctx,
            &mut data,
            12,
            bs.saturating_sub(12),
            b"..",
            dir(parent),
        )?;
        put(&mut data, 0x1C, &[ctx.vol.sb.def_hash_version, 8, 0, 0])?;
        let flags_now = self.file.ino.flags();
        self.file.ino.set_flags(flags_now | flags::INDEX)?;
        let first = u32::try_from(lblk).map_err(|_| other("folder block number"))?;
        self.put_node(
            ctx,
            &Node {
                lblk: 0,
                at: ROOT_AT,
                entries: vec![(0, first)],
                data,
            },
        )
    }

    fn insert_hashed(&mut self, ctx: &mut Ctx<'_>, name: &[u8], target: Target) -> Result<()> {
        let room = Self::room(ctx)?;
        for _ in 0..ROUNDS {
            let (root, depth, version) = self.root(ctx)?;
            let major = self.name_hash(ctx, version, name)?;
            let mut path = self.probe(ctx, root, depth, major)?;
            let bottom = path.last().ok_or_else(|| other("folder index path"))?;
            let lblk = bottom.child()?;
            if lblk == 0 || lblk >= self.blocks(ctx)? {
                return Err(invalid("htree block number", lblk));
            }
            let mut data = self.leaf(ctx, lblk)?;
            let area = data.get_mut(..room).ok_or_else(|| other("folder block"))?;
            if place(ctx, area, name, target)? {
                return self.put_leaf(ctx, lblk, data);
            }
            if bottom.node.entries.len() >= Self::index_room(ctx, bottom.node.at)? {
                self.grow_index(ctx, &mut path)?;
                continue;
            }
            let (boundary, runs_on, new) = self.split_leaf(ctx, version, lblk)?;
            let bottom = path.last_mut().ok_or_else(|| other("folder index path"))?;
            let number = u32::try_from(new).map_err(|_| other("folder block number"))?;
            let after = bottom.taken.saturating_add(1);
            if after > bottom.node.entries.len() {
                return Err(other("folder index path"));
            }
            bottom
                .node
                .entries
                .insert(after, (boundary | u32::from(runs_on), number));
            self.put_node(ctx, &bottom.node)?;
            let into = if major >= boundary { new } else { lblk };
            let mut data = self.leaf(ctx, into)?;
            let area = data.get_mut(..room).ok_or_else(|| other("folder block"))?;
            if place(ctx, area, name, target)? {
                return self.put_leaf(ctx, into, data);
            }
        }
        Err(Error::NoSpace {
            needed: 1,
            free: 0,
            what: "folder full",
        })
    }

    /// Moves the upper half (by hash) of a full leaf into a new block. Returns
    /// the first hash that moved, whether names with that hash stayed behind,
    /// and the new block.
    fn split_leaf(
        &mut self,
        ctx: &mut Ctx<'_>,
        version: u8,
        lblk: u64,
    ) -> Result<(u32, bool, u64)> {
        let mut items = Vec::new();
        for (name, target) in self.listed(ctx, lblk)? {
            items.push((self.name_hash(ctx, version, &name)?, name, target));
        }
        let count = items.len();
        if count < 2 {
            return Err(invalid("a full folder block with one name", count as u64));
        }
        items.sort_by_key(|i| i.0);
        // Half by size, counted from the top.
        let half = to_usize(ctx.vol.block_len())? / 2;
        let mut size = 0usize;
        let mut moved = 0usize;
        let mut stopped = false;
        for (_, name, _) in items.iter().rev() {
            let s = needed(name.len());
            if size.saturating_add(s / 2) > half {
                stopped = true;
                break;
            }
            size = size.saturating_add(s);
            moved = moved.saturating_add(1);
        }
        let split = if stopped && count.saturating_sub(moved) > 1 {
            count.saturating_sub(moved)
        } else {
            count / 2
        }
        .clamp(1, count.saturating_sub(1));
        let boundary = items.get(split).map_or(0, |i| i.0);
        let runs_on = items.get(split.saturating_sub(1)).map(|i| i.0) == Some(boundary);
        let mut low: Vec<(Vec<u8>, Target)> = items.into_iter().map(|(_, n, t)| (n, t)).collect();
        let high = low.split_off(split);
        let high = Self::leaf_of(ctx, &high)?;
        let low = Self::leaf_of(ctx, &low)?;
        let new = self.file.append_block(ctx)?;
        self.put_leaf(ctx, new, high)?;
        self.put_leaf(ctx, lblk, low)?;
        Ok((boundary, runs_on, new))
    }

    /// Makes room in the index above a full leaf: splits the highest full index
    /// block under one that still has room, or puts a new level under the root.
    fn grow_index(&mut self, ctx: &mut Ctx<'_>, path: &mut [Step]) -> Result<()> {
        let mut spare = None;
        for (i, step) in path.iter().enumerate() {
            if step.node.entries.len() < Self::index_room(ctx, step.node.at)? {
                spare = Some(i);
            }
        }
        let Some(upper) = spare else {
            let depth = path.len().saturating_sub(1);
            if depth >= Self::max_depth(ctx) {
                return Err(Error::NoSpace {
                    needed: 1,
                    free: 0,
                    what: "folder index full",
                });
            }
            let new = self.file.append_block(ctx)?;
            let root = &mut path
                .first_mut()
                .ok_or_else(|| other("folder index path"))?
                .node;
            let below = Self::blank_node(ctx, new, std::mem::take(&mut root.entries))?;
            let number = u32::try_from(new).map_err(|_| other("folder block number"))?;
            root.entries = vec![(0, number)];
            let levels =
                u8::try_from(depth.saturating_add(1)).map_err(|_| other("folder depth"))?;
            put(&mut root.data, 0x1E, &[levels])?;
            self.put_node(ctx, &below)?;
            return self.put_node(ctx, root);
        };
        let new = self.file.append_block(ctx)?;
        let (above, under) = path.split_at_mut(upper.saturating_add(1));
        let parent = above.last_mut().ok_or_else(|| other("folder index path"))?;
        let full = &mut under
            .first_mut()
            .ok_or_else(|| other("folder index path"))?
            .node;
        let mut right = full.entries.split_off(full.entries.len() / 2);
        let first = right
            .first_mut()
            .ok_or_else(|| other("folder index split"))?;
        let boundary = first.0;
        first.0 = 0;
        let right = Self::blank_node(ctx, new, right)?;
        let number = u32::try_from(new).map_err(|_| other("folder block number"))?;
        let after = parent.taken.saturating_add(1);
        if after > parent.node.entries.len() {
            return Err(other("folder index path"));
        }
        parent.node.entries.insert(after, (boundary, number));
        self.put_node(ctx, &right)?;
        self.put_node(ctx, full)?;
        self.put_node(ctx, &parent.node)
    }

    // Removing.

    /// Takes `name` out and returns what it named. Emptied blocks stay. Link
    /// counts are the caller's.
    pub fn remove(&mut self, ctx: &mut Ctx<'_>, name: &[u8], now: Timestamp) -> Result<Target> {
        self.valid_name(ctx, name)?;
        self.check(ctx)?;
        let spot = self.locate(ctx, name)?.ok_or_else(|| Error::NotFound {
            node: u64::from(self.number()),
        })?;
        if self.is_inline() {
            let mut data = self.file.inline_bytes()?;
            let from = to_usize(spot.home)?;
            let to = if from == INLINE_FIRST {
                INLINE_SECOND
            } else {
                data.len()
            };
            let area = data
                .get_mut(from..to)
                .ok_or_else(|| other("inline folder"))?;
            delete(ctx, area, spot.at)?;
            self.keep_inline(&data)?;
        } else {
            let mut data = self.leaf(ctx, spot.home)?;
            let room = Self::room(ctx)?;
            let area = data.get_mut(..room).ok_or_else(|| other("folder block"))?;
            delete(ctx, area, spot.at)?;
            self.put_leaf(ctx, spot.home, data)?;
        }
        self.file.touch(now)?;
        Ok(spot.target)
    }

    // Subfolders.

    /// Counts the `..` of a new subfolder. A hashed folder with `dir_nlink`
    /// stops counting past the format's limit and says 1.
    pub fn add_subfolder(&mut self, ctx: &Ctx<'_>) -> Result<()> {
        let links = self.file.ino.links();
        if links == 1 {
            return Ok(());
        }
        let next = links.saturating_add(1);
        if next <= LINK_MAX {
            self.file.ino.set_links(next)
        } else if self.is_hashed() && ctx.vol.sb.has_ro(ro_compat::DIR_NLINK) {
            self.file.ino.set_links(1)
        } else {
            Err(Error::NoSpace {
                needed: 1,
                free: 0,
                what: "too many links",
            })
        }
    }

    /// Uncounts the `..` of a subfolder that left.
    pub fn drop_subfolder(&mut self) -> Result<()> {
        let links = self.file.ino.links();
        if links > 2 {
            self.file.ino.set_links(links.saturating_sub(1))?;
        }
        Ok(())
    }

    /// Makes a new empty folder `name` in this one and returns its inode.
    pub fn make_folder(
        &mut self,
        ctx: &mut Ctx<'_>,
        name: &[u8],
        new: &NewFolder,
        now: Timestamp,
    ) -> Result<u32> {
        self.valid_name(ctx, name)?;
        self.check(ctx)?;
        if self.locate(ctx, name)?.is_some() {
            return Err(Error::AlreadyExists {
                name: String::from_utf8_lossy(name).into_owned(),
            });
        }
        let number = ctx
            .alloc
            .alloc_inode(ctx.vol, ctx.txn, self.number(), true)?;
        let mode = 0o040_000 | (new.mode & 0o7777);
        let mut ino = WInode::fresh(ctx.vol, number, mode, new.generation, now)?;
        ino.set_links(2)?;
        ino.set_owner(new.uid, new.gid)?;
        ino.inherit_project(self.inode())?;
        if self.casefolded() {
            let f = ino.flags();
            ino.set_flags(f | flags::CASEFOLD)?;
        }
        let mut child = Self::over(File::create(ctx, ino)?);
        child.fill_new(ctx, self.number())?;
        child.finish(ctx)?;
        self.insert(
            ctx,
            name,
            Target {
                inode: number,
                file_type: FT_DIR,
            },
            now,
        )?;
        self.add_subfolder(ctx)?;
        Ok(number)
    }

    /// Gives a new folder its `.` and `..`: inside the inode where the volume
    /// keeps small things there, otherwise in a block.
    fn fill_new(&mut self, ctx: &mut Ctx<'_>, parent: u32) -> Result<()> {
        if ctx.vol.sb.has_incompat(incompat::INLINE_DATA) {
            let mut data = vec![0u8; INLINE_SECOND];
            put32(&mut data, 0, parent)?;
            put16(&mut data, 8, INLINE_SECOND.saturating_sub(INLINE_FIRST))?;
            if self.file.start_inline(&data)? {
                return Ok(());
            }
        }
        let dir = |inode| Target {
            inode,
            file_type: FT_DIR,
        };
        let items = [
            (b".".to_vec(), dir(self.number())),
            (b"..".to_vec(), dir(parent)),
        ];
        let block = Self::leaf_of(ctx, &items)?;
        let lblk = self.file.append_block(ctx)?;
        self.put_leaf(ctx, lblk, block)
    }
}

/// What a new folder is given.
#[derive(Debug, Clone, Copy)]
pub(crate) struct NewFolder {
    /// Permission bits; the type bits are set here.
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub generation: u32,
}
