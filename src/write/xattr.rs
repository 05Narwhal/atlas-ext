// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Extended attributes written: `user.*`, `trusted.*`, `security.*` and the
//! two POSIX ACLs in the form ext stores them.
//!
//! An attribute goes into the inode's own attribute area when it fits there and
//! into the inode's one block of attributes when it does not, as Linux does. The
//! block has a 32-byte header (magic, owner count, block count, hash of the
//! entries' hashes, checksum), entries sorted by namespace, name length and
//! name, each with the hash of its name and value, and the values packed down
//! from the end of the block. All of that was measured on blocks the kernel
//! wrote (`design/y4-writers.md`, "E5, seventh session").
//!
//! A block that more than one inode names is never changed: the changed copy
//! goes into a new block, the old block loses an owner and the inode names the
//! new one. Values kept in inodes of their own are not written, and an item that
//! has one is refused rather than guessed at.

use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::fs::Timestamp;

use super::Ctx;
use super::alloc::Purpose;
use super::ibody::{self, Entry, entry_len, pad};
use super::inode::WInode;
use super::ops::{CTIME, ROOT, drop_attribute_block, not_locked, refuse};
use super::session::Session;
use crate::bytes::{invalid, le16, le32, other, slice, to_usize, u8_at};
use crate::crc::crc32c;

const MAGIC: u32 = 0xEA02_0000;
/// The header of an attribute block.
pub(crate) const HEADER: usize = 32;
/// The most a value may hold (Linux's `XATTR_SIZE_MAX`).
pub(crate) const MAX_VALUE: usize = 1 << 16;
/// The longest name Linux takes, namespace included.
const MAX_NAME: usize = 255;
/// Attribute entries one area or block may hold at most.
const MAX_ENTRIES: usize = 4096;

pub(crate) const USER: u8 = 1;
pub(crate) const ACL_ACCESS: u8 = 2;
pub(crate) const ACL_DEFAULT: u8 = 3;
pub(crate) const TRUSTED: u8 = 4;
pub(crate) const SECURITY: u8 = 6;

/// The namespace index and the name proper of `full`, or why it is not one
/// this writer keeps.
pub(crate) fn split(full: &str) -> Result<(u8, Vec<u8>)> {
    if full.len() > MAX_NAME || full.contains('\0') {
        return Err(Error::InvalidName {
            reason: "an attribute name is 255 bytes at most, with no NUL".into(),
        });
    }
    match full {
        "system.posix_acl_access" => return Ok((ACL_ACCESS, Vec::new())),
        "system.posix_acl_default" => return Ok((ACL_DEFAULT, Vec::new())),
        _ => {}
    }
    for (prefix, index) in [
        ("user.", USER),
        ("trusted.", TRUSTED),
        ("security.", SECURITY),
    ] {
        if let Some(rest) = full.strip_prefix(prefix) {
            if rest.is_empty() {
                return Err(refuse("an attribute needs a name after its namespace"));
            }
            return Ok((index, rest.as_bytes().to_vec()));
        }
    }
    Err(Error::Unsupported(
        "attributes outside user, trusted, security and the POSIX ACLs".into(),
    ))
}

/// Whether `value` is an ACL in the form ext stores: a version word of 1, then
/// entries of a tag, a permission word and, for users and groups, an id.
fn judge_acl(value: &[u8]) -> Result<()> {
    let wrong = || Error::Unsupported("an ACL that is not in the form ext stores".into());
    if value.len() < 4 || le32(value, 0)? != 1 {
        return Err(wrong());
    }
    let mut at = 4usize;
    while at < value.len() {
        let step = match le16(value, at)? {
            0x01 | 0x04 | 0x10 | 0x20 => 4usize,
            0x02 | 0x08 => 8usize,
            _ => return Err(wrong()),
        };
        at = at.saturating_add(step);
    }
    if at != value.len() {
        return Err(wrong());
    }
    Ok(())
}

/// The hash of a name and, when the value is in the entry, of the value.
fn entry_hash(e: &Entry) -> u32 {
    let mut hash = 0u32;
    for &c in &e.name {
        hash = (hash << 5) ^ (hash >> 27) ^ u32::from(c);
    }
    if e.inum == 0 && !e.value.is_empty() {
        for word in e.value.chunks(4) {
            let mut w = [0u8; 4];
            for (to, from) in w.iter_mut().zip(word) {
                *to = *from;
            }
            hash = (hash << 16) ^ (hash >> 16) ^ u32::from_le_bytes(w);
        }
    }
    hash
}

/// The hash a block keeps of its entries' hashes: zero as soon as one is.
fn block_hash(entries: &[Entry]) -> u32 {
    let mut hash = 0u32;
    for e in entries {
        if e.hash == 0 {
            return 0;
        }
        hash = (hash << 16) ^ (hash >> 16) ^ e.hash;
    }
    hash
}

/// The checksum of the block `at`, with the checksum field read as zero.
fn block_sum(seed: u32, at: u64, block: &[u8]) -> Result<u32> {
    let c = crc32c(seed, &at.to_le_bytes());
    let c = crc32c(c, slice(block, 0, 16)?);
    let c = crc32c(c, &[0; 4]);
    Ok(crc32c(c, block.get(20..).unwrap_or_default()))
}

/// The checksum a block of attributes should carry (for the tests that damage one).
#[cfg(test)]
pub(crate) fn sum_for_test(seed: u32, at: u64, block: &[u8]) -> u32 {
    block_sum(seed, at, block).unwrap_or(0)
}

fn sort_key(e: &Entry) -> (u8, usize, &[u8]) {
    (e.index, e.name.len(), &e.name)
}

/// What the block of an inode holds.
pub(crate) struct Block {
    pub at: u64,
    pub owners: u32,
    pub entries: Vec<Entry>,
}

/// The entries of a block: the header and the entries are judged, the values
/// must lie inside the block and below the entries.
pub(crate) fn parse_block(block: &[u8], at: u64) -> Result<(u32, Vec<Entry>)> {
    if le32(block, 0)? != MAGIC || le32(block, 8)? != 1 {
        return Err(invalid("extended attribute block header", at));
    }
    let owners = le32(block, 4)?;
    if owners == 0 {
        return Err(invalid("extended attribute block owners", at));
    }
    let mut out = Vec::new();
    let mut places: Vec<(usize, usize)> = Vec::new();
    let mut pos = HEADER;
    while pos.saturating_add(4) <= block.len() && le32(block, pos)? != 0 {
        let name_len = usize::from(u8_at(block, pos)?);
        let index = u8_at(block, pos.saturating_add(1))?;
        let offs = usize::from(le16(block, pos.saturating_add(2))?);
        let inum = le32(block, pos.saturating_add(4))?;
        let size = to_usize(u64::from(le32(block, pos.saturating_add(8))?))?;
        let hash = le32(block, pos.saturating_add(12))?;
        let name = slice(block, pos.saturating_add(16), name_len)?.to_vec();
        let value = if inum == 0 && size != 0 {
            if size > MAX_VALUE {
                return Err(invalid("attribute size", size as u64));
            }
            slice(block, offs, size)?.to_vec()
        } else {
            Vec::new()
        };
        let e = Entry {
            index,
            name,
            value,
            inum,
            size: u32::try_from(size).map_err(|_| other("attribute size"))?,
            hash,
        };
        places.push((offs, if inum == 0 { size } else { 0 }));
        pos = pos.saturating_add(entry_len(&e));
        out.push(e);
        if out.len() > MAX_ENTRIES {
            return Err(invalid("attribute count", MAX_ENTRIES as u64));
        }
    }
    // The values live above the entries and the terminating word.
    let floor = pos.saturating_add(4);
    if places.iter().any(|&(offs, size)| size != 0 && offs < floor) {
        return Err(invalid("attribute value offset", at));
    }
    Ok((owners, out))
}

/// The block `ino` names, judged, or `None` for no block. Refused: a block
/// outside the file space, one with a bad header or checksum, one that holds a
/// value kept in an inode of its own.
pub(crate) fn load_block(ctx: &Ctx<'_>, ino: &WInode) -> Result<Option<Block>> {
    let at = ino.acl_block();
    if at == 0 {
        return Ok(None);
    }
    let vol = ctx.vol;
    let ratio = vol.sb.cluster_ratio.max(1);
    if at < vol.sb.first_data_block
        || at >= vol.sb.blocks
        || at.checked_rem(ratio) != Some(0)
        || ctx.on_structures(at..at.saturating_add(ratio))?
    {
        return Err(invalid("i_file_acl", at));
    }
    let raw = ctx.txn.read(vol, at)?;
    if vol.sb.metadata_csum() && block_sum(vol.sb.csum_seed, at, &raw)? != le32(&raw, 16)? {
        return Err(crate::bytes::bad_sum("ext attribute block", at));
    }
    let (owners, entries) = parse_block(&raw, at)?;
    Ok(Some(Block {
        at,
        owners,
        entries,
    }))
}

/// What is wrong with the attribute blocks the inodes name: `owners` says how
/// many inodes name each block. Looks at the block on the volume, never writes.
pub(crate) fn judge_blocks(
    ctx: &Ctx<'_>,
    owners: &std::collections::BTreeMap<u64, u32>,
) -> Vec<String> {
    let mut problems = Vec::new();
    let vol = ctx.vol;
    let ratio = vol.sb.cluster_ratio.max(1);
    for (&at, &count) in owners {
        let judged = (|| -> Result<Vec<String>> {
            let mut found = Vec::new();
            if at < vol.sb.first_data_block
                || at >= vol.sb.blocks
                || at.checked_rem(ratio) != Some(0)
                || ctx.on_structures(at..at.saturating_add(ratio))?
            {
                found.push("names a block that is not file space".to_owned());
                return Ok(found);
            }
            let raw = ctx.txn.read(vol, at)?;
            if vol.sb.metadata_csum() && block_sum(vol.sb.csum_seed, at, &raw)? != le32(&raw, 16)? {
                found.push("has a wrong checksum".to_owned());
            }
            let (kept, entries) = parse_block(&raw, at)?;
            if kept != count {
                found.push(format!("says {kept} owners, {count} inodes name it"));
            }
            if entries.windows(2).any(|w| {
                matches!((w.first(), w.get(1)), (Some(a), Some(b)) if sort_key(a) > sort_key(b))
            }) {
                found.push("has its entries out of order".to_owned());
            }
            if entries
                .iter()
                .any(|e| e.inum == 0 && e.hash != entry_hash(e))
            {
                found.push("has an entry whose hash is wrong".to_owned());
            }
            if le32(&raw, 12)? != block_hash(&entries) {
                found.push("has a wrong hash of its entries".to_owned());
            }
            Ok(found)
        })();
        match judged {
            Ok(list) => {
                for what in list {
                    problems.push(format!("attribute block {at} {what}"));
                }
            }
            Err(e) => problems.push(format!("attribute block {at}: {e}")),
        }
    }
    problems
}

/// A block holding `entries` with `owners` owners, sorted and hashed, or
/// `None` when they do not fit in `len` bytes.
fn block_bytes(
    len: usize,
    check: Option<(u32, u64)>,
    mut entries: Vec<Entry>,
    owners: u32,
) -> Result<Option<Vec<u8>>> {
    entries.sort_by(|a, b| sort_key(a).cmp(&sort_key(b)));
    for e in &mut entries {
        e.hash = entry_hash(e);
    }
    let mut need = HEADER.saturating_add(4);
    for e in &entries {
        need = need
            .saturating_add(entry_len(e))
            .saturating_add(pad(e.value.len()));
    }
    if need > len {
        return Ok(None);
    }
    let mut buf = vec![0u8; len];
    let put = |buf: &mut [u8], at: usize, bytes: &[u8]| -> Result<()> {
        buf.get_mut(at..at.saturating_add(bytes.len()))
            .ok_or_else(|| other("attribute block"))?
            .copy_from_slice(bytes);
        Ok(())
    };
    put(&mut buf, 0, &MAGIC.to_le_bytes())?;
    put(&mut buf, 4, &owners.to_le_bytes())?;
    put(&mut buf, 8, &1u32.to_le_bytes())?;
    put(&mut buf, 12, &block_hash(&entries).to_le_bytes())?;
    let mut at = HEADER;
    let mut top = len;
    for e in &entries {
        let offs = if e.value.is_empty() {
            0
        } else {
            top = top.saturating_sub(pad(e.value.len()));
            put(&mut buf, top, &e.value)?;
            top
        };
        put(
            &mut buf,
            at,
            &[
                u8::try_from(e.name.len()).map_err(|_| other("attribute name"))?,
                e.index,
            ],
        )?;
        put(
            &mut buf,
            at.saturating_add(2),
            &u16::try_from(offs)
                .map_err(|_| other("attribute offset"))?
                .to_le_bytes(),
        )?;
        put(&mut buf, at.saturating_add(4), &0u32.to_le_bytes())?;
        let size = u32::try_from(e.value.len()).map_err(|_| other("attribute size"))?;
        put(&mut buf, at.saturating_add(8), &size.to_le_bytes())?;
        put(&mut buf, at.saturating_add(12), &e.hash.to_le_bytes())?;
        put(&mut buf, at.saturating_add(16), &e.name)?;
        at = at.saturating_add(entry_len(e));
    }
    if let Some((seed, block)) = check {
        let sum = block_sum(seed, block, &buf)?;
        put(&mut buf, 16, &sum.to_le_bytes())?;
    }
    Ok(Some(buf))
}

/// The sectors one attribute block takes (a whole cluster on `bigalloc`).
pub(crate) fn unit(ctx: &Ctx<'_>) -> u64 {
    ctx.vol
        .sb
        .cluster_ratio
        .max(1)
        .saturating_mul(ctx.vol.block_len() / 512)
}

fn no_room(len: usize) -> Error {
    Error::NoSpace {
        needed: len as u64,
        free: 0,
        what: "attribute block full",
    }
}

fn gone(number: u32) -> Error {
    Error::NoSuchStream {
        node: u64::from(number),
    }
}

/// Everything about an item that attributes are judged against.
struct Item {
    ino: WInode,
    inside: Vec<Entry>,
    block: Option<Block>,
}

fn open_item(ctx: &Ctx<'_>, number: u32) -> Result<Item> {
    if number != ROOT && number < ctx.vol.sb.first_inode {
        return Err(Error::NotFound {
            node: u64::from(number),
        });
    }
    let ino = WInode::load(ctx.vol, ctx.txn, number)?;
    if ino.links() == 0 {
        return Err(Error::NotFound {
            node: u64::from(number),
        });
    }
    not_locked(&ino)?;
    let inside = ibody::parse(ino.tail())?;
    let block = load_block(ctx, &ino)?;
    let own = |e: &Entry| e.inum != 0;
    if inside.iter().any(own) || block.as_ref().is_some_and(|b| b.entries.iter().any(own)) {
        return Err(Error::Unsupported(
            "an item whose attribute values are in inodes of their own".into(),
        ));
    }
    Ok(Item { ino, inside, block })
}

/// Writes what changed: the inode's own area, the block (new, in place or a
/// copy of a shared one), the block count and the change time.
fn finish(
    ctx: &mut Ctx<'_>,
    mut item: Item,
    inside: &[Entry],
    outside: Vec<Entry>,
    now: Timestamp,
) -> Result<()> {
    let area = item.ino.tail().len();
    if ibody::needed(inside) > area {
        return Err(other("attribute area"));
    }
    if inside != item.inside.as_slice() {
        ibody::serialize(item.ino.tail_mut()?, inside)?;
    }
    let sectors = unit(ctx);
    let len = to_usize(ctx.vol.block_len())?;
    let csum = ctx.vol.sb.metadata_csum().then_some(ctx.vol.sb.csum_seed);
    match (item.block.take(), outside.is_empty()) {
        (None, true) => {}
        (Some(_), true) => {
            drop_attribute_block(ctx, &mut item.ino)?;
            let now_sectors = item.ino.sectors().saturating_sub(sectors);
            item.ino.set_sectors(ctx.vol, now_sectors)?;
        }
        (Some(b), false) if b.owners == 1 => {
            let bytes = block_bytes(len, csum.map(|s| (s, b.at)), outside, 1)?
                .ok_or_else(|| no_room(len))?;
            ctx.txn.put(ctx.vol, b.at, bytes)?;
        }
        (old, false) => {
            // A new block: no block yet, or one that other inodes share.
            let goal = ctx.alloc.goal_of(ctx.vol, item.ino.number)?;
            let got = ctx
                .alloc
                .alloc_blocks(ctx.vol, ctx.txn, goal, 1, Purpose::Metadata)?;
            let at = got
                .first()
                .map(|r| r.start)
                .ok_or_else(|| other("attribute block allocation"))?;
            let bytes =
                block_bytes(len, csum.map(|s| (s, at)), outside, 1)?.ok_or_else(|| no_room(len))?;
            ctx.txn.put(ctx.vol, at, bytes)?;
            if old.is_some() {
                // One owner fewer for the shared block; the count of sectors stays.
                drop_attribute_block(ctx, &mut item.ino)?;
            } else {
                let more = item.ino.sectors().saturating_add(sectors);
                item.ino.set_sectors(ctx.vol, more)?;
            }
            item.ino.set_acl_block(at)?;
        }
    }
    item.ino.set_time(CTIME.0, CTIME.1, now)?;
    item.ino.store(ctx.vol, ctx.txn)
}

/// Sets the attribute `name` of `number` to `value`, replacing it.
pub(crate) fn set(
    s: &mut Session,
    number: u32,
    name: &str,
    value: &[u8],
    now: Timestamp,
) -> Result<()> {
    let (index, suffix) = split(name)?;
    if matches!(index, ACL_ACCESS | ACL_DEFAULT) {
        judge_acl(value)?;
    }
    if value.len() > MAX_VALUE {
        return Err(no_room(value.len()));
    }
    s.run(|ctx, _| {
        let item = open_item(ctx, number)?;
        let kind = item.ino.mode() & 0xF000;
        if index == USER && kind != 0x8000 && kind != 0x4000 {
            return Err(Error::Unsupported(
                "user attributes on anything but files and folders".into(),
            ));
        }
        if matches!(index, ACL_DEFAULT) && kind != 0x4000 {
            return Err(Error::Unsupported(
                "a default ACL on anything but a folder".into(),
            ));
        }
        let here = |e: &Entry| e.index == index && e.name == suffix;
        let new = Entry {
            index,
            name: suffix.clone(),
            value: value.to_vec(),
            inum: 0,
            size: u32::try_from(value.len()).map_err(|_| other("attribute size"))?,
            hash: 0,
        };
        let mut inside = item.inside.clone();
        let mut outside: Vec<Entry> = item
            .block
            .as_ref()
            .map(|b| b.entries.clone())
            .unwrap_or_default();
        if let Some(p) = outside.iter().position(here) {
            if outside.get(p).is_some_and(|e| e.value == value) {
                return Ok(());
            }
            outside.remove(p);
            outside.push(new);
        } else {
            let at = inside.iter().position(here);
            if let Some(p) = at
                && inside.get(p).is_some_and(|e| e.value == value)
            {
                return Ok(());
            }
            let mut trial = inside.clone();
            match at {
                Some(p) => {
                    if let Some(slot) = trial.get_mut(p) {
                        *slot = new.clone();
                    }
                }
                None => trial.push(new.clone()),
            }
            if ibody::needed(&trial) <= item.ino.tail().len() {
                inside = trial;
            } else {
                if let Some(p) = at {
                    inside.remove(p);
                }
                outside.push(new);
            }
        }
        finish(ctx, item, &inside, outside, now)
    })
}

/// Removes the attribute `name` of `number`.
pub(crate) fn remove(s: &mut Session, number: u32, name: &str, now: Timestamp) -> Result<()> {
    let (index, suffix) = split(name)?;
    s.run(|ctx, _| {
        let item = open_item(ctx, number)?;
        let here = |e: &Entry| e.index == index && e.name == suffix;
        let mut inside = item.inside.clone();
        let mut outside: Vec<Entry> = item
            .block
            .as_ref()
            .map(|b| b.entries.clone())
            .unwrap_or_default();
        if let Some(p) = inside.iter().position(here) {
            inside.remove(p);
        } else if let Some(p) = outside.iter().position(here) {
            outside.remove(p);
        } else {
            return Err(gone(number));
        }
        finish(ctx, item, &inside, outside, now)
    })
}
