// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Internal quotas (`quota` and `project` features): the usage each user,
//! group and project is charged, kept in the quota files the superblock
//! names, inside the transaction of the change that caused it.
//!
//! Measured (`mke2fs` 1.47.4 and the kernel; `y4-writers.md`, E5 fourth and
//! fifth sessions), clean room. A quota file is a list of 1 KiB quota
//! blocks. Block 0 is the header: magic, version 1, the two grace times,
//! flags, the number of quota blocks, the head of the free-block list and the
//! head of the list of leaves with a free slot. Block 1 is the root of a tree
//! four levels deep: a node is 256 little-endian quota block numbers indexed
//! by the id's byte 3, 2, 1, 0 in turn; the fourth level points at leaves.
//! A leaf is next and previous (leaves with a free slot), the number of
//! entries, then 14 entries of 72 bytes: id, padding, inode hard and soft
//! limit, inodes used, block hard and soft limit, bytes used, two grace
//! times. An unused slot is all zeros.
//!
//! Charged: the root folder and every inode from `s_first_ino` except the
//! quota files and the orphan file, one inode and `i_blocks` x 512 bytes,
//! while the inode bitmap calls it used. The charge is worked out once per
//! transaction at commit by comparing every inode the transaction stored,
//! took or freed with how it was before ([`Quotas::charge`]), so no operation
//! has to know about quotas.
//!
//! Choices: an entry whose usage falls to zero is kept (`e2fsck` accepts it,
//! measured), so entries are never deleted; new quota blocks come from the
//! end of the file, never from its free-block list; limits are not enforced
//! (the program writes as the volume's administrator, whom Linux exempts).

use std::collections::{BTreeMap, BTreeSet};

use atlas_fs_core::error::{Error, Result};

use super::Ctx;
use super::alloc::Allocator;
use super::file::File;
use super::inode::WInode;
use super::txn::Txn;
use crate::Volume;
use crate::bytes::{invalid, le16, le32, other, slice, to_usize};
use crate::inode::Inode;
use crate::sb::{Superblock, ro_compat};

/// The quota kinds, in the order of the superblock's quota inode fields.
pub(crate) const KINDS: [&str; 3] = ["user", "group", "project"];
const MAGIC: [u32; 3] = [0xD9C0_1F11, 0xD9C0_1927, 0xD9C0_3F14];
/// Bytes in a quota block.
const QB: usize = 1024;
const LEAF_HEAD: usize = 16;
const ENTRY: usize = 72;
const PER_LEAF: usize = 14;
const LEVELS: u32 = 4;
const ROOT: u32 = 1;
const H_BLOCKS: usize = 0x14;
const H_FREE_ENTRY: usize = 0x1C;
const L_NEXT: usize = 0;
const L_PREV: usize = 4;
const L_COUNT: usize = 8;
const E_INODES: usize = 24;
const E_BYTES: usize = 48;
/// Quota blocks a file may have (16 GiB): a bound for every walk.
const MAX_BLOCKS: u32 = 1 << 24;

/// What one inode costs: its user, group and project, and its bytes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Charge {
    pub ids: [u32; 3],
    pub bytes: u64,
}

impl Charge {
    pub fn of(inode: &Inode) -> Self {
        Self {
            ids: [inode.uid, inode.gid, inode.projid],
            bytes: inode.sectors.saturating_mul(512),
        }
    }
}

/// The quota file of each kind the volume keeps; 0 for a kind it does not.
pub(crate) fn tracked(sb: &Superblock) -> Result<[u32; 3]> {
    let mut out = [0u32; 3];
    if !sb.has_ro(ro_compat::QUOTA) {
        return Ok(out);
    }
    for (k, slot) in out.iter_mut().enumerate() {
        let n = sb.quota_inodes.get(k).copied().unwrap_or(0);
        if n == 0 || (k == 2 && !sb.has_ro(ro_compat::PROJECT)) {
            continue;
        }
        if n == 2 || n > sb.inodes {
            return Err(invalid("quota inode", u64::from(n)));
        }
        *slot = n;
    }
    let named: Vec<u32> = out.iter().copied().filter(|&n| n != 0).collect();
    let distinct: BTreeSet<u32> = named.iter().copied().collect();
    if distinct.len() != named.len() {
        return Err(other("two quota kinds in one file"));
    }
    Ok(out)
}

/// Whether inode `n` is charged to its owners.
pub(crate) fn charged(sb: &Superblock, n: u32) -> bool {
    n == 2 || (n >= sb.first_inode && n != sb.orphan_file_inode && !sb.quota_inodes.contains(&n))
}

/// The charge of inode `n` as `txn` sees it; `None` when it is free.
fn state(vol: &Volume, alloc: &Allocator, txn: &Txn, n: u32) -> Result<Option<Charge>> {
    if !alloc.inode_in_use(vol, txn, n)? {
        return Ok(None);
    }
    let w = WInode::load(vol, txn, n)?;
    Ok(Some(Charge::of(&Inode::parse(&vol.sb, n, w.raw())?)))
}

fn le64(buf: &[u8], at: usize) -> Result<u64> {
    let lo = u64::from(le32(buf, at)?);
    let hi = u64::from(le32(buf, at.saturating_add(4))?);
    Ok(lo | (hi << 32))
}

fn put(buf: &mut [u8], at: usize, bytes: &[u8]) -> Result<()> {
    buf.get_mut(at..at.saturating_add(bytes.len()))
        .ok_or_else(|| other("quota block"))?
        .copy_from_slice(bytes);
    Ok(())
}

/// The id byte that indexes a node of `level`.
fn index(id: u32, level: u32) -> usize {
    let shift = 8u32.saturating_mul(3u32.saturating_sub(level));
    usize::from(u8::try_from((id >> shift) & 0xFF).unwrap_or(0))
}

fn entry_at(slot: usize) -> usize {
    LEAF_HEAD.saturating_add(slot.saturating_mul(ENTRY))
}

fn entry(leaf: &[u8], slot: usize) -> Result<&[u8]> {
    slice(leaf, entry_at(slot), ENTRY)
}

fn used(e: &[u8]) -> bool {
    e.iter().any(|&b| b != 0)
}

/// Adds a signed change to a count that cannot go below zero.
fn shift(v: u64, by: i128) -> u64 {
    let n = i128::from(v).saturating_add(by).max(0);
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// Where an id is, or where its path stops.
pub(super) enum Found {
    Entry(u32, usize),
    /// The path ends in a leaf that does not hold the id.
    Leaf(u32),
    /// The node at `level` has no pointer for the id.
    Missing {
        node: u32,
        level: u32,
    },
}

/// One quota file, open for reading and changing inside a transaction.
pub(super) struct QFile {
    kind: usize,
    file: File,
    blocks: u32,
    grown: bool,
}

impl QFile {
    pub(super) fn open(ctx: &Ctx<'_>, kind: usize, number: u32) -> Result<Self> {
        let ino = WInode::load(ctx.vol, ctx.txn, number)?;
        let file = File::open_quota(ctx, ino)?;
        let size = file.size();
        let qb = QB as u64;
        if size.checked_rem(qb) != Some(0) || size < qb.saturating_mul(2) {
            return Err(invalid("quota file size", size));
        }
        let blocks = u32::try_from(size.checked_div(qb).unwrap_or(0))
            .ok()
            .filter(|&b| b <= MAX_BLOCKS)
            .ok_or_else(|| invalid("quota file size", size))?;
        let me = Self {
            kind,
            file,
            blocks,
            grown: false,
        };
        let head = me.read(ctx, 0)?;
        let magic = MAGIC.get(kind).copied().unwrap_or(0);
        if le32(&head, 0)? != magic || le32(&head, 4)? != 1 {
            return Err(invalid("quota file magic", u64::from(le32(&head, 0)?)));
        }
        if le32(&head, H_BLOCKS)? != blocks {
            return Err(invalid(
                "quota file blocks",
                u64::from(le32(&head, H_BLOCKS)?),
            ));
        }
        Ok(me)
    }

    pub(super) fn locate(&self, ctx: &Ctx<'_>, q: u32) -> Result<(u64, usize)> {
        if q >= self.blocks {
            return Err(invalid("quota block", u64::from(q)));
        }
        let byte = u64::from(q).saturating_mul(QB as u64);
        let bs = ctx.vol.block_len();
        let lblk = byte.checked_div(bs).unwrap_or(0);
        let at = to_usize(byte.checked_rem(bs).unwrap_or(0))?;
        let p = self
            .file
            .physical(ctx, lblk)?
            .ok_or_else(|| invalid("a hole in a quota file", lblk))?;
        Ok((p, at))
    }

    fn read(&self, ctx: &Ctx<'_>, q: u32) -> Result<Vec<u8>> {
        let (p, at) = self.locate(ctx, q)?;
        ctx.txn.view(ctx.vol, p, |d| Ok(slice(d, at, QB)?.to_vec()))
    }

    fn write(&self, ctx: &mut Ctx<'_>, q: u32, data: &[u8]) -> Result<()> {
        let (p, at) = self.locate(ctx, q)?;
        if data.len() != QB {
            return Err(other("quota block"));
        }
        put(ctx.txn.edit(ctx.vol, p)?, at, data)
    }

    /// A pointer read from the file: a tree block or a leaf, never the
    /// header or the root.
    fn pointer(&self, p: u32) -> Result<u32> {
        if p <= ROOT || p >= self.blocks {
            return Err(invalid("quota tree pointer", u64::from(p)));
        }
        Ok(p)
    }

    pub(super) fn find(&self, ctx: &Ctx<'_>, id: u32) -> Result<Found> {
        let mut node = ROOT;
        for level in 0..LEVELS {
            let blk = self.read(ctx, node)?;
            let p = le32(&blk, index(id, level).saturating_mul(4))?;
            if p == 0 {
                return Ok(Found::Missing { node, level });
            }
            let p = self.pointer(p)?;
            if level.saturating_add(1) == LEVELS {
                let leaf = self.read(ctx, p)?;
                for slot in 0..PER_LEAF {
                    let e = entry(&leaf, slot)?;
                    if used(e) && le32(e, 0)? == id {
                        return Ok(Found::Entry(p, slot));
                    }
                }
                return Ok(Found::Leaf(p));
            }
            node = p;
        }
        Err(other("quota tree"))
    }

    /// A new zeroed quota block at the end of the file.
    fn new_block(&mut self, ctx: &mut Ctx<'_>) -> Result<u32> {
        let q = self.blocks;
        if q >= MAX_BLOCKS {
            return Err(Error::NoSpace {
                needed: 1,
                free: 0,
                what: "quota file full",
            });
        }
        let byte = u64::from(q).saturating_mul(QB as u64);
        let bs = ctx.vol.block_len();
        let (p, fresh) = self
            .file
            .map_staged(ctx, byte.checked_div(bs).unwrap_or(0))?;
        if fresh {
            ctx.txn.put(ctx.vol, p, vec![0u8; to_usize(bs)?])?;
        }
        self.blocks = q.saturating_add(1);
        self.grown = true;
        self.file
            .set_len(u64::from(self.blocks).saturating_mul(QB as u64))?;
        self.write(ctx, q, &[0u8; QB])?;
        let mut head = self.read(ctx, 0)?;
        put(&mut head, H_BLOCKS, &self.blocks.to_le_bytes())?;
        self.write(ctx, 0, &head)?;
        Ok(q)
    }

    fn set_pointer(&self, ctx: &mut Ctx<'_>, node: u32, at: usize, p: u32) -> Result<()> {
        let mut blk = self.read(ctx, node)?;
        put(&mut blk, at.saturating_mul(4), &p.to_le_bytes())?;
        self.write(ctx, node, &blk)
    }

    /// A leaf with a free slot: the head of the free-slot list, or a new
    /// leaf that becomes that list.
    fn leaf_with_room(&mut self, ctx: &mut Ctx<'_>) -> Result<u32> {
        let head = le32(&self.read(ctx, 0)?, H_FREE_ENTRY)?;
        if head != 0 {
            let head = self.pointer(head)?;
            let count = usize::from(le16(&self.read(ctx, head)?, L_COUNT)?);
            if count >= PER_LEAF {
                return Err(invalid(
                    "a full quota leaf on the free list",
                    u64::from(head),
                ));
            }
            return Ok(head);
        }
        let leaf = self.new_block(ctx)?;
        let mut h = self.read(ctx, 0)?;
        put(&mut h, H_FREE_ENTRY, &leaf.to_le_bytes())?;
        self.write(ctx, 0, &h)?;
        Ok(leaf)
    }

    /// Takes a leaf that has become full off the free-slot list.
    fn unlist(&self, ctx: &mut Ctx<'_>, leaf: u32) -> Result<()> {
        let mut blk = self.read(ctx, leaf)?;
        let next = le32(&blk, L_NEXT)?;
        let prev = le32(&blk, L_PREV)?;
        if prev == 0 {
            let mut h = self.read(ctx, 0)?;
            if le32(&h, H_FREE_ENTRY)? == leaf {
                put(&mut h, H_FREE_ENTRY, &next.to_le_bytes())?;
                self.write(ctx, 0, &h)?;
            }
        } else {
            let prev = self.pointer(prev)?;
            let mut pb = self.read(ctx, prev)?;
            if le32(&pb, L_NEXT)? == leaf {
                put(&mut pb, L_NEXT, &next.to_le_bytes())?;
                self.write(ctx, prev, &pb)?;
            }
        }
        if next != 0 {
            let next = self.pointer(next)?;
            let mut nb = self.read(ctx, next)?;
            put(&mut nb, L_PREV, &prev.to_le_bytes())?;
            self.write(ctx, next, &nb)?;
        }
        put(&mut blk, L_NEXT, &0u32.to_le_bytes())?;
        put(&mut blk, L_PREV, &0u32.to_le_bytes())?;
        self.write(ctx, leaf, &blk)
    }

    /// The entry for `id`, made when there is none.
    fn insert(&mut self, ctx: &mut Ctx<'_>, id: u32) -> Result<(u32, usize)> {
        let leaf = match self.find(ctx, id)? {
            Found::Entry(l, s) => return Ok((l, s)),
            Found::Leaf(l) => l,
            Found::Missing { node, level } => {
                let leaf = self.leaf_with_room(ctx)?;
                let mut parent = node;
                let mut lvl = level;
                while lvl.saturating_add(1) < LEVELS {
                    let n = self.new_block(ctx)?;
                    self.set_pointer(ctx, parent, index(id, lvl), n)?;
                    parent = n;
                    lvl = lvl.saturating_add(1);
                }
                self.set_pointer(ctx, parent, index(id, lvl), leaf)?;
                leaf
            }
        };
        let mut blk = self.read(ctx, leaf)?;
        let count = usize::from(le16(&blk, L_COUNT)?);
        let slot = (0..PER_LEAF)
            .find(|&s| entry(&blk, s).is_ok_and(|e| !used(e)))
            .filter(|_| count < PER_LEAF)
            .ok_or_else(|| invalid("a full quota leaf", u64::from(leaf)))?;
        put(&mut blk, entry_at(slot), &id.to_le_bytes())?;
        let count = count.saturating_add(1);
        put(
            &mut blk,
            L_COUNT,
            &u16::try_from(count).unwrap_or(0).to_le_bytes(),
        )?;
        self.write(ctx, leaf, &blk)?;
        if count == PER_LEAF {
            self.unlist(ctx, leaf)?;
        }
        Ok((leaf, slot))
    }

    /// Changes the usage of `id` by `inodes` and `bytes`.
    fn apply(&mut self, ctx: &mut Ctx<'_>, id: u32, inodes: i128, bytes: i128) -> Result<()> {
        let (leaf, slot) = match self.find(ctx, id)? {
            Found::Entry(l, s) => (l, s),
            // Nothing to give back from an id that was never charged.
            _ if inodes <= 0 && bytes <= 0 => return Ok(()),
            _ => self.insert(ctx, id)?,
        };
        let mut blk = self.read(ctx, leaf)?;
        let at = entry_at(slot);
        let i = shift(le64(&blk, at.saturating_add(E_INODES))?, inodes);
        let b = shift(le64(&blk, at.saturating_add(E_BYTES))?, bytes);
        put(&mut blk, at.saturating_add(E_INODES), &i.to_le_bytes())?;
        put(&mut blk, at.saturating_add(E_BYTES), &b.to_le_bytes())?;
        if !used(entry(&blk, slot)?) {
            // All zeros reads as a free slot: id 0 would vanish from its leaf.
            return Err(Error::Unsupported(
                format!(
                    "the last item charged to {} id 0 on a volume with quotas",
                    KINDS.get(self.kind).copied().unwrap_or("quota")
                )
                .into(),
            ));
        }
        self.write(ctx, leaf, &blk)
    }

    fn finish(self, ctx: &mut Ctx<'_>) -> Result<()> {
        if self.grown {
            self.file.finish(ctx)?;
        }
        Ok(())
    }

    /// Every entry's usage, after a walk that judges the file's shape: no
    /// node reached twice, nodes and leaves apart, every pointer inside the
    /// file, every entry where its id's path leads, the counts right, the
    /// free-slot list a chain of leaves with room.
    pub(super) fn usage(&self, ctx: &Ctx<'_>) -> Result<BTreeMap<u32, (u64, u64)>> {
        let mut nodes: BTreeSet<u32> = BTreeSet::new();
        let mut path_leaf: BTreeMap<u32, u32> = BTreeMap::new();
        let mut todo: Vec<(u32, u32, u32)> = vec![(ROOT, 0, 0)];
        nodes.insert(ROOT);
        while let Some((node, level, prefix)) = todo.pop() {
            let blk = self.read(ctx, node)?;
            for i in 0..256u32 {
                let at = to_usize(u64::from(i).saturating_mul(4))?;
                let p = le32(&blk, at)?;
                if p == 0 {
                    continue;
                }
                let p = self.pointer(p)?;
                let id = (prefix << 8) | i;
                if level.saturating_add(1) == LEVELS {
                    path_leaf.insert(id, p);
                } else {
                    if !nodes.insert(p) {
                        return Err(invalid("a quota tree node reached twice", u64::from(p)));
                    }
                    todo.push((p, level.saturating_add(1), id));
                }
            }
        }
        let leaves: BTreeSet<u32> = path_leaf.values().copied().collect();
        if leaves.iter().any(|l| nodes.contains(l)) {
            return Err(other("a quota block that is both node and leaf"));
        }
        let mut out = BTreeMap::new();
        for &leaf in &leaves {
            let blk = self.read(ctx, leaf)?;
            let mut n = 0usize;
            for slot in 0..PER_LEAF {
                let e = entry(&blk, slot)?;
                if !used(e) {
                    continue;
                }
                n = n.saturating_add(1);
                let id = le32(e, 0)?;
                if path_leaf.get(&id) != Some(&leaf) {
                    return Err(invalid("a quota entry off its path", u64::from(id)));
                }
                let usage = (le64(e, E_INODES)?, le64(e, E_BYTES)?);
                if out.insert(id, usage).is_some() {
                    return Err(invalid("a quota id twice", u64::from(id)));
                }
            }
            if usize::from(le16(&blk, L_COUNT)?) != n {
                return Err(invalid("quota leaf entries", u64::from(leaf)));
            }
        }
        for (id, leaf) in &path_leaf {
            // id 0's entry may be all zeros only if nothing is charged to it.
            if *id != 0 && !out.contains_key(id) {
                return Err(invalid("a quota path without its entry", u64::from(*leaf)));
            }
        }
        // The free-slot list.
        let mut at = le32(&self.read(ctx, 0)?, H_FREE_ENTRY)?;
        let mut prev = 0u32;
        let mut seen = BTreeSet::new();
        while at != 0 {
            let leaf = self.pointer(at)?;
            if !leaves.contains(&leaf) || !seen.insert(leaf) {
                return Err(invalid("quota free-slot list", u64::from(leaf)));
            }
            let blk = self.read(ctx, leaf)?;
            if usize::from(le16(&blk, L_COUNT)?) >= PER_LEAF || le32(&blk, L_PREV)? != prev {
                return Err(invalid("quota free-slot list", u64::from(leaf)));
            }
            prev = leaf;
            at = le32(&blk, L_NEXT)?;
        }
        Ok(out)
    }
}

/// The volume's quota files, for the write side.
pub(crate) struct Quotas {
    files: [u32; 3],
}

impl Quotas {
    /// The quota files of the volume, each judged whole before anything is
    /// written; `None` when the volume keeps no quotas.
    pub fn open(ctx: &Ctx<'_>) -> Result<Option<Self>> {
        let files = tracked(&ctx.vol.sb)?;
        if files.iter().all(|&n| n == 0) {
            return Ok(None);
        }
        for (k, &n) in files.iter().enumerate() {
            if n != 0 {
                QFile::open(ctx, k, n)?.usage(ctx)?;
            }
        }
        Ok(Some(Self { files }))
    }

    /// Charges what the transaction changes: every inode it stored, took or
    /// freed, before against after. Stages the quota blocks in the same
    /// transaction; changes nothing else.
    pub fn charge(&self, ctx: &mut Ctx<'_>) -> Result<()> {
        let touched = ctx.txn.touched_inodes();
        if touched.is_empty() {
            return Ok(());
        }
        let before = Txn::new();
        let mut delta: BTreeMap<(usize, u32), (i128, i128)> = BTreeMap::new();
        for n in touched {
            if !charged(&ctx.vol.sb, n) {
                continue;
            }
            let old = state(ctx.vol, ctx.alloc, &before, n)?;
            let new = state(ctx.vol, ctx.alloc, ctx.txn, n)?;
            if old == new {
                continue;
            }
            for (sign, c) in [(-1i128, old), (1i128, new)] {
                let Some(c) = c else { continue };
                for (k, &id) in c.ids.iter().enumerate() {
                    let d = delta.entry((k, id)).or_default();
                    d.0 = d.0.saturating_add(sign);
                    d.1 = d.1.saturating_add(sign.saturating_mul(i128::from(c.bytes)));
                }
            }
        }
        for (k, &number) in self.files.iter().enumerate() {
            if number == 0 {
                continue;
            }
            let changes: Vec<(u32, (i128, i128))> = delta
                .range((k, 0)..=(k, u32::MAX))
                .filter(|(_, d)| d.0 != 0 || d.1 != 0)
                .map(|(&(_, id), &d)| (id, d))
                .collect();
            if changes.is_empty() {
                continue;
            }
            let mut q = QFile::open(ctx, k, number)?;
            for (id, (i, b)) in changes {
                q.apply(ctx, id, i, b)?;
            }
            q.finish(ctx)?;
        }
        Ok(())
    }
}

/// What the app asks before turning writing on: the quota files are judged
/// as the mount will judge them. Reads only.
pub(crate) fn preflight(
    source: std::sync::Arc<dyn atlas_fs_core::io::block::BlockSource>,
) -> Result<()> {
    let sb = crate::superblock(&*source)?;
    if tracked(&sb)?.iter().all(|&n| n == 0) {
        return Ok(());
    }
    let vol = Volume::new(source, sb);
    let alloc = Allocator::open(&vol)?;
    let mut none = Txn::new();
    Quotas::open(&Ctx {
        vol: &vol,
        alloc: &alloc,
        txn: &mut none,
    })
    .map(|_| ())
}

/// What the check finds wrong in the quota files: each file's shape, and
/// its usage against the usage worked out from every charged inode.
pub(crate) fn verify(ctx: &Ctx<'_>) -> Result<Vec<String>> {
    let files = tracked(&ctx.vol.sb)?;
    let mut problems = Vec::new();
    if files.iter().all(|&n| n == 0) {
        return Ok(problems);
    }
    let mut want: [BTreeMap<u32, (u64, u64)>; 3] = Default::default();
    let sb = &ctx.vol.sb;
    let per = sb.inodes_per_group.max(1);
    for g in 0..sb.groups {
        let map = ctx.alloc.inode_bitmap_of(ctx.vol, ctx.txn, g)?;
        for slot in 0..per {
            let byte = map
                .get(to_usize(u64::from(slot / 8))?)
                .copied()
                .unwrap_or(0);
            if byte >> (slot % 8) & 1 == 0 {
                continue;
            }
            let n = u32::try_from(g)
                .ok()
                .and_then(|g| g.checked_mul(per))
                .and_then(|b| b.checked_add(slot.saturating_add(1)))
                .ok_or_else(|| invalid("inode number", g))?;
            if n > sb.inodes || !charged(sb, n) {
                continue;
            }
            let w = WInode::load(ctx.vol, ctx.txn, n)?;
            let c = Charge::of(&Inode::parse(sb, n, w.raw())?);
            for (k, &id) in c.ids.iter().enumerate() {
                if let Some(m) = want.get_mut(k) {
                    let e = m.entry(id).or_default();
                    e.0 = e.0.saturating_add(1);
                    e.1 = e.1.saturating_add(c.bytes);
                }
            }
        }
    }
    for (k, &number) in files.iter().enumerate() {
        if number == 0 {
            continue;
        }
        let kind = KINDS.get(k).copied().unwrap_or("quota");
        let have = match QFile::open(ctx, k, number).and_then(|q| q.usage(ctx)) {
            Ok(h) => h,
            Err(e) => {
                problems.push(format!("{kind} quota file: {e}"));
                continue;
            }
        };
        let empty = BTreeMap::new();
        let want = want.get(k).unwrap_or(&empty);
        let ids: BTreeSet<u32> = have.keys().chain(want.keys()).copied().collect();
        for id in ids {
            let h = have.get(&id).copied().unwrap_or_default();
            let w = want.get(&id).copied().unwrap_or_default();
            if h != w {
                problems.push(format!(
                    "{kind} quota of id {id}: the file says {} inodes and {} bytes, the volume holds {} and {}",
                    h.0, h.1, w.0, w.1
                ));
            }
        }
    }
    Ok(problems)
}
