// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The JBD2 journal, written: one transaction per commit, in ordered mode.
//!
//! The journal is empty between commits, so a transaction always starts at the
//! first block of the log and nothing in it can be older than the volume.
//! What a commit does, with a flush between the steps (the commit order is the
//! crash-safety model):
//!
//! 1. the file data is already on the volume (the caller wrote it first);
//! 2. the revoke blocks, then each descriptor block with the copies it names,
//!    then the journal superblock with `s_start` at the first block of the log
//!    and `s_sequence` at this transaction's number; flush;
//! 3. the commit block; flush. A cut before it leaves a transaction replay
//!    ignores; a cut after it leaves one replay finishes;
//! 4. the checkpoint: every block written to its home place; flush;
//! 5. the journal superblock with `s_start` back at zero and the next
//!    sequence number; flush.
//!
//! The volume's `needs_recovery` flag is set before step 2 of the first commit
//! of a session and cleared after step 5 of the last one: the caller does
//! that (a journal that is not empty without the flag would be wiped by the
//! kernel at mount).
//!
//! All journal fields are big-endian. The field layouts are those of the
//! kernel's documentation of the ext4 journal.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::io::block::{BlockSource, BlockTarget};

use super::txn::Txn;
use crate::Volume;
use crate::bytes::{bad_sum, be32, invalid, limit, other, slice, to_usize, u8_at};
use crate::crc::crc32c;
use crate::inode::flags;
use crate::map::map;
use crate::sb::Superblock;

const MAGIC: u32 = 0xC03B_3998;
const DESCRIPTOR: u32 = 1;
const COMMIT: u32 = 2;
const SUPER_V1: u32 = 3;
const SUPER_V2: u32 = 4;
const REVOKE: u32 = 5;

const COMPAT_CHECKSUM: u32 = 0x1;
const F_REVOKE: u32 = 0x1;
const F_64BIT: u32 = 0x2;
const F_ASYNC_COMMIT: u32 = 0x4;
const F_CSUM_V2: u32 = 0x8;
const F_CSUM_V3: u32 = 0x10;
const F_FAST_COMMIT: u32 = 0x20;

const T_ESCAPE: u32 = 0x1;
const T_SAME_UUID: u32 = 0x2;
const T_LAST: u32 = 0x8;

/// Most blocks of one transaction, the journal's own and the commit block
/// included: a transaction is built in memory.
const MAX_TXN_BLOCKS: u64 = 8192;
/// Longest log taken in.
const MAX_BLOCKS: u64 = 1 << 22;
/// Most separate pieces the journal file may have.
const MAX_SEGS: usize = 1 << 16;
/// Largest single write of the log, in bytes.
const MAX_RUN_BYTES: usize = 1 << 20;

/// What a transaction too large for the log is refused with.
pub(crate) const TOO_BIG: &str = "the changes do not fit one transaction of the journal";

/// Whether `e` is the refusal of a transaction that is too large.
pub(crate) fn is_too_big(e: &Error) -> bool {
    matches!(e, Error::Unsupported(m) if m == TOO_BIG)
}

/// A stretch of the journal file: log blocks `log..log + len` are volume
/// blocks `disk..disk + len`.
#[derive(Debug, Clone, Copy)]
struct Seg {
    log: u64,
    disk: u64,
    len: u64,
}

fn locate(segs: &[Seg], log: u64) -> Result<u64> {
    segs.iter()
        .find(|s| log >= s.log && log < s.log.saturating_add(s.len))
        .map(|s| s.disk.saturating_add(log.saturating_sub(s.log)))
        .ok_or_else(|| other("journal block outside the journal"))
}

fn put32(buf: &mut [u8], at: usize, v: u32) -> Result<()> {
    buf.get_mut(at..at.saturating_add(4))
        .ok_or_else(|| other("journal block"))?
        .copy_from_slice(&v.to_be_bytes());
    Ok(())
}

fn put16(buf: &mut [u8], at: usize, v: u16) -> Result<()> {
    buf.get_mut(at..at.saturating_add(2))
        .ok_or_else(|| other("journal block"))?
        .copy_from_slice(&v.to_be_bytes());
    Ok(())
}

fn put64(buf: &mut [u8], at: usize, v: u64) -> Result<()> {
    buf.get_mut(at..at.saturating_add(8))
        .ok_or_else(|| other("journal block"))?
        .copy_from_slice(&v.to_be_bytes());
    Ok(())
}

fn header(block: &mut [u8], kind: u32, sequence: u32) -> Result<()> {
    put32(block, 0, MAGIC)?;
    put32(block, 4, kind)?;
    put32(block, 8, sequence)
}

/// The journal of a volume, empty, ready for transactions.
pub(super) struct Journal {
    segs: Vec<Seg>,
    block: usize,
    first: u32,
    /// One past the last block of the log.
    end: u32,
    incompat: u32,
    seed: u32,
    /// The journal's block 0, which holds its superblock.
    jsb: Vec<u8>,
    /// The number the next transaction gets.
    sequence: u32,
    /// The last commit time used, in seconds.
    time: u64,
    /// A smaller most-blocks-per-transaction, for tests.
    cap: Option<u64>,
}

impl Journal {
    /// The journal in the volume's journal inode. With `pending_ok` it may
    /// hold transactions (to be recovered); otherwise it must be empty.
    pub fn open(vol: &Volume, pending_ok: bool) -> Result<Self> {
        if vol.sb.journal_inode == 0 {
            return Err(Error::Unsupported("an external journal".into()));
        }
        let inode = vol.inode(vol.sb.journal_inode)?;
        if inode.is(flags::INLINE_DATA) {
            return Err(invalid("journal inode", u64::from(inode.number)));
        }
        let size = u64::from(vol.sb.block_size);
        let blocks = inode.size.checked_div(size).unwrap_or(0).min(MAX_BLOCKS);
        let mut segs: Vec<Seg> = Vec::new();
        let mut at = 0u64;
        while at < blocks {
            if segs.len() >= MAX_SEGS {
                return Err(limit("journal pieces", MAX_SEGS as u64));
            }
            let run = map(vol, &inode, at)?;
            let disk = run.disk.ok_or_else(|| other("hole in the journal"))?;
            let len = run.len.min(blocks.saturating_sub(at)).max(1);
            segs.push(Seg { log: at, disk, len });
            at = at.saturating_add(len);
        }
        let start = segs.first().ok_or_else(|| other("empty journal"))?.disk;
        let block = to_usize(size)?;
        let mut jsb = vec![0u8; block];
        vol.source.read_at(start.saturating_mul(size), &mut jsb)?;
        let kind = be32(&jsb, 4)?;
        if be32(&jsb, 0)? != MAGIC || !(kind == SUPER_V1 || kind == SUPER_V2) {
            return Err(invalid("journal superblock", u64::from(kind)));
        }
        if be32(&jsb, 0xC)? != vol.sb.block_size {
            return Err(invalid("journal block size", u64::from(be32(&jsb, 0xC)?)));
        }
        let max = be32(&jsb, 0x10)?;
        let first = be32(&jsb, 0x14)?;
        let sequence = be32(&jsb, 0x18)?;
        let start_at = be32(&jsb, 0x1C)?;
        if u64::from(max) > blocks || first == 0 || first >= max {
            return Err(invalid("journal length", u64::from(max)));
        }
        let (compat, incompat) = if kind == SUPER_V2 {
            (be32(&jsb, 0x24)?, be32(&jsb, 0x28)?)
        } else {
            (0, 0)
        };
        if be32(&jsb, 0x20)? != 0 {
            return Err(Error::Unsupported(
                "the journal recorded an error: check the volume first".into(),
            ));
        }
        if compat & COMPAT_CHECKSUM != 0 {
            return Err(Error::Unsupported(
                "a journal with the old commit checksum".into(),
            ));
        }
        if incompat & F_FAST_COMMIT != 0 {
            return Err(Error::Unsupported("a journal with fast commits".into()));
        }
        let known = F_REVOKE | F_64BIT | F_ASYNC_COMMIT | F_CSUM_V2 | F_CSUM_V3;
        if incompat & !known != 0 {
            return Err(Error::Unsupported(
                format!("ext journal features {incompat:#x}").into(),
            ));
        }
        if kind == SUPER_V2 && be32(&jsb, 0x40)? > 1 {
            return Err(Error::Unsupported(
                "a journal shared by several volumes".into(),
            ));
        }
        if incompat & F_64BIT == 0 && vol.sb.blocks > u64::from(u32::MAX) {
            return Err(Error::Unsupported(
                "a 32-bit journal on a volume of more than 2^32 blocks".into(),
            ));
        }
        let mut seed = 0;
        if incompat & (F_CSUM_V2 | F_CSUM_V3) != 0 {
            if incompat & F_CSUM_V2 != 0 && incompat & F_CSUM_V3 != 0 {
                return Err(invalid("journal checksum version", u64::from(incompat)));
            }
            if u8_at(&jsb, 0x50)? != 4 {
                return Err(invalid(
                    "journal checksum type",
                    u64::from(u8_at(&jsb, 0x50)?),
                ));
            }
            if super_sum(&jsb)? != be32(&jsb, 0xFC)? {
                return Err(bad_sum("ext journal superblock", 0));
            }
            seed = crc32c(!0, slice(&jsb, 0x30, 16)?);
        }
        if start_at != 0 && !pending_ok {
            return Err(Error::Unsupported(
                "its journal holds changes that are not yet applied".into(),
            ));
        }
        Ok(Self {
            segs,
            block,
            first,
            end: max,
            incompat,
            seed,
            jsb,
            sequence,
            time: 0,
            cap: None,
        })
    }

    fn checksummed(&self) -> bool {
        self.incompat & (F_CSUM_V2 | F_CSUM_V3) != 0
    }

    fn wide(&self) -> bool {
        self.incompat & F_64BIT != 0
    }

    /// Bytes of one tag of a descriptor block.
    fn tag_bytes(&self) -> usize {
        if self.incompat & F_CSUM_V3 != 0 {
            16
        } else {
            let high = if self.wide() { 4 } else { 0 };
            let pad = if self.incompat & F_CSUM_V2 != 0 { 2 } else { 0 };
            8usize.saturating_add(high).saturating_add(pad)
        }
    }

    /// The number the next transaction gets.
    pub fn sequence(&self) -> u32 {
        self.sequence
    }

    /// The most blocks of the log one transaction may take.
    pub fn capacity(&self) -> u64 {
        if let Some(cap) = self.cap {
            return cap;
        }
        u64::from(self.end.saturating_sub(self.first))
            .checked_div(2)
            .unwrap_or(0)
            .min(MAX_TXN_BLOCKS)
    }

    /// The blocks of the log a transaction of `blocks` copies and `revokes`
    /// revoke records takes: the copies, their descriptor blocks, the revoke
    /// blocks and the commit block.
    pub fn cost(&self, blocks: usize, revokes: usize) -> u64 {
        let tail = if self.checksummed() { 4 } else { 0 };
        let tags = self
            .block
            .saturating_sub(12)
            .saturating_sub(tail)
            .saturating_sub(16)
            .checked_div(self.tag_bytes())
            .unwrap_or(1)
            .max(1);
        let width = if self.wide() { 8 } else { 4 };
        let records = self
            .block
            .saturating_sub(16)
            .saturating_sub(tail)
            .checked_div(width)
            .unwrap_or(1)
            .max(1);
        let all = blocks
            .saturating_add(blocks.div_ceil(tags))
            .saturating_add(revokes.div_ceil(records))
            .saturating_add(1);
        all as u64
    }

    /// Whether `txn` fits the log.
    pub fn fits(&self, txn: &Txn) -> bool {
        self.cost(txn.len(), txn.revoked_unwritten().count()) <= self.capacity()
    }

    /// Whether volume block `number` is a block of the journal file.
    pub(super) fn holds(&self, number: u64) -> bool {
        self.segs
            .iter()
            .any(|s| number >= s.disk && number < s.disk.saturating_add(s.len))
    }

    /// The checksum of a descriptor or revoke block goes in its last four bytes.
    fn seal_tail(&self, block: &mut [u8]) -> Result<()> {
        if !self.checksummed() {
            return Ok(());
        }
        let at = block.len().saturating_sub(4);
        block
            .get_mut(at..)
            .ok_or_else(|| other("journal block"))?
            .fill(0);
        let sum = crc32c(self.seed, block);
        put32(block, at, sum)
    }

    fn now(&mut self) -> (u64, u32) {
        let (secs, nanos) = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or((0, 0), |d| (d.as_secs(), d.subsec_nanos()));
        if secs > self.time {
            self.time = secs;
            (secs, nanos)
        } else {
            (self.time, 0)
        }
    }

    /// The commit block of transaction `sequence`.
    fn commit_block(&mut self, sequence: u32) -> Result<Vec<u8>> {
        let mut b = vec![0u8; self.block];
        header(&mut b, COMMIT, sequence)?;
        let (secs, nanos) = self.now();
        put64(&mut b, 0x30, secs)?;
        put32(&mut b, 0x38, nanos)?;
        if self.checksummed() {
            let sum = crc32c(self.seed, &b);
            put32(&mut b, 0x10, sum)?;
        }
        Ok(b)
    }

    /// Writes the journal superblock with the given start and sequence.
    fn write_jsb(&mut self, target: &dyn BlockTarget, start: u32, sequence: u32) -> Result<()> {
        put32(&mut self.jsb, 0x18, sequence)?;
        put32(&mut self.jsb, 0x1C, start)?;
        if self.checksummed() {
            put32(&mut self.jsb, 0xFC, 0)?;
            let sum = super_sum(&self.jsb)?;
            put32(&mut self.jsb, 0xFC, sum)?;
        }
        let at = locate(&self.segs, 0)?.saturating_mul(self.block as u64);
        target.write_at(at, &self.jsb)
    }

    /// Empties the journal: no transaction, the next one numbered `sequence`.
    pub fn reset(&mut self, target: &dyn BlockTarget, sequence: u32) -> Result<()> {
        self.write_jsb(target, 0, sequence)?;
        self.sequence = sequence;
        target.flush()
    }

    /// Commits `txn`: the journal first, then the checkpoint. On an error
    /// nothing more may be written to the volume.
    pub fn commit(&mut self, vol: &Volume, target: &dyn BlockTarget, txn: Txn) -> Result<()> {
        if !self.fits(&txn) {
            return Err(Error::Unsupported(TOO_BIG.into()));
        }
        let sequence = self.sequence;
        let bs = self.block;
        let tail = if self.checksummed() { 4 } else { 0 };
        let tag = self.tag_bytes();
        let uuid = slice(&self.jsb, 0x30, 16)?.to_vec();
        let mut pos = u64::from(self.first);
        let mut out = Out {
            segs: &self.segs,
            bs,
            target,
            buf: Vec::new(),
            disk: 0,
        };

        // Revoke blocks.
        let width = if self.wide() { 8 } else { 4 };
        let per = bs
            .saturating_sub(16)
            .saturating_sub(tail)
            .checked_div(width)
            .unwrap_or(1)
            .max(1);
        let revoked: Vec<u64> = txn.revoked_unwritten().collect();
        for chunk in revoked.chunks(per) {
            let mut b = vec![0u8; bs];
            header(&mut b, REVOKE, sequence)?;
            put32(
                &mut b,
                12,
                u32::try_from(chunk.len().saturating_mul(width).saturating_add(16)).unwrap_or(0),
            )?;
            for (i, &n) in chunk.iter().enumerate() {
                let at = i.saturating_mul(width).saturating_add(16);
                if width == 8 {
                    put64(&mut b, at, n)?;
                } else {
                    put32(
                        &mut b,
                        at,
                        u32::try_from(n).map_err(|_| other("block number"))?,
                    )?;
                }
            }
            self.seal_tail(&mut b)?;
            out.push(pos, &b)?;
            pos = pos.saturating_add(1);
        }

        // Descriptor blocks, each followed by the copies it names.
        let mut staged = txn.blocks().peekable();
        while staged.peek().is_some() {
            let mut desc = vec![0u8; bs];
            header(&mut desc, DESCRIPTOR, sequence)?;
            let mut at = 12usize;
            let mut copies: Vec<Vec<u8>> = Vec::new();
            let mut last = 0usize;
            while let Some(&(home, data)) = staged.peek() {
                let first = copies.is_empty();
                let need = tag.saturating_add(if first { 16 } else { 0 });
                if at.saturating_add(need) > bs.saturating_sub(tail) {
                    break;
                }
                staged.next();
                let mut copy = data.to_vec();
                let mut tflags = if first { 0 } else { T_SAME_UUID };
                if be32(&copy, 0)? == MAGIC {
                    copy.get_mut(..4)
                        .ok_or_else(|| other("journal block"))?
                        .fill(0);
                    tflags |= T_ESCAPE;
                }
                let sum = if self.checksummed() {
                    let c = crc32c(crc32c(self.seed, &sequence.to_be_bytes()), &copy);
                    if self.incompat & F_CSUM_V3 != 0 {
                        c
                    } else {
                        c & 0xFFFF
                    }
                } else {
                    0
                };
                let low = u32::try_from(home & 0xFFFF_FFFF).unwrap_or(0);
                let high = u32::try_from(home >> 32).unwrap_or(0);
                put32(&mut desc, at, low)?;
                if self.incompat & F_CSUM_V3 != 0 {
                    put32(&mut desc, at.saturating_add(4), tflags)?;
                    put32(&mut desc, at.saturating_add(8), high)?;
                    put32(&mut desc, at.saturating_add(12), sum)?;
                } else {
                    put16(
                        &mut desc,
                        at.saturating_add(4),
                        u16::try_from(sum).unwrap_or(0),
                    )?;
                    put16(
                        &mut desc,
                        at.saturating_add(6),
                        u16::try_from(tflags).unwrap_or(0),
                    )?;
                    if self.wide() {
                        put32(&mut desc, at.saturating_add(8), high)?;
                    }
                }
                last = at;
                at = at.saturating_add(tag);
                if first {
                    desc.get_mut(at..at.saturating_add(16))
                        .ok_or_else(|| other("journal block"))?
                        .copy_from_slice(&uuid);
                    at = at.saturating_add(16);
                }
                copies.push(copy);
            }
            // The last tag of the block says so.
            if self.incompat & F_CSUM_V3 != 0 {
                let now = be32(&desc, last.saturating_add(4))? | T_LAST;
                put32(&mut desc, last.saturating_add(4), now)?;
            } else {
                let now = crate::bytes::be16(&desc, last.saturating_add(6))?
                    | u16::try_from(T_LAST).unwrap_or(0);
                put16(&mut desc, last.saturating_add(6), now)?;
            }
            self.seal_tail(&mut desc)?;
            out.push(pos, &desc)?;
            pos = pos.saturating_add(1);
            for copy in &copies {
                out.push(pos, copy)?;
                pos = pos.saturating_add(1);
            }
        }
        drop(staged);
        if pos >= u64::from(self.end) {
            return Err(Error::Unsupported(TOO_BIG.into()));
        }
        out.finish()?;
        let first = self.first;
        self.write_jsb(target, first, sequence)?;
        target.flush()?;

        // The commit block makes the transaction count.
        let commit = self.commit_block(sequence)?;
        let at = locate(&self.segs, pos)?.saturating_mul(bs as u64);
        target.write_at(at, &commit)?;
        target.flush()?;

        // Checkpoint, then empty the log.
        txn.write_home(vol, target)?;
        let next = sequence.wrapping_add(1);
        self.reset(target, next)
    }
}

/// The checksum of the journal superblock: its first 1024 bytes with the
/// checksum field as zero.
fn super_sum(jsb: &[u8]) -> Result<u32> {
    let c = crc32c(!0, slice(jsb, 0, 0xFC)?);
    let c = crc32c(c, &[0; 4]);
    Ok(crc32c(c, slice(jsb, 0x100, 0x300)?))
}

/// Writes log blocks, joining neighbours into single writes.
struct Out<'a> {
    segs: &'a [Seg],
    bs: usize,
    target: &'a dyn BlockTarget,
    buf: Vec<u8>,
    /// The volume block `buf` starts at.
    disk: u64,
}

impl Out<'_> {
    fn push(&mut self, log: u64, block: &[u8]) -> Result<()> {
        let disk = locate(self.segs, log)?;
        let held = (self.buf.len().checked_div(self.bs).unwrap_or(0)) as u64;
        if !self.buf.is_empty()
            && (disk != self.disk.saturating_add(held) || self.buf.len() >= MAX_RUN_BYTES)
        {
            self.finish()?;
        }
        if self.buf.is_empty() {
            self.disk = disk;
        }
        self.buf.extend_from_slice(block);
        Ok(())
    }

    fn finish(&mut self) -> Result<()> {
        if !self.buf.is_empty() {
            self.target
                .write_at(self.disk.saturating_mul(self.bs as u64), &self.buf)?;
            self.buf.clear();
        }
        Ok(())
    }
}

/// Applies the committed transactions of a journal to the volume and empties
/// it. The volume's flag is the caller's to clear afterwards. A journal that
/// is already empty is left as it is.
pub(super) fn recover(target: &Arc<dyn BlockTarget>, sb: &Superblock) -> Result<()> {
    let vol = Volume::new(Arc::clone(target) as Arc<dyn BlockSource>, sb.clone());
    let mut journal = Journal::open(&vol, true)?;
    let Some(overlay) = crate::journal::replay(&vol)? else {
        // Nothing committed. A log that was started and holds nothing valid
        // is emptied all the same: the flag is about to be cleared.
        if be32(&journal.jsb, 0x1C)? != 0 {
            let next = journal.sequence.wrapping_add(1);
            journal.reset(&**target, next)?;
        }
        return Ok(());
    };
    let size = u64::from(sb.block_size);
    let mut copy = vec![0u8; journal.block];
    for (home, at, escaped) in overlay.committed() {
        // A block of the log is never a home block: its copies would be
        // overwritten before they are applied.
        if journal.holds(home) {
            return Err(invalid("journal tag block", home));
        }
        target.read_at(at, &mut copy)?;
        if escaped {
            copy.get_mut(..4)
                .ok_or_else(|| other("journal block"))?
                .copy_from_slice(&MAGIC.to_be_bytes());
        }
        target.write_at(home.saturating_mul(size), &copy)?;
    }
    target.flush()?;
    journal.reset(&**target, overlay.next_sequence.wrapping_add(1))
}

#[cfg(test)]
impl Journal {
    /// Lets a transaction take at most `blocks` blocks of the log.
    pub fn limit_for_test(&mut self, blocks: u64) {
        self.cap = Some(blocks);
    }
}

#[cfg(test)]
impl Journal {
    /// The volume block that holds block `log` of the log.
    pub fn disk_block(&self, log: u64) -> u64 {
        locate(&self.segs, log).expect("a block of the log")
    }

    /// The first block of the log that holds transactions.
    pub fn first_log_block(&self) -> u64 {
        u64::from(self.first)
    }
}
