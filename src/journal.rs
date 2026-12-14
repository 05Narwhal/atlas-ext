// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Replaying the JBD2 journal in memory: the newest committed copy of each
//! metadata block is read from the journal instead of its home. Nothing is
//! written. All journal fields are big-endian.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use atlas_fs_core::error::Result;
use atlas_fs_core::io::block::{BlockSource, check_range};

use crate::Volume;
use crate::bytes::{bad_sum, be16, be32, invalid, limit, other, overflow, slice, to_usize, u8_at};
use crate::crc::crc32c;
use crate::inode::{Inode, flags};
use crate::map::map;

const MAGIC: u32 = 0xC03B_3998;
const DESCRIPTOR: u32 = 1;
const COMMIT: u32 = 2;
const SUPER_V1: u32 = 3;
const SUPER_V2: u32 = 4;
const REVOKE: u32 = 5;

const F_64BIT: u32 = 0x2;
const F_CSUM_V2: u32 = 0x8;
const F_CSUM_V3: u32 = 0x10;
/// Revoke, 64-bit, async commit, both checksum versions and fast commit.
const KNOWN: u32 = 0x1 | F_64BIT | 0x4 | F_CSUM_V2 | F_CSUM_V3 | 0x20;

const ESCAPED: u32 = 0x1;
const SAME_UUID: u32 = 0x2;
const LAST: u32 = 0x8;

/// Longest journal replayed, in blocks (1 GiB of 4 KiB blocks is 256 Ki).
const MAX_BLOCKS: u32 = 1 << 22;
/// Most revoked blocks remembered.
const MAX_REVOKES: usize = 1 << 22;

/// Where the replayed copy of one block is.
#[derive(Debug, Clone, Copy)]
struct Copy {
    /// Byte offset on the volume of the copy inside the journal.
    at: u64,
    escaped: bool,
}

/// A volume with its committed journal blocks laid over it.
pub(crate) struct Overlay {
    base: Arc<dyn BlockSource>,
    block_size: u64,
    blocks: BTreeMap<u64, Copy>,
    /// Committed transactions found.
    pub transactions: u32,
    /// A damaged block ended the log before its last transaction.
    pub stopped_early: bool,
    /// The sequence number of the first transaction that is not committed:
    /// one past the last committed one.
    pub next_sequence: u32,
}

impl Overlay {
    pub fn replayed(&self) -> usize {
        self.blocks.len()
    }

    /// The blocks the log puts over the volume: the home block, the byte
    /// offset of the journal's copy, and whether the copy had the journal
    /// magic in its first four bytes zeroed (escaped).
    pub fn committed(&self) -> impl Iterator<Item = (u64, u64, bool)> + '_ {
        self.blocks.iter().map(|(&b, c)| (b, c.at, c.escaped))
    }
}

impl BlockSource for Overlay {
    fn len(&self) -> u64 {
        self.base.len()
    }

    fn sector_size(&self) -> u32 {
        self.base.sector_size()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        check_range(offset, buf.len(), self.len())?;
        self.base.read_at(offset, buf)?;
        if buf.is_empty() {
            return Ok(());
        }
        let size = self.block_size;
        let end = offset.saturating_add(buf.len() as u64);
        let first = offset.checked_div(size).unwrap_or(0);
        let last = end.saturating_sub(1).checked_div(size).unwrap_or(0);
        for (&block, copy) in self.blocks.range(first..=last) {
            let start = block.saturating_mul(size);
            let from = offset.max(start);
            let to = end.min(start.saturating_add(size));
            let dst = buf
                .get_mut(
                    to_usize(from.saturating_sub(offset))?..to_usize(to.saturating_sub(offset))?,
                )
                .ok_or_else(|| other("journal overlay range"))?;
            self.base
                .read_at(copy.at.saturating_add(from.saturating_sub(start)), dst)?;
            // An escaped copy had the journal magic in its first four bytes zeroed.
            if copy.escaped {
                let skip = to_usize(from.saturating_sub(start))?;
                for (b, m) in dst
                    .iter_mut()
                    .zip(MAGIC.to_be_bytes().into_iter().skip(skip))
                {
                    *b = m;
                }
            }
        }
        Ok(())
    }
}

struct Log<'a> {
    vol: &'a Volume,
    inode: Inode,
    first: u32,
    /// One past the last block of the circular log.
    end: u32,
    incompat: u32,
    seed: u32,
    buf: Vec<u8>,
}

impl Log<'_> {
    /// Byte offset on the volume of journal block `n`.
    fn locate(&self, n: u32) -> Result<u64> {
        let disk = map(self.vol, &self.inode, u64::from(n))?
            .disk
            .ok_or_else(|| other("hole in the journal"))?;
        disk.checked_mul(u64::from(self.vol.sb.block_size))
            .ok_or_else(|| overflow("journal block"))
    }

    fn read(&mut self, n: u32) -> Result<()> {
        let at = self.locate(n)?;
        self.vol.source.read_at(at, &mut self.buf)
    }

    fn after(&self, n: u32) -> u32 {
        let next = n.saturating_add(1);
        if next >= self.end { self.first } else { next }
    }

    fn checksummed(&self) -> bool {
        self.incompat & (F_CSUM_V2 | F_CSUM_V3) != 0
    }

    /// Checks the checksum in the last four bytes of a descriptor or revoke block.
    fn tail_ok(&self) -> Result<bool> {
        if !self.checksummed() {
            return Ok(true);
        }
        let at = self.buf.len().saturating_sub(4);
        let c = crc32c(self.seed, slice(&self.buf, 0, at)?);
        Ok(crc32c(c, &[0; 4]) == be32(&self.buf, at)?)
    }

    fn commit_ok(&self) -> Result<bool> {
        if !self.checksummed() {
            return Ok(true);
        }
        let c = crc32c(self.seed, slice(&self.buf, 0, 0x10)?);
        let c = crc32c(c, &[0; 4]);
        let c = crc32c(c, self.buf.get(0x14..).unwrap_or_default());
        Ok(c == be32(&self.buf, 0x10)?)
    }
}

/// One block a descriptor announces.
struct Tag {
    home: u64,
    flags: u32,
    sum: u32,
}

fn tags(log: &Log<'_>) -> Result<Vec<Tag>> {
    let wide = log.incompat & F_64BIT != 0;
    let v3 = log.incompat & F_CSUM_V3 != 0;
    let size: usize = if v3 {
        16
    } else {
        // blocknr, checksum, flags, then the high half and the v2 padding.
        let high = if wide { 4 } else { 0 };
        let pad = if log.incompat & F_CSUM_V2 != 0 { 2 } else { 0 };
        8usize.saturating_add(high).saturating_add(pad)
    };
    let room = log
        .buf
        .len()
        .saturating_sub(if log.checksummed() { 4 } else { 0 });
    let mut at = 12usize;
    let mut out = Vec::new();
    while at.saturating_add(size) <= room {
        let low = be32(&log.buf, at)?;
        let (flags, sum) = if v3 {
            (
                be32(&log.buf, at.saturating_add(4))?,
                be32(&log.buf, at.saturating_add(12))?,
            )
        } else {
            (
                u32::from(be16(&log.buf, at.saturating_add(6))?),
                u32::from(be16(&log.buf, at.saturating_add(4))?),
            )
        };
        let high = if wide {
            be32(&log.buf, at.saturating_add(8))?
        } else {
            0
        };
        let home = u64::from(low) | (u64::from(high) << 32);
        if home >= log.vol.sb.blocks {
            return Err(invalid("journal tag block", home));
        }
        out.push(Tag { home, flags, sum });
        at = at.saturating_add(size);
        if flags & SAME_UUID == 0 {
            at = at.saturating_add(16);
        }
        if flags & LAST != 0 {
            break;
        }
    }
    Ok(out)
}

fn revoked(log: &Log<'_>) -> Result<Vec<u64>> {
    let used = to_usize(u64::from(be32(&log.buf, 12)?))?;
    let width = if log.incompat & F_64BIT != 0 { 8 } else { 4 };
    if used < 16 || used > log.buf.len() {
        return Err(invalid("journal revoke count", used as u64));
    }
    let list = slice(&log.buf, 16, used.saturating_sub(16))?;
    list.chunks_exact(width)
        .map(|c| {
            let high = be32(c, 0)?;
            if width == 8 {
                Ok((u64::from(high) << 32) | u64::from(be32(c, 4)?))
            } else {
                Ok(u64::from(high))
            }
        })
        .collect()
}

/// Reads the journal in the volume's journal inode and returns the volume with
/// every committed block laid over it, or `None` when the journal is empty.
pub(crate) fn replay(vol: &Volume) -> Result<Option<Overlay>> {
    let inode = vol.inode(vol.sb.journal_inode)?;
    if inode.is(flags::INLINE_DATA) {
        return Err(invalid("journal inode", u64::from(inode.number)));
    }
    let size = to_usize(u64::from(vol.sb.block_size))?;
    let mut log = Log {
        vol,
        inode,
        first: 0,
        end: 0,
        incompat: 0,
        seed: 0,
        buf: vec![0; size],
    };
    log.read(0)?;
    let kind = be32(&log.buf, 4)?;
    if be32(&log.buf, 0)? != MAGIC || !(kind == SUPER_V1 || kind == SUPER_V2) {
        return Err(invalid("journal superblock", u64::from(kind)));
    }
    if be32(&log.buf, 0xC)? != vol.sb.block_size {
        return Err(invalid(
            "journal block size",
            u64::from(be32(&log.buf, 0xC)?),
        ));
    }
    let max = be32(&log.buf, 0x10)?;
    log.first = be32(&log.buf, 0x14)?;
    let mut sequence = be32(&log.buf, 0x18)?;
    let start = be32(&log.buf, 0x1C)?;
    if kind == SUPER_V2 {
        log.incompat = be32(&log.buf, 0x28)?;
    }
    if log.incompat & !KNOWN != 0 {
        return Err(atlas_fs_core::error::Error::Unsupported(
            format!("ext journal features {:#x}", log.incompat).into(),
        ));
    }
    if max > MAX_BLOCKS || u64::from(max).saturating_mul(size as u64) > log.inode.size {
        return Err(limit("journal length", u64::from(MAX_BLOCKS)));
    }
    if log.checksummed() {
        if u8_at(&log.buf, 0x50)? != 4 {
            return Err(invalid(
                "journal checksum type",
                u64::from(u8_at(&log.buf, 0x50)?),
            ));
        }
        let c = crc32c(!0, slice(&log.buf, 0, 0xFC)?);
        let c = crc32c(c, &[0; 4]);
        if crc32c(c, slice(&log.buf, 0x100, 0x300)?) != be32(&log.buf, 0xFC)? {
            return Err(bad_sum("ext journal superblock", 0));
        }
        log.seed = crc32c(!0, slice(&log.buf, 0x30, 16)?);
    }
    // The fast-commit area at the end is not part of the circular log.
    let fast = if log.incompat & 0x20 != 0 {
        match be32(&log.buf, 0x54)? {
            0 => 256,
            n => n,
        }
    } else {
        0
    };
    log.end = max.saturating_sub(fast);
    if start == 0 {
        return Ok(None);
    }
    if log.first == 0 || start < log.first || start >= log.end {
        return Err(invalid("journal start", u64::from(start)));
    }

    let mut done: Vec<(u32, u64, Copy)> = Vec::new();
    let mut revokes: HashMap<u64, u32> = HashMap::new();
    let mut pending: Vec<(u64, Copy)> = Vec::new();
    let mut pending_revokes: Vec<u64> = Vec::new();
    let mut intact = true;
    let mut damaged = false;
    let mut transactions = 0u32;
    let mut at = start;
    let mut left = log.end.saturating_sub(log.first);
    // Transactions follow each other with consecutive sequence numbers; the
    // first block that does not belong ends the log.
    // A descriptor whose data fails its checksum ends the log before its commit.
    while left > 0 && intact {
        log.read(at)?;
        left = left.saturating_sub(1);
        if be32(&log.buf, 0)? != MAGIC || be32(&log.buf, 8)? != sequence {
            break;
        }
        match be32(&log.buf, 4)? {
            DESCRIPTOR => {
                if !log.tail_ok()? {
                    damaged = true;
                    break;
                }
                for tag in tags(&log)? {
                    at = log.after(at);
                    let Some(rest) = left.checked_sub(1) else {
                        intact = false;
                        break;
                    };
                    left = rest;
                    if log.checksummed() {
                        let mut data = vec![0; size];
                        let here = log.locate(at)?;
                        vol.source.read_at(here, &mut data)?;
                        let c = crc32c(log.seed, &sequence.to_be_bytes());
                        let mut c = crc32c(c, &data);
                        if log.incompat & F_CSUM_V3 == 0 {
                            c &= 0xFFFF;
                        }
                        intact &= c == tag.sum;
                    }
                    pending.push((
                        tag.home,
                        Copy {
                            at: log.locate(at)?,
                            escaped: tag.flags & ESCAPED != 0,
                        },
                    ));
                }
            }
            REVOKE => {
                if !log.tail_ok()? {
                    damaged = true;
                    break;
                }
                pending_revokes.extend(revoked(&log)?);
                if pending_revokes.len().saturating_add(revokes.len()) > MAX_REVOKES {
                    return Err(limit("journal revoke records", MAX_REVOKES as u64));
                }
            }
            COMMIT => {
                if !log.commit_ok()? {
                    damaged = true;
                    break;
                }
                transactions = transactions.saturating_add(1);
                done.extend(pending.drain(..).map(|(home, copy)| (sequence, home, copy)));
                for block in pending_revokes.drain(..) {
                    revokes.insert(block, sequence);
                }
                sequence = sequence.wrapping_add(1);
            }
            _ => break,
        }
        at = log.after(at);
    }

    let mut blocks = BTreeMap::new();
    for (seq, home, copy) in done {
        // A revoke cancels the copies of its own and earlier transactions.
        let cancelled = revokes
            .get(&home)
            .is_some_and(|&r| r.wrapping_sub(seq).cast_signed() >= 0);
        if !cancelled {
            blocks.insert(home, copy);
        }
    }
    damaged |= !intact;
    Ok((transactions > 0 || damaged).then(|| Overlay {
        base: Arc::clone(&vol.source),
        block_size: size as u64,
        blocks,
        transactions,
        stopped_early: damaged,
        next_sequence: sequence,
    }))
}
