// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A volume open for writing: recovery of an unfinished journal, the flags a
//! volume carries while it is being written, and the commit of each
//! transaction through the journal (or, with no journal, straight home).
//!
//! A volume with a journal has `needs_recovery` set from the first commit of
//! the session until [`Session::close`]; a volume without one has its
//! "cleanly unmounted" flag cleared in the same span. A session that failed
//! part way leaves the flag as it is: the next open recovers the journal, or
//! (without one) refuses until the volume is checked.

use std::sync::Arc;

use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::fs::Timestamp;
use atlas_fs_core::io::block::BlockTarget;

use super::alloc::Allocator;
use super::file::File;
use super::inode::WInode;
use super::journal::{self, Journal, TOO_BIG, is_too_big};
use super::quota::Quotas;
use super::txn::Txn;
use super::{Ctx, STATE_CLEAN, refusal_with};
use crate::Volume;
use crate::bytes::{invalid, le16, le32, other, slice, to_usize};
use crate::crc::crc32c;
use crate::sb::{SB_LEN, SB_OFFSET, compat, incompat, ro_compat};

/// Bytes a streamed write starts each transaction with.
const CHUNK: u64 = 16 << 20;

fn put_le16(raw: &mut [u8], at: usize, v: u16) -> Result<()> {
    raw.get_mut(at..at.saturating_add(2))
        .ok_or_else(|| other("superblock"))?
        .copy_from_slice(&v.to_le_bytes());
    Ok(())
}

fn put_le32(raw: &mut [u8], at: usize, v: u32) -> Result<()> {
    raw.get_mut(at..at.saturating_add(4))
        .ok_or_else(|| other("superblock"))?
        .copy_from_slice(&v.to_le_bytes());
    Ok(())
}

/// Recomputes the checksum of a superblock image.
fn with_sum(raw: &mut [u8]) -> Result<()> {
    if le32(raw, 0x64)? & ro_compat::METADATA_CSUM != 0 {
        let sum = crc32c(!0, slice(raw, 0, 0x3FC)?);
        put_le32(raw, 0x3FC, sum)?;
    }
    Ok(())
}

/// The superblock image of a volume that is being written.
fn mark_in_use(raw: &mut [u8], journaled: bool) -> Result<()> {
    if journaled {
        let now = le32(raw, 0x60)? | incompat::RECOVER;
        put_le32(raw, 0x60, now)?;
    } else {
        let now = le16(raw, 0x3A)? & !STATE_CLEAN;
        put_le16(raw, 0x3A, now)?;
    }
    with_sum(raw)
}

/// The superblock image of a volume that is closed.
fn mark_clean(raw: &mut [u8], journaled: bool) -> Result<()> {
    if journaled {
        let now = le32(raw, 0x60)? & !incompat::RECOVER;
        put_le32(raw, 0x60, now)?;
    } else {
        let now = le16(raw, 0x3A)? | STATE_CLEAN;
        put_le16(raw, 0x3A, now)?;
    }
    with_sum(raw)
}

/// Changes the superblock where it lies on the volume, outside any
/// transaction. `f` gets the 1024 bytes; the checksum is redone.
pub(super) fn patch_superblock(
    target: &dyn BlockTarget,
    f: impl FnOnce(&mut [u8]) -> Result<()>,
) -> Result<()> {
    let mut raw = [0u8; SB_LEN];
    target.read_at(SB_OFFSET, &mut raw)?;
    f(&mut raw)?;
    with_sum(&mut raw)?;
    target.write_at(SB_OFFSET, &raw)
}

pub(crate) struct Session {
    pub vol: Volume,
    pub alloc: Allocator,
    pub target: Arc<dyn BlockTarget>,
    journal: Option<Journal>,
    /// The hold on a volume with multi-mount protection.
    mmp: Option<super::mmp::Mmp>,
    /// The volume is flagged as being written.
    in_use: bool,
    /// A write failed part way: nothing more may be written.
    failed: bool,
    /// The quota files the volume keeps, charged at every commit.
    quotas: Option<Quotas>,
}

impl Session {
    /// Opens the volume in `target` for writing. A journal that holds
    /// committed transactions is applied first (that is a write: the caller
    /// has been given leave to write this volume).
    pub fn open(target: Arc<dyn BlockTarget>) -> Result<Self> {
        // Multi-mount protection first: nothing is written before the volume is ours.
        let first = crate::superblock(&*target)?;
        let mmp = if first.has_incompat(incompat::MMP) {
            Some(super::mmp::Mmp::take(&target, &first)?)
        } else {
            None
        };
        let opened = (|| {
            Self::recover(&target)?;
            let (vol, alloc) = super::open_charged(Arc::clone(&target))?;
            let journal = if vol.sb.has_compat(compat::HAS_JOURNAL) {
                Some(Journal::open(&vol, false)?)
            } else {
                None
            };
            // Judged whole before anything is written, orphans included.
            let mut none = Txn::new();
            let quotas = Quotas::open(&Ctx {
                vol: &vol,
                alloc: &alloc,
                txn: &mut none,
            })?;
            Ok((vol, alloc, journal, quotas))
        })();
        let (vol, alloc, journal, quotas) = match opened {
            Ok(parts) => parts,
            Err(e) => {
                // The volume was taken: give it back before saying no.
                if let Some(m) = mmp {
                    let _ = m.release();
                }
                return Err(e);
            }
        };
        let mut session = Self {
            vol,
            alloc,
            target,
            journal,
            mmp,
            in_use: false,
            failed: false,
            quotas,
        };
        if session.vol.sb.last_orphan != 0
            || session.vol.sb.has_ro(crate::sb::ro_compat::ORPHAN_PRESENT)
        {
            let now = Timestamp::from_system_time(std::time::SystemTime::now());
            super::orphan::finish_all(&mut session, now)?;
        }
        Ok(session)
    }

    /// Applies the committed transactions of the volume's journal and clears
    /// its recovery flag. Nothing is done when the flag is not set.
    pub fn recover(target: &Arc<dyn BlockTarget>) -> Result<()> {
        let sb = crate::superblock(&**target)?;
        if !sb.has_incompat(incompat::RECOVER) {
            return Ok(());
        }
        if let Some(reason) = refusal_with(&sb, true) {
            return Err(Error::Unsupported(reason.into()));
        }
        if !sb.has_compat(compat::HAS_JOURNAL) {
            return Err(Error::Unsupported(
                "it asks for journal recovery but has no journal".into(),
            ));
        }
        let need = sb.blocks.saturating_mul(u64::from(sb.block_size));
        if need > target.len() {
            return Err(invalid("s_blocks_count", sb.blocks));
        }
        journal::recover(target, &sb)?;
        patch_superblock(&**target, |raw| mark_clean(raw, true))?;
        target.flush()
    }

    /// Keeps the multi-mount protection block fresh; fails (and ends the
    /// session) when another writer has taken the volume.
    fn hold(&mut self) -> Result<()> {
        if let Some(m) = &mut self.mmp
            && let Err(e) = m.tick()
        {
            self.failed = true;
            return Err(e);
        }
        Ok(())
    }

    fn usable(&self) -> Result<()> {
        if self.failed {
            return Err(Error::Unsupported(
                "writing after a failed write: open the volume again".into(),
            ));
        }
        Ok(())
    }

    /// Blocks of journal one transaction may take; `None` without a journal.
    pub fn capacity(&self) -> Option<u64> {
        self.journal.as_ref().map(Journal::capacity)
    }

    /// Whether `txn` has grown near what one transaction may hold, counting
    /// the bitmaps and counts committing it will add: a batch of operations
    /// commits here.
    #[allow(dead_code)] // E5 batches operations by it
    pub fn nearly_full(&self, txn: &Txn) -> bool {
        self.journal.as_ref().is_some_and(|j| {
            j.cost(
                txn.len().saturating_add(64),
                txn.revoked_unwritten().count(),
            )
            .saturating_mul(4)
                > j.capacity().saturating_mul(3)
        })
    }

    /// One transaction: `f` runs (file data goes straight to the volume
    /// through the target, metadata is staged), then everything it staged is
    /// committed. Nothing of `f` stays when it fails.
    pub fn run<R>(
        &mut self,
        f: impl FnOnce(&mut Ctx<'_>, &dyn BlockTarget) -> Result<R>,
    ) -> Result<R> {
        self.usable()?;
        self.hold()?;
        let mut txn = Txn::new();
        let out = {
            let mut ctx = Ctx {
                vol: &self.vol,
                alloc: &self.alloc,
                txn: &mut txn,
            };
            f(&mut ctx, &*self.target)?
        };
        self.commit(txn)?;
        Ok(out)
    }

    /// Commits a transaction. Fails with a refusal [`is_too_big`] names, with
    /// nothing written and the session intact, when it does not fit the
    /// journal.
    pub fn commit(&mut self, mut txn: Txn) -> Result<()> {
        self.usable()?;
        // Quotas first: growing a quota file takes blocks the sealing counts.
        if let Some(q) = &self.quotas {
            q.charge(&mut Ctx {
                vol: &self.vol,
                alloc: &self.alloc,
                txn: &mut txn,
            })?;
        }
        let Some(sealed) = self.alloc.prepare(&self.vol, &mut txn)? else {
            return Ok(());
        };
        if let Some(j) = &self.journal
            && !j.fits(&txn)
        {
            return Err(Error::Unsupported(TOO_BIG.into()));
        }
        match self.write(txn, sealed.gives_back) {
            Ok(()) => {
                self.alloc.applied(sealed);
                Ok(())
            }
            Err(e) => {
                self.failed = true;
                self.alloc.fail();
                Err(e)
            }
        }
    }

    fn write(&mut self, mut txn: Txn, gives_back: bool) -> Result<()> {
        let journaled = self.journal.is_some();
        let block = self.vol.sb.superblock_block();
        if !self.in_use {
            patch_superblock(&*self.target, |raw| mark_in_use(raw, journaled))?;
            self.target.flush()?;
            self.in_use = true;
            self.vol.drop_cached(block);
        }
        // The superblock the transaction carries keeps the flag.
        if txn.has(block) {
            let at = to_usize(SB_OFFSET.checked_rem(self.vol.block_len()).unwrap_or(0))?;
            let raw = txn
                .edit(&self.vol, block)?
                .get_mut(at..at.saturating_add(SB_LEN))
                .ok_or_else(|| other("superblock"))?;
            mark_in_use(raw, journaled)?;
        }
        match &mut self.journal {
            Some(j) => j.commit(&self.vol, &*self.target, txn),
            None => {
                // The data is on the volume before the metadata that names it.
                self.target.flush()?;
                txn.write_home_ordered(&self.vol, &*self.target, !gives_back)
            }
        }
    }

    /// Writes `len` bytes that `fill(at, buf)` produces for `at..at+buf.len()`
    /// to file `ino` from `offset`, in as many transactions as the journal
    /// needs: after each one the file is complete up to where it has got.
    /// `fill` may be asked for the same range again.
    pub fn write_stream(
        &mut self,
        ino: u32,
        offset: u64,
        len: u64,
        fill: &mut dyn FnMut(u64, &mut [u8]) -> Result<()>,
        now: Timestamp,
    ) -> Result<()> {
        let block = self.vol.block_len();
        let mut chunk = CHUNK.max(block);
        let mut at = 0u64;
        while at < len {
            self.hold()?;
            let n = chunk.min(len.saturating_sub(at));
            let mut buf = vec![0u8; to_usize(n)?];
            fill(at, &mut buf)?;
            let here = offset
                .checked_add(at)
                .ok_or_else(|| invalid("file offset", offset))?;
            let done = self.run(|ctx, target| {
                let mut file = File::open_unnamed(ctx, WInode::load(ctx.vol, ctx.txn, ino)?)?;
                file.write_at(ctx, target, here, &buf, now)?;
                file.finish(ctx).map(|_| ())
            });
            match done {
                Ok(()) => at = at.saturating_add(n),
                Err(e) if is_too_big(&e) && n > block => {
                    chunk = (n / 2).max(block);
                    chunk = chunk.saturating_sub(chunk.checked_rem(block).unwrap_or(0));
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Ends the session: the volume is no longer flagged as being written.
    /// After a failed write the flag stays: the next open recovers the journal
    /// (or, with none, a check is due).
    pub fn close(mut self) -> Result<()> {
        if self.in_use && !self.failed {
            let journaled = self.journal.is_some();
            patch_superblock(&*self.target, |raw| mark_clean(raw, journaled))?;
            self.target.flush()?;
        }
        // The volume goes back last, and only after a session that did not fail.
        match self.mmp.take() {
            Some(m) if !self.failed => m.release(),
            _ => Ok(()),
        }
    }
}

impl Drop for Session {
    /// A session that is dropped without a close (an error while opening, a
    /// panic) still gives the volume back, unless a write failed.
    fn drop(&mut self) {
        if let Some(m) = self.mmp.take()
            && !self.failed
        {
            let _ = m.release();
        }
    }
}

#[cfg(test)]
impl Session {
    pub fn limit_journal_for_test(&mut self, blocks: u64) {
        if let Some(j) = &mut self.journal {
            j.limit_for_test(blocks);
        }
    }
}
