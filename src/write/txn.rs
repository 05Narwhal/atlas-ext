// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The changes of one operation: whole metadata blocks, staged in memory until
//! they are written together.
//!
//! Blocks an operation frees stay marked used until the transaction is sealed,
//! so nothing written in the same operation lands on data the volume's old
//! state still names. Dropping a transaction forgets all of it.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::sync::Arc;

use atlas_fs_core::error::Result;
use atlas_fs_core::io::block::BlockTarget;

use super::desc::Counts;
use crate::Volume;
use crate::bytes::invalid;

#[derive(Default)]
pub(crate) struct Txn {
    /// Metadata blocks with their new contents, by block number.
    staged: BTreeMap<u64, Vec<u8>>,
    /// Block ranges to free, start to end, disjoint.
    pub(super) release: BTreeMap<u64, u64>,
    /// Freed blocks that held metadata: a journal must revoke them.
    revoked: BTreeSet<u64>,
    /// The new counts of the groups that changed.
    pub(super) counts: BTreeMap<u64, Counts>,
    /// Staged blocks that say what is in use: bitmaps, descriptors, the
    /// superblock.
    allocation: BTreeSet<u64>,
    /// Inodes stored, taken or freed (see [`Txn::touch_inode`]).
    inodes: BTreeSet<u32>,
}

impl Txn {
    pub fn new() -> Self {
        Self::default()
    }

    /// Looks at a block as this transaction sees it, without copying it.
    pub fn view<R>(
        &self,
        vol: &Volume,
        number: u64,
        f: impl FnOnce(&[u8]) -> Result<R>,
    ) -> Result<R> {
        match self.staged.get(&number) {
            Some(data) => f(data),
            None => f(&vol.block(number)?),
        }
    }

    /// The block as this transaction sees it.
    pub fn read(&self, vol: &Volume, number: u64) -> Result<Arc<[u8]>> {
        match self.staged.get(&number) {
            Some(data) => Ok(data.as_slice().into()),
            None => vol.block(number),
        }
    }

    /// The block, staged for changing.
    pub fn edit(&mut self, vol: &Volume, number: u64) -> Result<&mut [u8]> {
        Ok(match self.staged.entry(number) {
            Entry::Occupied(staged) => staged.into_mut(),
            Entry::Vacant(slot) => slot.insert(vol.block(number)?.to_vec()),
        })
    }

    /// Stages `data` as the whole new contents of a block.
    pub fn put(&mut self, vol: &Volume, number: u64, data: Vec<u8>) -> Result<()> {
        if number >= vol.sb.blocks || data.len() as u64 != vol.block_len() {
            return Err(invalid("staged block", number));
        }
        self.staged.insert(number, data);
        Ok(())
    }

    /// Drops the staged contents of blocks that are being freed. Blocks that
    /// held metadata are also remembered as revoked.
    pub fn forget(&mut self, blocks: Range<u64>, metadata: bool) {
        let gone: Vec<u64> = self.staged.range(blocks.clone()).map(|(&n, _)| n).collect();
        for number in gone {
            self.staged.remove(&number);
        }
        if metadata {
            self.revoked.extend(blocks);
        }
    }

    /// The blocks a journal must revoke.
    pub fn revoked(&self) -> impl Iterator<Item = u64> {
        self.revoked.iter().copied()
    }

    /// The revoked blocks that this transaction does not write again (a
    /// block freed and taken anew by the same operation is written, not
    /// revoked: a revoke cancels the copies of its own transaction too).
    pub fn revoked_unwritten(&self) -> impl Iterator<Item = u64> {
        self.revoked
            .iter()
            .copied()
            .filter(|n| !self.staged.contains_key(n))
    }

    /// Notes that block `number` holds allocation state, which a volume
    /// without a journal writes before or after the rest (see `write_home`).
    pub fn mark_allocation(&mut self, number: u64) {
        self.allocation.insert(number);
    }

    /// Notes that inode `number` was stored, taken or freed: quotas charge
    /// what changed in these at commit.
    pub fn touch_inode(&mut self, number: u32) {
        self.inodes.insert(number);
    }

    /// The inodes stored, taken or freed in this transaction.
    pub fn touched_inodes(&self) -> Vec<u32> {
        self.inodes.iter().copied().collect()
    }

    /// Whether block `number` is staged.
    pub fn has(&self, number: u64) -> bool {
        self.staged.contains_key(&number)
    }

    /// How many blocks are staged.
    pub fn len(&self) -> usize {
        self.staged.len()
    }

    /// The staged blocks in ascending order.
    pub fn blocks(&self) -> impl Iterator<Item = (u64, &[u8])> {
        self.staged.iter().map(|(&n, d)| (n, d.as_slice()))
    }

    pub fn is_empty(&self) -> bool {
        self.staged.is_empty()
    }

    /// Writes every staged block home, in order, and makes it durable.
    ///
    /// There is no atomicity here: the journal goes in front of this step.
    pub(super) fn write_home(self, vol: &Volume, target: &dyn BlockTarget) -> Result<()> {
        self.write_home_ordered(vol, target, true)
    }

    /// As `write_home`, in two steps with a flush between: the allocation
    /// state first when `allocation_first`, otherwise last. Without a journal,
    /// a cut then leaves blocks that are marked used and named by nothing
    /// (when the operation took space) or named by something that was
    /// already taken off (when it gave space back), and never a name for
    /// something that is not marked used.
    pub(super) fn write_home_ordered(
        self,
        vol: &Volume,
        target: &dyn BlockTarget,
        allocation_first: bool,
    ) -> Result<()> {
        let size = vol.block_len();
        let allocation = &self.allocation;
        let (alloc, rest): (Vec<_>, Vec<_>) = self
            .staged
            .into_iter()
            .partition(|(n, _)| allocation.contains(n));
        let (first, second) = if allocation_first {
            (alloc, rest)
        } else {
            (rest, alloc)
        };
        let put = |part: Vec<(u64, Vec<u8>)>| -> Result<()> {
            for (number, data) in part {
                let at = number
                    .checked_mul(size)
                    .ok_or_else(|| invalid("staged block", number))?;
                // A write that failed leaves the block unknown: read it again.
                match target.write_at(at, &data) {
                    Ok(()) => vol.keep(number, data.into()),
                    Err(e) => {
                        vol.drop_cached(number);
                        return Err(e);
                    }
                }
            }
            Ok(())
        };
        put(first)?;
        target.flush()?;
        put(second)?;
        target.flush()
    }
}
