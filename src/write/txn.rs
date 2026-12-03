// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Julian A. Loy.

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
        let size = vol.block_len();
        for (number, data) in self.staged {
            let at = number
                .checked_mul(size)
                .ok_or_else(|| invalid("staged block", number))?;
            let written = target.write_at(at, &data);
            // A write that failed leaves the block unknown: read it again.
            match written {
                Ok(()) => vol.keep(number, data.into()),
                Err(e) => {
                    vol.drop_cached(number);
                    return Err(e);
                }
            }
        }
        target.flush()
    }
}
