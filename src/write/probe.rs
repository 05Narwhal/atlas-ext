// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Julian A. Loy.

//! Drives the allocator on a whole volume, so the outside checkers and the
//! fuzzer can judge it before there are file operations that use it.

use std::ops::Range;
use std::sync::Arc;

use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::io::block::{BlockTarget, MemTarget};

use super::alloc::{Allocator, Purpose};
use super::txn::Txn;
use crate::Volume;

/// A small repeatable generator.
struct Random(u64);

impl Random {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(0x2545_F491_4F6C_DD1D)
            .wrapping_add(0x9E37_79B9);
        (self.0 ^ (self.0 >> 31)) % n.max(1)
    }
}

struct Writer {
    vol: Volume,
    alloc: Allocator,
    target: Arc<dyn BlockTarget>,
}

impl Writer {
    fn open(target: Arc<dyn BlockTarget>) -> Result<Self> {
        let (vol, alloc) = super::open(Arc::clone(&target))?;
        Ok(Self { vol, alloc, target })
    }

    fn commit(&mut self, txn: Txn) -> Result<()> {
        self.alloc.commit(&self.vol, &*self.target, txn)
    }
}

/// What the allocation check finds, in words.
pub fn check(target: Arc<dyn BlockTarget>) -> Result<Vec<String>> {
    let writer = Writer::open(target)?;
    writer.alloc.check_allocation(&writer.vol)
}

/// Writes every bitmap that was never written. Returns the number of groups.
pub fn materialise(target: Arc<dyn BlockTarget>) -> Result<u64> {
    let mut writer = Writer::open(target)?;
    let mut txn = Txn::new();
    for g in 0..writer.vol.sb.groups {
        writer.alloc.materialise(&writer.vol, &mut txn, g)?;
    }
    writer.commit(txn)?;
    Ok(writer.vol.sb.groups)
}

/// Allocates runs of blocks and keeps them, for comparing the free ranges
/// with another reader's. Returns what was taken.
pub fn leak(target: Arc<dyn BlockTarget>, seed: u64, runs: u32) -> Result<Vec<Range<u64>>> {
    let mut writer = Writer::open(target)?;
    let mut random = Random(seed);
    let mut taken = Vec::new();
    let mut txn = Txn::new();
    for _ in 0..runs {
        let goal = random.below(writer.vol.sb.blocks);
        let want = 1 + random.below(3000);
        let got = writer
            .alloc
            .alloc_blocks(&writer.vol, &mut txn, goal, want, Purpose::Data)?;
        taken.extend(got);
    }
    writer.commit(txn)?;
    Ok(taken)
}

/// What a round of `churn` holds.
#[derive(Default)]
struct Held {
    blocks: Vec<Range<u64>>,
    inodes: Vec<(u32, bool)>,
}

/// Allocates and frees blocks and inodes in many transactions, abandons every
/// seventh one, and gives everything back at the end. Returns the allocations
/// made.
pub fn churn(target: Arc<dyn BlockTarget>, seed: u64, rounds: u32) -> Result<u64> {
    let mut writer = Writer::open(target)?;
    let mut random = Random(seed);
    let mut held = Held::default();
    let mut made = 0u64;
    for round in 0..rounds {
        let mut txn = Txn::new();
        let mut new = Held::default();
        // Freed in this round: gone only if the round is committed.
        let mut gone = Held::default();
        let mut abandon = round % 7 == 6;
        for _ in 0..40 {
            match random.below(5) {
                0 | 1 => {
                    let goal = match held.inodes.first() {
                        Some(&(n, _)) if random.below(4) == 0 => {
                            writer.alloc.goal_of(&writer.vol, n)?
                        }
                        _ => random.below(writer.vol.sb.blocks),
                    };
                    let long = if random.below(20) == 0 { 40_000 } else { 200 };
                    let want = 1 + random.below(long);
                    let purpose = if random.below(2) == 0 {
                        Purpose::Data
                    } else {
                        Purpose::Metadata
                    };
                    match writer
                        .alloc
                        .alloc_blocks(&writer.vol, &mut txn, goal, want, purpose)
                    {
                        Ok(got) => new.blocks.extend(got),
                        // A small volume fills up: the round is given up.
                        Err(Error::NoSpace { .. }) => {
                            abandon = true;
                            break;
                        }
                        Err(e) => return Err(e),
                    }
                    made += 1;
                }
                2 => {
                    let folder = random.below(3) == 0;
                    let parent = match held.inodes.iter().find(|(_, d)| *d) {
                        Some(&(n, _)) if random.below(2) == 0 => n,
                        _ => 2,
                    };
                    let number = writer
                        .alloc
                        .alloc_inode(&writer.vol, &mut txn, parent, folder)?;
                    new.inodes.push((number, folder));
                    made += 1;
                }
                3 if !held.blocks.is_empty() => {
                    let i = random.below(held.blocks.len() as u64) as usize;
                    let run = held.blocks.swap_remove(i);
                    let metadata = random.below(8) == 0;
                    writer
                        .alloc
                        .free_blocks(&writer.vol, &mut txn, run.clone(), metadata)?;
                    gone.blocks.push(run);
                }
                4 if !held.inodes.is_empty() => {
                    let i = random.below(held.inodes.len() as u64) as usize;
                    let (number, folder) = held.inodes.swap_remove(i);
                    writer
                        .alloc
                        .free_inode(&writer.vol, &mut txn, number, folder)?;
                    gone.inodes.push((number, folder));
                }
                _ => {}
            }
        }
        let keep = if abandon {
            drop(txn);
            gone
        } else {
            writer.commit(txn)?;
            new
        };
        held.blocks.extend(keep.blocks);
        held.inodes.extend(keep.inodes);
    }
    let mut txn = Txn::new();
    for run in held.blocks {
        writer
            .alloc
            .free_blocks(&writer.vol, &mut txn, run, false)?;
    }
    for (number, folder) in held.inodes {
        writer
            .alloc
            .free_inode(&writer.vol, &mut txn, number, folder)?;
    }
    writer.commit(txn)?;
    if !writer.alloc.check_allocation(&writer.vol)?.is_empty() {
        return Err(crate::bytes::other("the volume does not check after churn"));
    }
    Ok(made)
}

/// Opens arbitrary bytes for writing and does as their last bytes say.
/// Nothing may panic.
pub fn fuzz(data: &[u8]) {
    let target = Arc::new(MemTarget::new(data.to_vec()));
    let Ok(mut writer) = Writer::open(target) else {
        return;
    };
    let _ = writer.alloc.check_allocation(&writer.vol);
    let script = data
        .get(data.len().saturating_sub(256)..)
        .unwrap_or_default();
    let mut txn = Txn::new();
    let mut held: Vec<Range<u64>> = Vec::new();
    for step in script.as_chunks::<4>().0 {
        let &[op, a, b, c] = step;
        let value = u64::from(u32::from_le_bytes([a, b, c, 0]));
        let number = u32::from_le_bytes([a, b, c, 0]);
        let flag = op & 8 != 0;
        let result = match op % 7 {
            0 | 1 => writer
                .alloc
                .alloc_blocks(&writer.vol, &mut txn, value, 1 + value % 700, Purpose::Data)
                .map(|got| held.extend(got)),
            2 => writer
                .alloc
                .alloc_inode(&writer.vol, &mut txn, u32::from(a), flag)
                .map(|_| ()),
            3 => {
                let run = held.pop().unwrap_or_else(|| value..value + u64::from(op));
                writer.alloc.free_blocks(&writer.vol, &mut txn, run, flag)
            }
            4 => writer.alloc.free_inode(&writer.vol, &mut txn, number, flag),
            5 => writer.alloc.materialise(&writer.vol, &mut txn, value),
            _ => {
                held.clear();
                writer.commit(std::mem::take(&mut txn))
            }
        };
        // A failed step leaves the transaction unusable.
        if result.is_err() {
            held.clear();
            txn = Txn::new();
        }
    }
    let _ = writer.commit(txn);
    let _ = writer.alloc.check_allocation(&writer.vol);
}
