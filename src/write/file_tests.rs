// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Julian A. Loy.

//! The file writer against a model: random writes, truncations and punches on
//! volumes made by `mke2fs`, read back through the reader after each step.

use std::sync::Arc;

use atlas_fs_core::error::Result;
use atlas_fs_core::fs::Timestamp;
use atlas_fs_core::io::block::{BlockTarget, MemTarget};

use super::file::File;
use super::inode::WInode;
use super::txn::Txn;
use super::{Ctx, open};
use crate::inode::flags;
use crate::test_image::fixture;

const NOW: i64 = 1_800_000_000;

struct Random(u64);

impl Random {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(0x2545_F491_4F6C_DD1D)
            .wrapping_add(0x9E37_79B9);
        (self.0 ^ (self.0 >> 29)) % n.max(1)
    }
}

struct Bed {
    target: Arc<MemTarget>,
}

fn stamp(extra: u32) -> Timestamp {
    Timestamp::from_unix(NOW, extra)
}

impl Bed {
    fn new(name: &str) -> Self {
        Self {
            target: Arc::new(MemTarget::new(fixture(name))),
        }
    }

    /// One transaction: `f` runs, then everything it staged is committed.
    fn run<R>(&self, f: impl FnOnce(&mut Ctx<'_>, &dyn BlockTarget) -> Result<R>) -> Result<R> {
        let (vol, mut alloc) = open(Arc::clone(&self.target) as Arc<dyn BlockTarget>)?;
        let mut txn = Txn::new();
        let out = {
            let mut ctx = Ctx {
                vol: &vol,
                alloc: &alloc,
                txn: &mut txn,
            };
            f(&mut ctx, &*self.target)?
        };
        alloc.commit(&vol, &*self.target, txn)?;
        Ok(out)
    }

    fn new_file(&self) -> u32 {
        self.run(|ctx, _| {
            let n = ctx.alloc.alloc_inode(ctx.vol, ctx.txn, 2, false)?;
            let mut ino = WInode::fresh(ctx.vol, n, 0o100_644, 0x1234_5678 ^ n, stamp(7))?;
            ino.set_links(1)?;
            ino.set_owner(1000, 100)?;
            File::create(ctx, ino)?.finish(ctx)?;
            Ok(n)
        })
        .expect("new file")
    }

    fn edit(&self, n: u32, f: impl FnOnce(&mut File, &mut Ctx<'_>, &dyn BlockTarget) -> Result<()>) -> Result<()> {
        self.run(|ctx, target| {
            let ino = WInode::load(ctx.vol, ctx.txn, n)?;
            let mut file = File::open(ctx, ino)?;
            f(&mut file, ctx, target)?;
            file.finish(ctx)?;
            Ok(())
        })
    }

    /// The file as the reader sees it on the image now, and its sector count.
    fn read(&self, n: u32) -> (Vec<u8>, u64) {
        let (vol, alloc) = open(Arc::clone(&self.target) as Arc<dyn BlockTarget>).unwrap();
        let problems = alloc.check_allocation(&vol).unwrap();
        assert!(problems.is_empty(), "{problems:#?}");
        let inode = vol.inode(n).unwrap();
        let mut out = vec![0u8; usize::try_from(inode.size).unwrap()];
        if inode.is(flags::INLINE_DATA) {
            out = vol.inline_data(&inode).unwrap();
        } else {
            vol.read_blocks(&inode, 0, &mut out).unwrap();
        }
        (out, inode.sectors)
    }
}

fn pattern(seed: u64, len: usize) -> Vec<u8> {
    let mut r = Random(seed);
    (0..len).map(|_| u8::try_from(r.below(251)).unwrap() + 1).collect()
}

/// Random operations against a model; `cap` is the largest file.
fn model(name: &str, seed: u64, rounds: u32, cap: u64) {
    let bed = Bed::new(name);
    let n = bed.new_file();
    let mut want: Vec<u8> = Vec::new();
    let mut r = Random(seed);
    for round in 0..rounds {
        let op = r.below(10);
        let at = r.below(cap);
        let len = 1 + r.below(7000).min(cap.saturating_sub(at));
        let data = pattern(seed ^ u64::from(round), usize::try_from(len).unwrap());
        let result = match op {
            0..=5 => {
                let end = usize::try_from(at + len).unwrap();
                if want.len() < end {
                    want.resize(end, 0);
                }
                want[usize::try_from(at).unwrap()..end].copy_from_slice(&data);
                bed.edit(n, |f, ctx, t| f.write_at(ctx, t, at, &data, stamp(round)))
            }
            6 | 7 => {
                let to = r.below(cap);
                want.resize(usize::try_from(to).unwrap(), 0);
                bed.edit(n, |f, ctx, t| f.truncate(ctx, t, to, stamp(round)))
            }
            _ => {
                let size = want.len() as u64;
                let end = (at + len).min(size);
                if at < end {
                    want[usize::try_from(at).unwrap()..usize::try_from(end).unwrap()].fill(0);
                }
                bed.edit(n, |f, ctx, t| f.punch(ctx, t, at, len, stamp(round)))
            }
        };
        result.unwrap_or_else(|e| panic!("{name} round {round} op {op}: {e}"));
        let (got, _) = bed.read(n);
        assert!(got == want, "{name} round {round} op {op}: contents differ (len {} vs {})", got.len(), want.len());
    }
    // Emptying the file gives everything back.
    bed.edit(n, |f, ctx, t| f.truncate(ctx, t, 0, stamp(0))).unwrap();
    let (got, sectors) = bed.read(n);
    assert!(got.is_empty() && sectors == 0, "{name}: {sectors} sectors left");
}

#[test]
fn extent_files_match_the_model() {
    model("groups", 1, 120, 300_000);
    model("plain", 2, 120, 300_000);
    model("k4", 3, 120, 1_500_000);
}

#[test]
fn block_mapped_files_match_the_model() {
    model("ind", 4, 120, 600_000);
}

#[test]
fn clustered_files_match_the_model() {
    model("cluster", 5, 150, 300_000);
}

#[test]
fn inline_files_match_the_model() {
    model("inl", 6, 150, 400);
    model("inl", 7, 60, 60_000);
}
