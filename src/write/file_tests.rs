// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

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

    fn edit(
        &self,
        n: u32,
        f: impl FnOnce(&mut File, &mut Ctx<'_>, &dyn BlockTarget) -> Result<()>,
    ) -> Result<()> {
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
    (0..len)
        .map(|_| u8::try_from(r.below(251)).unwrap() + 1)
        .collect()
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
        assert!(
            got == want,
            "{name} round {round} op {op}: contents differ (len {} vs {})",
            got.len(),
            want.len()
        );
    }
    // Emptying the file gives everything back.
    bed.edit(n, |f, ctx, t| f.truncate(ctx, t, 0, stamp(0)))
        .unwrap();
    let (got, sectors) = bed.read(n);
    assert!(
        got.is_empty() && sectors == 0,
        "{name}: {sectors} sectors left"
    );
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

/// Storing an inode that was only loaded changes nothing, checksum included.
#[test]
fn an_unchanged_inode_is_stored_byte_for_byte() {
    for name in [
        "groups", "cluster", "plain", "ind", "k4", "inl", "clean", "dirty4",
    ] {
        let bed = Bed::new(name);
        let (vol, alloc) =
            open(Arc::clone(&bed.target) as Arc<dyn BlockTarget>).unwrap_or_else(|_| {
                // A volume with a journal to replay is not opened for writing.
                let sb = crate::superblock(&*bed.target).unwrap();
                let vol = crate::Volume::new(Arc::clone(&bed.target) as _, sb);
                let alloc = super::alloc::Allocator::open(&vol).unwrap();
                (vol, alloc)
            });
        let mut checked = 0u32;
        for n in 1..=vol.sb.inodes.min(2000) {
            let Ok(mut ino) = WInode::load(&vol, &Txn::new(), n) else {
                continue;
            };
            if ino.raw().iter().all(|&b| b == 0) {
                continue;
            }
            let before = ino.raw().to_vec();
            let mut txn = Txn::new();
            ino.store(&vol, &mut txn).unwrap();
            assert_eq!(ino.raw(), &before[..], "{name} inode {n}");
            checked += 1;
        }
        assert!(checked > 0, "{name}");
        drop(alloc);
    }
}

#[test]
fn times_survive_the_extra_word() {
    let bed = Bed::new("k4");
    let (vol, _) = open(Arc::clone(&bed.target) as Arc<dyn BlockTarget>).unwrap();
    for secs in [
        -2_147_483_648i64,
        -1,
        0,
        1_700_000_000,
        2_147_483_648,
        4_000_000_000,
        9_000_000_000,
    ] {
        let t = Timestamp::from_unix(secs, 123_456_789);
        let mut ino = WInode::fresh(&vol, 20, 0o100_644, 1, t).unwrap();
        let view = ino.view(&vol).unwrap();
        assert_eq!(view.mtime, t, "{secs}");
        assert_eq!(view.crtime, Some(t), "{secs}");
    }
}

#[test]
fn a_damaged_extent_tree_is_refused_not_followed() {
    let bed = Bed::new("groups");
    let n = bed.new_file();
    // Eleven separate extents: a tree one level deep.
    bed.edit(n, |f, ctx, t| {
        for i in 0..11u64 {
            f.write_at(ctx, t, i * 4096, b"x", stamp(1))?;
        }
        Ok(())
    })
    .unwrap();
    let (vol, _) = open(Arc::clone(&bed.target) as Arc<dyn BlockTarget>).unwrap();
    let inode = vol.inode(n).unwrap();
    assert_eq!(
        u16::from_le_bytes([inode.block[6], inode.block[7]]),
        1,
        "depth"
    );
    let leaf = u64::from(u32::from_le_bytes(inode.block[16..20].try_into().unwrap()));
    let size = vol.block_len();
    let mut good = vec![0u8; usize::try_from(size).unwrap()];
    atlas_fs_core::io::block::BlockSource::read_at(&*bed.target, leaf * size, &mut good).unwrap();
    type Damage = Box<dyn Fn(&mut [u8])>;
    let attempts: [(&str, Damage); 6] = [
        ("magic", Box::new(|b| b[0] ^= 1)),
        ("entries above max", Box::new(|b| b[2] = 0xFF)),
        ("checksum", Box::new(|b| b[20] ^= 1)),
        ("depth", Box::new(|b| b[6] = 3)),
        (
            "block past the volume",
            Box::new(|b| b[12 + 8..12 + 12].copy_from_slice(&u32::MAX.to_le_bytes())),
        ),
        (
            "order",
            Box::new(|b| b[12..16].copy_from_slice(&u32::MAX.to_le_bytes())),
        ),
    ];
    for (what, damage) in attempts {
        let mut bad = good.clone();
        damage(&mut bad);
        bed.target.write_at(leaf * size, &bad).unwrap();
        let (vol, alloc) = open(Arc::clone(&bed.target) as Arc<dyn BlockTarget>).unwrap();
        let mut txn = Txn::new();
        let ctx = Ctx {
            vol: &vol,
            alloc: &alloc,
            txn: &mut txn,
        };
        let ino = WInode::load(ctx.vol, ctx.txn, n).unwrap();
        assert!(File::open(&ctx, ino).is_err(), "{what} was accepted");
    }
    bed.target.write_at(leaf * size, &good).unwrap();
}

#[test]
fn a_damaged_block_map_is_refused_not_followed() {
    let bed = Bed::new("ind");
    let n = bed.new_file();
    bed.edit(n, |f, ctx, t| {
        f.write_at(ctx, t, 0, &vec![7u8; 40_000], stamp(1))
    })
    .unwrap();
    let (vol, alloc) = open(Arc::clone(&bed.target) as Arc<dyn BlockTarget>).unwrap();
    for bogus in [u32::MAX, 1, u32::try_from(vol.sb.blocks).unwrap()] {
        let mut txn = Txn::new();
        let mut ctx = Ctx {
            vol: &vol,
            alloc: &alloc,
            txn: &mut txn,
        };
        let mut ino = WInode::load(ctx.vol, ctx.txn, n).unwrap();
        // Direct pointer 3 and the single indirect pointer.
        ino.block_mut().unwrap()[12..16].copy_from_slice(&bogus.to_le_bytes());
        let mut file = File::open(&ctx, ino).unwrap();
        assert!(
            file.truncate(&mut ctx, &*bed.target, 0, stamp(2)).is_err(),
            "pointer {bogus}"
        );
    }
}

#[test]
fn a_damaged_attribute_area_is_refused() {
    use super::ibody::parse;
    let mut area = vec![0u8; 96];
    area[0..4].copy_from_slice(&0xEA02_0000u32.to_le_bytes());
    // An entry whose name runs past the area, then whose value does.
    area[4] = 200;
    area[5] = 7;
    assert!(parse(&area).is_err());
    area[4] = 4;
    area[6..8].copy_from_slice(&5000u16.to_le_bytes());
    area[12..16].copy_from_slice(&40u32.to_le_bytes());
    assert!(parse(&area).is_err());
}

#[test]
fn an_extent_on_the_volumes_own_blocks_is_refused() {
    for name in ["groups", "plain", "k4", "cluster"] {
        let bed = Bed::new(name);
        let n = bed.new_file();
        bed.edit(n, |f, ctx, t| f.write_at(ctx, t, 0, b"data", stamp(1)))
            .unwrap();
        let (vol, alloc) = open(Arc::clone(&bed.target) as Arc<dyn BlockTarget>).unwrap();
        let table = vol.group(0).unwrap().inode_table;
        let bitmap = vol.group(vol.sb.groups - 1).unwrap().inode_table;
        for victim in [table, bitmap, 0, 1] {
            let mut txn = Txn::new();
            let ctx = Ctx {
                vol: &vol,
                alloc: &alloc,
                txn: &mut txn,
            };
            let mut ino = WInode::load(ctx.vol, ctx.txn, n).unwrap();
            // The first extent's physical start, low word.
            let at = 12 + 8;
            ino.block_mut().unwrap()[at..at + 4]
                .copy_from_slice(&u32::try_from(victim).unwrap().to_le_bytes());
            assert!(
                File::open(&ctx, ino).is_err(),
                "{name}: block {victim} was accepted"
            );
        }
    }
}

#[test]
fn only_files_and_folders_are_opened() {
    let bed = Bed::new("groups");
    let n = bed.new_file();
    let (vol, alloc) = open(Arc::clone(&bed.target) as Arc<dyn BlockTarget>).unwrap();
    let mut txn = Txn::new();
    let ctx = Ctx {
        vol: &vol,
        alloc: &alloc,
        txn: &mut txn,
    };
    let mut ino = WInode::load(ctx.vol, ctx.txn, n).unwrap();
    for mode in [0o120_777u16, 0o060_000, 0o010_000, 0o140_000, 0] {
        ino.set_mode(mode).unwrap();
        assert!(File::open(&ctx, ino.clone()).is_err(), "{mode:o}");
    }
    ino.set_mode(0o100_644).unwrap();
    assert!(File::open(&ctx, ino.clone()).is_ok());
    // A regular-looking journal or bad-blocks inode, and a file nothing links.
    for reserved in [1u32, 3, 7, 8] {
        let mut low = WInode::fresh(ctx.vol, reserved, 0o100_644, 1, stamp(1)).unwrap();
        low.set_links(1).unwrap();
        assert!(File::open(&ctx, low).is_err(), "inode {reserved}");
    }
    let mut dead = ino.clone();
    dead.set_links(0).unwrap();
    assert!(File::open(&ctx, dead).is_err());
    assert!(File::open_folder(&ctx, ino).is_err());
}
