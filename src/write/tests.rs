// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The allocator on volumes made by `mke2fs`: one with many block groups, one
//! with clusters. What `e2fsck` and `dumpe2fs` say about its work on larger
//! volumes is measured outside the tests.

use std::sync::Arc;

use atlas_fs_core::error::Error;
use atlas_fs_core::io::block::{BlockSource, BlockTarget, MemTarget};

use super::alloc::{Allocator, Purpose};
use super::desc::{BLOCK_UNINIT, Desc};
use super::layout::{group_blocks, group_clusters, group_of};
use super::txn::Txn;
use super::{probe, refusal};
use crate::Volume;
use crate::test_image::{Item, build, fixture};

const VOLUMES: [&str; 3] = ["groups", "cluster", "plain"];

fn target(image: Vec<u8>) -> Arc<MemTarget> {
    Arc::new(MemTarget::new(image))
}

fn open(target: &Arc<MemTarget>) -> (Volume, Allocator) {
    super::open(Arc::clone(target) as Arc<dyn BlockTarget>).expect("open for writing")
}

fn checks_clean(target: &Arc<MemTarget>) {
    let (vol, alloc) = open(target);
    let problems = alloc.check_allocation(&vol).unwrap();
    assert!(problems.is_empty(), "{problems:#?}");
}

/// The volume still mounts and everything in it reads.
fn reads(target: &Arc<MemTarget>) {
    let source = atlas_fs_core::io::block::MemSource::new(target.snapshot());
    let fs = crate::mount(Arc::new(source)).expect("mount");
    crate::fuzz_seeds::exercise(&fs);
}

/// Every group's free counts and bitmaps, as the volume now stands.
fn state(target: &Arc<MemTarget>) -> Vec<(u32, u32, Vec<u8>, Vec<u8>)> {
    let (vol, alloc) = open(target);
    let txn = Txn::new();
    (0..vol.sb.groups)
        .map(|g| {
            let desc = Desc::load(&vol, &txn, g).unwrap();
            let counts = desc.counts().unwrap();
            (
                counts.free,
                counts.free_inodes,
                alloc.block_bitmap(&vol, &txn, &desc).unwrap(),
                alloc.inode_bitmap(&vol, &txn, &desc).unwrap(),
            )
        })
        .collect()
}

#[test]
fn checksums_come_out_as_mke2fs_and_the_kernel_wrote_them() {
    for name in VOLUMES {
        let target = target(fixture(name));
        checks_clean(&target);
        let (vol, _) = open(&target);
        let mut txn = Txn::new();
        for g in 0..vol.sb.groups {
            let mut desc = Desc::load(&vol, &txn, g).unwrap();
            desc.store(&vol, &mut txn).unwrap();
        }
        assert!(!txn.is_empty());
        for (number, data) in txn.blocks() {
            let was = vol.block(number).unwrap();
            assert_eq!(data, &was[..], "{name} block {number}");
        }
    }
}

#[test]
fn bitmaps_never_written_are_made_to_match_their_counts() {
    for name in ["groups", "cluster"] {
        let target = target(fixture(name));
        let before = state(&target);
        let (vol, alloc) = open(&target);
        let uninit = (0..vol.sb.groups)
            .filter(|&g| {
                let desc = Desc::load(&vol, &Txn::new(), g).unwrap();
                desc.flags().unwrap() & BLOCK_UNINIT != 0
            })
            .count();
        assert!(uninit > 0, "{name} has no group to materialise");
        let totals = alloc.totals(&Txn::new());
        probe::materialise(Arc::clone(&target) as Arc<dyn BlockTarget>).unwrap();
        assert_eq!(state(&target), before, "{name}");
        assert_eq!(open(&target).1.totals(&Txn::new()), totals, "{name}");
        checks_clean(&target);
        reads(&target);
    }
}

#[test]
fn churn_gives_everything_back() {
    for name in VOLUMES {
        let target = target(fixture(name));
        let before = state(&target);
        for seed in 1..4 {
            let made = probe::churn(Arc::clone(&target) as Arc<dyn BlockTarget>, seed, 30).unwrap();
            assert!(made > 20, "{name}: {made}");
            assert_eq!(state(&target), before, "{name} seed {seed}");
        }
        checks_clean(&target);
        reads(&target);
    }
}

#[test]
fn the_whole_free_space_can_be_taken_once() {
    for name in VOLUMES {
        let target = target(fixture(name));
        let (vol, mut alloc) = open(&target);
        let ratio = vol.sb.cluster_ratio;
        let (free, _) = alloc.totals(&Txn::new());

        // File data leaves the reserved blocks alone; structures may use them.
        let usable = free - vol.sb.reserved_blocks.div_ceil(ratio);
        assert!(usable < free);
        let over = (usable + 1) * ratio;
        let refused = alloc.alloc_blocks(&vol, &mut Txn::new(), 0, over, Purpose::Data);
        assert!(matches!(refused, Err(Error::NoSpace { .. })), "{name}");

        let all = free * ratio;
        let mut txn = Txn::new();
        let mut runs = alloc
            .alloc_blocks(&vol, &mut txn, 0, all, Purpose::Metadata)
            .unwrap();
        runs.sort_by_key(|r| r.start);
        let (mut taken, mut last) = (0, 0);
        for r in &runs {
            assert!(r.start >= last, "{name}: handed out twice");
            last = r.end;
            assert_eq!((r.start - vol.sb.first_data_block) % ratio, 0);
            assert_eq!(
                group_of(&vol.sb, r.start).unwrap(),
                group_of(&vol.sb, r.end - 1).unwrap()
            );
            assert!(
                !alloc.layout.is_metadata(&vol.sb, r).unwrap(),
                "{name} {r:?}"
            );
            taken += r.end - r.start;
        }
        assert_eq!(taken, all, "{name}");
        // A dropped transaction leaves nothing behind.
        drop(txn);
        assert_eq!(alloc.totals(&Txn::new()).0, free);

        let mut txn = Txn::new();
        let again = alloc
            .alloc_blocks(&vol, &mut txn, 0, all, Purpose::Metadata)
            .unwrap();
        alloc.commit(&vol, &*target, txn).unwrap();
        assert_eq!(alloc.totals(&Txn::new()).0, 0);
        checks_clean(&target);
        let more = alloc.alloc_blocks(&vol, &mut Txn::new(), 0, 1, Purpose::Metadata);
        assert!(matches!(more, Err(Error::NoSpace { .. })));
        let mut txn = Txn::new();
        for r in again {
            alloc.free_blocks(&vol, &mut txn, r, false).unwrap();
        }
        // Freed blocks are not free again until the transaction is written.
        let early = alloc.alloc_blocks(&vol, &mut txn, 0, 1, Purpose::Metadata);
        assert!(matches!(early, Err(Error::NoSpace { .. })));
        alloc.commit(&vol, &*target, txn).unwrap();
        assert_eq!(alloc.totals(&Txn::new()).0, free);
        checks_clean(&target);
    }
}

#[test]
fn inodes_are_new_ordinary_and_counted() {
    for name in VOLUMES {
        let target = target(fixture(name));
        let before = state(&target);
        let (vol, mut alloc) = open(&target);
        let (_, free) = alloc.totals(&Txn::new());
        let mut txn = Txn::new();
        let mut made = std::collections::BTreeMap::new();
        for i in 0..free {
            let folder = i % 5 == 0;
            let parent = if i % 3 == 0 { 2 } else { 12 };
            let number = alloc.alloc_inode(&vol, &mut txn, parent, folder).unwrap();
            assert!(number >= vol.sb.first_inode && number <= vol.sb.inodes);
            assert!(
                made.insert(number, folder).is_none(),
                "{name}: {number} twice"
            );
        }
        let more = alloc.alloc_inode(&vol, &mut txn, 2, false);
        assert!(matches!(more, Err(Error::NoSpace { .. })), "{name}");
        alloc.commit(&vol, &*target, txn).unwrap();
        assert_eq!(alloc.totals(&Txn::new()).1, 0);
        checks_clean(&target);

        let mut txn = Txn::new();
        for (&number, &folder) in &made {
            alloc.free_inode(&vol, &mut txn, number, folder).unwrap();
        }
        assert_eq!(alloc.totals(&txn).1, free);
        let first = *made.keys().next().unwrap();
        assert!(
            alloc.free_inode(&vol, &mut txn, first, false).is_err(),
            "free already"
        );
        assert!(
            alloc.free_inode(&vol, &mut txn, 5, false).is_err(),
            "reserved"
        );
        let past = vol.sb.inodes + 1;
        assert!(alloc.free_inode(&vol, &mut txn, past, false).is_err());
        alloc.commit(&vol, &*target, txn).unwrap();
        assert_eq!(state(&target), before, "{name}");
    }
}

#[test]
fn what_may_not_be_freed_is_refused() {
    for name in VOLUMES {
        let target = target(fixture(name));
        let (vol, alloc) = open(&target);
        let ratio = vol.sb.cluster_ratio;
        let mut txn = Txn::new();
        let got = alloc
            .alloc_blocks(&vol, &mut txn, 0, 4 * ratio, Purpose::Data)
            .unwrap();
        let run = got[0].clone();
        let table = Desc::load(&vol, &txn, 0).unwrap().inode_table().unwrap();
        let mut free = |r| alloc.free_blocks(&vol, &mut txn, r, true);
        assert!(free(0..1).is_err(), "boot block or superblock");
        assert!(free(table..table + 1).is_err(), "inode table");
        let end = vol.sb.blocks;
        assert!(free(end - 1..end + 1).is_err(), "past the end");
        if ratio > 1 {
            assert!(free(run.start..run.start + 1).is_err(), "part of a cluster");
        }
        assert!(free(run.clone()).is_ok());
        assert!(free(run.clone()).is_err(), "twice in one transaction");
        assert!(free(run.start..run.start + ratio).is_err(), "inside it");
        // A journal has to revoke what held structures.
        assert!(txn.revoked().eq(run), "{name}");
    }
}

/// Changes a volume behind the allocator's back, checksums renewed.
fn forge(name: &str, change: impl FnOnce(&Volume, &mut Txn)) -> Arc<MemTarget> {
    let target = target(fixture(name));
    let (vol, _) = open(&target);
    let mut txn = Txn::new();
    change(&vol, &mut txn);
    txn.write_home(&vol, &*target).unwrap();
    target
}

#[test]
fn a_group_that_does_not_add_up_is_an_error() {
    // A free count that disagrees with the bitmap.
    let target = forge("groups", |vol, txn| {
        let mut desc = Desc::load(vol, txn, 0).unwrap();
        let mut counts = desc.counts().unwrap();
        counts.free += 1;
        desc.set_counts(counts).unwrap();
        desc.store(vol, txn).unwrap();
    });
    let (vol, alloc) = open(&target);
    let got = alloc.alloc_blocks(&vol, &mut Txn::new(), 0, 1, Purpose::Data);
    assert!(matches!(got, Err(Error::Corrupt(_))), "{got:?}");

    // More free blocks than the group has.
    let target = forge("groups", |vol, txn| {
        let mut desc = Desc::load(vol, txn, 1).unwrap();
        let mut counts = desc.counts().unwrap();
        counts.free = vol.sb.clusters_per_group + 1;
        desc.set_counts(counts).unwrap();
        desc.store(vol, txn).unwrap();
    });
    assert!(super::open(target as Arc<dyn BlockTarget>).is_err());

    // A bitmap with a wrong checksum.
    let target = forge("groups", |vol, txn| {
        let desc = Desc::load(vol, txn, 0).unwrap();
        let block = desc.block_bitmap().unwrap();
        txn.edit(vol, block).unwrap()[3] ^= 1;
    });
    let (vol, alloc) = open(&target);
    let got = alloc.alloc_blocks(&vol, &mut Txn::new(), 0, 1, Purpose::Data);
    assert!(matches!(got, Err(Error::Corrupt(_))), "{got:?}");

    // Two groups naming one inode table.
    let target = forge("groups", |vol, txn| {
        let first = Desc::load(vol, txn, 0).unwrap().inode_table().unwrap();
        let (block, offset) = vol.sb.descriptor_at(1).unwrap();
        let len = vol.sb.desc_size as usize;
        let raw = &mut txn.edit(vol, block).unwrap()[offset..offset + len];
        raw[8..12].copy_from_slice(&(first as u32).to_le_bytes());
        let sum = crate::sb::Group::checksum(&vol.sb, 1, raw)
            .unwrap()
            .unwrap();
        raw[0x1E..0x20].copy_from_slice(&sum.to_le_bytes());
    });
    assert!(super::open(target as Arc<dyn BlockTarget>).is_err());
}

/// A bitmap that calls one of the system's own blocks free must not get that
/// block handed out.
#[test]
fn the_systems_own_blocks_are_never_handed_out() {
    let target = forge("groups", |vol, txn| {
        let alloc = Allocator::open(vol).unwrap();
        let mut desc = Desc::load(vol, txn, 0).unwrap();
        let mut map = alloc.block_bitmap(vol, txn, &desc).unwrap();
        // Free the first inode table block and take a free one instead, so the
        // count stays right.
        let start = group_blocks(&vol.sb, 0).unwrap().start;
        let table = desc.inode_table().unwrap() - start;
        let bits = group_clusters(&vol.sb, 0).unwrap();
        let spare = (0..bits)
            .find(|&b| map[(b / 8) as usize] & (1 << (b % 8)) == 0)
            .unwrap();
        map[(table / 8) as usize] &= !(1 << (table % 8));
        map[(spare / 8) as usize] |= 1 << (spare % 8);
        let len = (vol.sb.clusters_per_group / 8) as usize;
        desc.set_block_bitmap_csum(crate::crc::crc32c(vol.sb.csum_seed, &map[..len]))
            .unwrap();
        txn.put(vol, desc.block_bitmap().unwrap(), map).unwrap();
        desc.store(vol, txn).unwrap();
    });
    let (vol, alloc) = open(&target);
    assert!(!alloc.check_allocation(&vol).unwrap().is_empty());
    let (free, _) = alloc.totals(&Txn::new());
    let all = free * vol.sb.cluster_ratio;
    let got = alloc.alloc_blocks(&vol, &mut Txn::new(), 0, all, Purpose::Metadata);
    assert!(matches!(got, Err(Error::Corrupt(_))), "{got:?}");
}

struct Broken(MemTarget);

impl BlockSource for Broken {
    fn len(&self) -> u64 {
        self.0.len()
    }
    fn sector_size(&self) -> u32 {
        512
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> atlas_fs_core::error::Result<()> {
        self.0.read_at(offset, buf)
    }
}

impl BlockTarget for Broken {
    fn write_at(&self, _: u64, _: &[u8]) -> atlas_fs_core::error::Result<()> {
        Err(Error::Unsupported("pulled out".into()))
    }
    fn flush(&self) -> atlas_fs_core::error::Result<()> {
        Ok(())
    }
}

#[test]
fn a_failed_write_stops_further_writing() {
    let target = Arc::new(Broken(MemTarget::new(fixture("groups"))));
    let (vol, mut alloc) = super::open(Arc::clone(&target) as Arc<dyn BlockTarget>).unwrap();
    let mut txn = Txn::new();
    alloc
        .alloc_blocks(&vol, &mut txn, 0, 1, Purpose::Data)
        .unwrap();
    assert!(alloc.commit(&vol, &*target, txn).is_err());
    assert!(alloc.commit(&vol, &*target, Txn::new()).is_err());
}

#[test]
fn volumes_that_cannot_be_kept_right_are_refused() {
    // A journal not yet applied.
    let dirty = target(fixture("dirty4"));
    assert!(matches!(
        super::open(dirty as Arc<dyn BlockTarget>),
        Err(Error::Unsupported(_))
    ));
    // Not cleanly unmounted, without a journal.
    let mut image = build(&[Item::File("a", vec![1; 10])]);
    image[1024 + 0x3A] = 0;
    let source = atlas_fs_core::io::block::MemSource::new(image);
    let sb = crate::superblock(&source).unwrap();
    assert!(refusal(&sb).is_some());
}

/// Anything on the volume can be wrong: errors, never panics or hangs.
#[test]
fn damaged_volumes_never_panic_when_written() {
    for name in VOLUMES {
        let good = fixture(name);
        // The superblock, the descriptors and the bitmaps are at the front.
        let used: Vec<usize> = (1024..200_000).filter(|&i| good[i] != 0).collect();
        for step in 0..300usize {
            let mut bad = good.clone();
            for k in 0..3 {
                let i = used[(step * 7919 + k * 104_729) % used.len()];
                bad[i] ^= 1 << ((step + k) % 8);
            }
            // The script the probe follows is the image's last bytes.
            let end = bad.len();
            for (k, byte) in bad[end - 256..].iter_mut().enumerate() {
                *byte = (step * 31 + k * 17) as u8;
            }
            probe::fuzz(&bad);
        }
    }
}

/// New folders at the root spread out; files and their data stay with them.
#[test]
fn folders_spread_and_files_stay_near() {
    let target = target(fixture("groups"));
    let (vol, alloc) = open(&target);
    let mut txn = Txn::new();
    let group = |n: u32| (n - 1) / vol.sb.inodes_per_group;
    let folders: Vec<u32> = (0..4)
        .map(|_| alloc.alloc_inode(&vol, &mut txn, 2, true).unwrap())
        .collect();
    let spread: std::collections::BTreeSet<u32> = folders.iter().map(|&n| group(n)).collect();
    assert_eq!(spread.len(), folders.len(), "{folders:?}");
    let home = *folders.last().unwrap();
    let file = alloc.alloc_inode(&vol, &mut txn, home, false).unwrap();
    assert_eq!(group(file), group(home));
    let goal = alloc.goal_of(&vol, file).unwrap();
    let got = alloc
        .alloc_blocks(&vol, &mut txn, goal, 8, Purpose::Data)
        .unwrap();
    assert_eq!(got.len(), 1);
    assert!(got[0].start >= goal, "{got:?} before {goal}");
}
