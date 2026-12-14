// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The folder writer against a model, read back through the reader, and
//! against damaged folders.

use std::collections::BTreeMap;
use std::sync::Arc;

use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::fs::Timestamp;
use atlas_fs_core::io::block::{BlockSource, BlockTarget, MemTarget};

use super::dir::{FT_DIR, Folder, NewFolder, Target};
use super::txn::Txn;
use super::{Ctx, open};
use crate::inode::flags;
use crate::test_image::fixture;

const ROOT: u32 = 2;
/// An inode every fixture has: `lost+found`. The reader only asks that an
/// entry's inode exists.
const SOME: Target = Target {
    inode: 11,
    file_type: 1,
};
const MADE: NewFolder = NewFolder {
    mode: 0o755,
    uid: 1000,
    gid: 100,
    generation: 0x5EED,
};

fn now() -> Timestamp {
    Timestamp::from_unix(1_800_000_000, 5)
}

struct Random(u64);

impl Random {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(0x2545_F491_4F6C_DD1D)
            .wrapping_add(0x9E37_79B9);
        (self.0 ^ (self.0 >> 29)) % n.max(1)
    }

    fn name(&mut self, serial: u32, longest: u64) -> Vec<u8> {
        let mut name = format!("n{serial:05}").into_bytes();
        // High bytes too: the signed and unsigned hashes differ on them.
        name.extend_from_slice("é".as_bytes());
        let len = (name.len() as u64 + self.below(longest)).min(255) as usize;
        name.resize(len.max(name.len()), b'x');
        name
    }
}

struct Bed {
    target: Arc<MemTarget>,
}

impl Bed {
    fn new(name: &str) -> Self {
        Self {
            target: Arc::new(MemTarget::new(fixture(name))),
        }
    }

    fn run<R>(&self, f: impl FnOnce(&mut Ctx<'_>) -> Result<R>) -> Result<R> {
        let (vol, mut alloc) = open(Arc::clone(&self.target) as Arc<dyn BlockTarget>)?;
        let mut txn = Txn::new();
        let out = {
            let mut ctx = Ctx {
                vol: &vol,
                alloc: &alloc,
                txn: &mut txn,
            };
            f(&mut ctx)?
        };
        alloc.commit(&vol, &*self.target, txn)?;
        Ok(out)
    }

    /// Opens folder `n`, runs `f` on it and commits.
    fn folder<R>(
        &self,
        n: u32,
        mask: u32,
        f: impl FnOnce(&mut Folder, &mut Ctx<'_>) -> Result<R>,
    ) -> Result<R> {
        self.run(|ctx| {
            let mut dir = Folder::open(ctx, n)?;
            dir.mask = mask;
            let out = f(&mut dir, ctx)?;
            dir.finish(ctx)?;
            Ok(out)
        })
    }

    fn make(&self, parent: u32, name: &str) -> u32 {
        self.folder(parent, !0, |d, ctx| {
            d.make_folder(ctx, name.as_bytes(), &MADE, now())
        })
        .expect("new folder")
    }

    /// The folder as a freshly opened writer and the reader see it.
    fn agrees(&self, n: u32, mask: u32, model: &BTreeMap<Vec<u8>, Target>) {
        self.folder(n, mask, |d, ctx| {
            d.check(ctx)?;
            let mut listed = d.entries(ctx)?;
            listed.sort_by(|a, b| a.0.cmp(&b.0));
            assert_eq!(
                listed.iter().map(|e| &e.0).collect::<Vec<_>>(),
                model.keys().collect::<Vec<_>>()
            );
            let view = d.view(ctx)?;
            for (name, target) in model {
                assert_eq!(d.find(ctx, name)?.map(|t| t.inode), Some(target.inode));
                // The reader has its own walk; it knows only the true hashes.
                if mask == !0 {
                    assert_eq!(crate::dir::find(ctx.vol, &view, name)?, Some(target.inode));
                }
            }
            Ok(())
        })
        .expect("folder agrees");
    }

    fn flags(&self, n: u32) -> u32 {
        self.folder(n, !0, |d, _| Ok(d.inode().flags()))
            .expect("flags")
    }

    fn links(&self, n: u32) -> u16 {
        self.folder(n, !0, |d, _| Ok(d.inode().links()))
            .expect("links")
    }

    fn clean(&self, what: &str) {
        let findings = super::probe::check(Arc::clone(&self.target) as Arc<dyn BlockTarget>);
        assert_eq!(findings.expect("check"), Vec::<String>::new(), "{what}");
    }
}

/// Random inserts and removals in folder `n`, some per transaction.
fn churn(bed: &Bed, n: u32, mask: u32, seed: u64, inserts: u32, longest: u64) {
    let mut random = Random(seed);
    let mut model: BTreeMap<Vec<u8>, Target> = BTreeMap::new();
    let mut serial = 0u32;
    while serial < inserts {
        bed.folder(n, mask, |d, ctx| {
            for _ in 0..=random.below(40) {
                if !model.is_empty() && random.below(4) == 0 {
                    let at = random.below(model.len() as u64) as usize;
                    let name = model.keys().nth(at).cloned().unwrap_or_default();
                    let gone = d.remove(ctx, &name, now())?;
                    assert_eq!(model.remove(&name).map(|t| t.inode), Some(gone.inode));
                    assert_eq!(d.find(ctx, &name)?, None);
                } else {
                    serial += 1;
                    let name = random.name(serial, longest);
                    d.insert(ctx, &name, SOME, now())?;
                    assert!(matches!(
                        d.insert(ctx, &name, SOME, now()),
                        Err(Error::AlreadyExists { .. })
                    ));
                    model.insert(name, SOME);
                }
            }
            Ok(())
        })
        .expect("churn");
    }
    bed.agrees(n, mask, &model);
    // And all of it out again.
    bed.folder(n, mask, |d, ctx| {
        for name in model.keys() {
            d.remove(ctx, name, now())?;
        }
        Ok(())
    })
    .expect("empty it");
    bed.agrees(n, mask, &BTreeMap::new());
}

#[test]
fn folders_hold_what_the_model_holds() {
    for (image, inserts) in [
        ("ind", 600),
        ("k4", 900),
        ("inl", 500),
        ("cluster", 600),
        ("plain", 500),
        ("nft", 600),
    ] {
        let bed = Bed::new(image);
        let n = bed.make(ROOT, "made");
        churn(&bed, n, !0, 7, inserts, 90);
        assert!(bed.flags(n) & flags::INDEX != 0, "{image} never hashed");
        bed.clean(image);
    }
}

#[test]
fn the_index_splits_its_own_blocks() {
    // 1 KiB blocks and long names: more leaves than the root can point to.
    let bed = Bed::new("ind");
    let n = bed.make(ROOT, "deep");
    churn(&bed, n, !0, 3, 900, 250);
    let levels = bed
        .folder(n, !0, |d, ctx| {
            let block = d.physical(ctx, 0)?;
            Ok(ctx.txn.read(ctx.vol, block)?.get(0x1E).copied())
        })
        .expect("root");
    assert_eq!(levels, Some(1));
}

#[test]
fn equal_hashes_run_across_blocks() {
    for mask in [0, 0xC000_0000] {
        let bed = Bed::new("k4");
        let n = bed.make(ROOT, "same");
        churn(&bed, n, mask, 11, 400, 120);
    }
}

#[test]
fn small_folders_stay_in_the_inode_then_leave_it() {
    let bed = Bed::new("inl");
    let n = bed.make(ROOT, "small");
    assert!(bed.flags(n) & flags::INLINE_DATA != 0);
    let mut model = BTreeMap::new();
    let mut inline = 0;
    for i in 0..40 {
        let name = format!("file-{i}").into_bytes();
        bed.folder(n, !0, |d, ctx| d.insert(ctx, &name, SOME, now()))
            .expect("insert");
        model.insert(name, SOME);
        if bed.flags(n) & flags::INLINE_DATA != 0 {
            inline += 1;
        }
        bed.agrees(n, !0, &model);
        if i == 3 {
            let gone = b"file-1".to_vec();
            bed.folder(n, !0, |d, ctx| d.remove(ctx, &gone, now()))
                .expect("remove");
            model.remove(&gone);
            bed.agrees(n, !0, &model);
        }
    }
    assert!(inline >= 4, "{inline} entries stayed in the inode");
    assert!(bed.flags(n) & flags::INLINE_DATA == 0);
    let parent = bed.folder(n, !0, |d, ctx| d.parent(ctx));
    assert_eq!(parent.expect("parent"), ROOT);
}

#[test]
fn casefold_folders_match_folded_names() {
    let bed = Bed::new("cf");
    let n = bed
        .folder(ROOT, !0, |d, ctx| Ok(d.find(ctx, b"cf")?.map(|t| t.inode)))
        .expect("look")
        .expect("cf");
    let sub = bed.make(n, "Straße");
    assert!(bed.flags(sub) & flags::CASEFOLD != 0);
    bed.folder(n, !0, |d, ctx| {
        let found = d.find(ctx, "STRASSE".as_bytes())?;
        assert_eq!(found.map(|t| t.inode), Some(sub));
        for i in 0..200 {
            d.insert(ctx, format!("Ünïcode-Name-{i}").as_bytes(), SOME, now())?;
        }
        assert!(matches!(
            d.insert(ctx, "üNÏCODE-name-7".as_bytes(), SOME, now()),
            Err(Error::AlreadyExists { .. })
        ));
        assert!(d.inode().is(flags::INDEX));
        d.remove(ctx, "ÜNÏCODE-NAME-7".as_bytes(), now())?;
        assert_eq!(d.find(ctx, "Ünïcode-Name-7".as_bytes())?, None);
        assert!(d.find(ctx, "üNÏCODE-name-150".as_bytes())?.is_some());
        Ok(())
    })
    .expect("casefold");
    bed.folder(n, !0, |d, ctx| {
        let view = d.view(ctx)?;
        assert_eq!(
            crate::dir::find(ctx.vol, &view, "ÜNÏCODE-NAME-150".as_bytes())?,
            Some(SOME.inode)
        );
        Ok(())
    })
    .expect("reader");
}

#[test]
fn new_folders_count_in_their_parent() {
    for image in ["k4", "inl", "ind"] {
        let bed = Bed::new(image);
        let before = bed.links(ROOT);
        let a = bed.make(ROOT, "a");
        let b = bed.make(a, "b");
        assert_eq!(bed.links(ROOT), before + 1);
        assert_eq!(bed.links(a), 3);
        assert_eq!(bed.links(b), 2);
        let parent = |n| bed.folder(n, !0, |d, ctx| d.parent(ctx)).expect("parent");
        assert_eq!(parent(b), a);
        // Move `b` up, as a rename will.
        bed.folder(b, !0, |d, ctx| d.set_parent(ctx, ROOT, now()))
            .expect("set parent");
        bed.folder(a, !0, |d, ctx| {
            assert_eq!(d.remove(ctx, b"b", now())?.file_type, FT_DIR);
            d.drop_subfolder()
        })
        .expect("take out");
        bed.folder(ROOT, !0, |d, ctx| {
            let moved = Target {
                inode: b,
                file_type: FT_DIR,
            };
            d.insert(ctx, b"b", moved, now())?;
            d.add_subfolder(ctx)
        })
        .expect("put in");
        assert_eq!(parent(b), ROOT);
        assert_eq!((bed.links(ROOT), bed.links(a)), (before + 2, 2));
        bed.clean(image);
    }
}

#[test]
fn bad_names_are_refused() {
    let bed = Bed::new("k4");
    for name in [&b""[..], b".", b"..", b"a/b", b"a\0", &[b'x'; 256]] {
        let out = bed.folder(ROOT, !0, |d, ctx| d.insert(ctx, name, SOME, now()));
        assert!(matches!(out, Err(Error::InvalidName { .. })), "{name:?}");
    }
    let out = bed.folder(ROOT, !0, |d, ctx| d.remove(ctx, b"nothing", now()));
    assert!(matches!(out, Err(Error::NotFound { .. })));
}

/// A hashed folder of `plain` (no checksums, so the structure checks answer)
/// with block `lblk` changed by `damage`: inserting must refuse.
fn refused(lblk: u64, damage: impl Fn(&mut [u8])) {
    let bed = Bed::new("plain");
    let n = bed.make(ROOT, "broken");
    bed.folder(n, !0, |d, ctx| {
        for i in 0..200u32 {
            d.insert(ctx, format!("entry-number-{i:04}").as_bytes(), SOME, now())?;
        }
        Ok(())
    })
    .expect("fill");
    let (block, size) = bed
        .folder(n, !0, |d, ctx| {
            Ok((d.physical(ctx, lblk)?, ctx.vol.block_len()))
        })
        .expect("where");
    let at = block * size;
    let mut data = vec![0u8; size as usize];
    bed.target.read_at(at, &mut data).expect("read");
    damage(&mut data);
    bed.target.write_at(at, &data).expect("write");
    // A damaged root stops every change; a damaged block of names stops
    // whatever reads it.
    let out = bed.folder(n, !0, |d, ctx| {
        if lblk == 0 {
            d.insert(ctx, b"another", SOME, now())
        } else {
            d.entries(ctx).map(|_| ())
        }
    });
    assert!(matches!(out, Err(Error::Corrupt(_))), "{:?}", out.err());
}

#[test]
fn damaged_folders_are_refused() {
    // A record length that is not a multiple of four, then one past the block.
    refused(1, |b| b[4] = 13);
    refused(1, |b| b[5] = 0x7F);
    // A name longer than its record.
    refused(1, |b| b[6] = 255);
    // The root: more entries than the limit, a wrong limit, a pointer past the
    // folder, two pointers to one block, a depth the volume cannot have.
    refused(0, |b| b[0x22..0x24].copy_from_slice(&500u16.to_le_bytes()));
    refused(0, |b| b[0x20] = 3);
    refused(0, |b| b[0x24..0x28].copy_from_slice(&9999u32.to_le_bytes()));
    refused(0, |b| {
        let first: [u8; 4] = b[0x24..0x28].try_into().expect("four");
        b[0x2C..0x30].copy_from_slice(&first);
    });
    refused(0, |b| b[0x1E] = 5);
    // `..` is not where it belongs.
    refused(0, |b| b[20] = b'x');
}

#[test]
fn a_checksum_that_does_not_fit_is_refused() {
    for lblk in [0, 1] {
        let bed = Bed::new("k4");
        let n = bed.make(ROOT, "summed");
        bed.folder(n, !0, |d, ctx| {
            for i in 0..400u32 {
                d.insert(ctx, format!("entry-number-{i:04}").as_bytes(), SOME, now())?;
            }
            Ok(())
        })
        .expect("fill");
        let at = bed
            .folder(n, !0, |d, ctx| {
                Ok(d.physical(ctx, lblk)? * ctx.vol.block_len())
            })
            .expect("where");
        let mut byte = [0u8];
        bed.target.read_at(at + 0x28, &mut byte).expect("read");
        bed.target
            .write_at(at + 0x28, &[byte[0] ^ 1])
            .expect("write");
        let out = bed.folder(n, !0, |d, ctx| {
            if lblk == 0 {
                d.insert(ctx, b"another", SOME, now())
            } else {
                d.entries(ctx).map(|_| ())
            }
        });
        assert!(matches!(out, Err(Error::Corrupt(_))), "{:?}", out.err());
    }
}
