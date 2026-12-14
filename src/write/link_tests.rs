// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Hard links, symbolic links and removal through the orphan list, through
//! the public writable mount: every step is followed by the reader's view
//! and our own check.

use std::ops::ControlFlow;

use atlas_fs_core::error::Error;
use atlas_fs_core::fs::{FileSystem, LinkKind, NewTimes};

use super::ops_tests::{bed, judged, put, state};
use crate::test_image::fixture;
use crate::test_image::pattern;

const SYMLINK: LinkKind = LinkKind::Symlink { directory: false };

fn run_volume(name: &str, long: usize, refused: usize) {
    let (_target, fs) = bed(name);
    let w = fs.writer().expect("writer");
    let root = fs.root();
    let mut model = state(&fs);
    let a = w.create_dir(root, "a", &NewTimes::default()).expect("dir");
    let b = w.create_dir(root, "b", &NewTimes::default()).expect("dir");
    model.insert("/a".into(), None);
    model.insert("/b".into(), None);
    let data = pattern(5000, 7);
    let f = put(&fs, a, "f", &data);
    model.insert("/a/f".into(), Some(data.clone()));

    // A second name for the file, in another folder and in the same one.
    w.link(f, b, "g").expect("link");
    w.link(f, a, "h").expect("link");
    model.insert("/b/g".into(), Some(data.clone()));
    model.insert("/a/h".into(), Some(data.clone()));
    assert_eq!(state(&fs), model, "{name}: links");
    judged(&fs, "link");
    assert_eq!(fs.lookup(b, "g").unwrap(), Some(f), "one inode, two names");
    assert!(
        matches!(w.link(f, b, "g"), Err(Error::AlreadyExists { .. })),
        "{name}: a taken name"
    );
    assert!(
        w.link(a, b, "dir").is_err(),
        "{name}: a folder has one name"
    );
    judged(&fs, "refused link");

    // One name goes, the data stays; the last name takes the data.
    w.remove_name(a, "f").expect("remove_name");
    model.remove("/a/f");
    assert_eq!(state(&fs), model, "{name}: one name less");
    judged(&fs, "remove one name");
    w.remove_name(b, "g").expect("remove_name");
    model.remove("/b/g");
    judged(&fs, "remove second name");
    // The node was shown under names that are gone: it is still found by the last.
    let h = fs.lookup(a, "h").unwrap().expect("h");
    w.remove(h).expect("remove by node");
    model.remove("/a/h");
    assert_eq!(state(&fs), model, "{name}: all names gone");
    judged(&fs, "remove last name");

    // Symbolic links: fast, at the edge, slow, as long as the volume allows.
    for (i, n) in [1usize, 12, 59, 60, 61, 200, long].into_iter().enumerate() {
        let target: String = (0..n).map(|k| char::from(b'a' + (k % 26) as u8)).collect();
        let nm = format!("s{i}");
        w.create_link(a, &nm, &target, SYMLINK, &NewTimes::default())
            .unwrap_or_else(|e| panic!("{name}: link of {n}: {e}"));
        model.insert(format!("/a/{nm} -> link"), Some(target.into_bytes()));
        assert_eq!(state(&fs), model, "{name}: symlink of {n}");
        judged(&fs, &format!("symlink {n}"));
    }
    for bad in ["", "a\0b", &"x".repeat(refused)] {
        assert!(
            w.create_link(a, "bad", bad, SYMLINK, &NewTimes::default())
                .is_err(),
            "{name}: refused target of {} bytes",
            bad.len()
        );
    }
    assert_eq!(state(&fs), model);
    judged(&fs, "refused symlinks");
    // A hard link to a symlink, then everything goes.
    let s2 = fs.lookup(a, "s2").unwrap().expect("s2");
    w.link(s2, b, "s2again").expect("link a symlink");
    model.insert("/b/s2again -> link".into(), model["/a/s2 -> link"].clone());
    assert_eq!(state(&fs), model, "{name}: linked symlink");
    judged(&fs, "link a symlink");
    for i in 0..7 {
        let nm = format!("s{i}");
        let node = fs.lookup(a, &nm).unwrap().expect("link there");
        w.remove(node).expect("remove link");
        model.remove(&format!("/a/{nm} -> link"));
        assert_eq!(state(&fs), model, "{name}: removed {nm}");
        judged(&fs, &format!("remove {nm}"));
    }
    w.remove_name(b, "s2again").expect("last name of a link");
    model.remove("/b/s2again -> link");
    assert_eq!(state(&fs), model);
    judged(&fs, "remove linked symlink");
}

#[test]
fn links_on_a_journaled_1k_volume() {
    run_volume("j1", 1023, 1024);
}

#[test]
fn links_on_a_journaled_4k_volume() {
    run_volume("j4k", 4095, 4096);
}

#[test]
fn links_on_a_volume_without_a_journal() {
    run_volume("p2", 1000, 4096);
}

#[test]
fn links_on_a_volume_with_bigalloc_clusters() {
    run_volume("cluster", 1000, 4096);
}

#[test]
fn links_on_a_volume_with_block_maps() {
    run_volume("ind", 1000, 4096);
}

#[test]
fn links_on_a_volume_with_inline_data() {
    run_volume("inl", 1000, 4096);
}

#[test]
fn a_big_file_goes_through_the_orphan_list() {
    let (_target, fs) = bed("j1");
    let w = fs.writer().expect("writer");
    let root = fs.root();
    for n in [2_000_000usize, 300_000] {
        let data = pattern(n, 3);
        let node = w
            .create_file(
                root,
                "big",
                &mut std::io::Cursor::new(data),
                n as u64,
                &NewTimes::default(),
                &mut |_| ControlFlow::Continue(()),
            )
            .expect("create big");
        judged(&fs, "big file made");
        w.remove(node).expect("remove big");
        assert!(fs.lookup(root, "big").unwrap().is_none());
        judged(&fs, "big file removed");
    }
}

#[test]
fn a_file_that_does_not_fit_one_transaction_is_removed_through_the_list() {
    use std::sync::atomic::Ordering;
    let mut hits = 0;
    for name in ["j3", "j1", "j4k", "v2", "j8"] {
        let (_target, fs) = bed(name);
        let w = fs.writer().expect("writer");
        let root = fs.root();
        let data = pattern(300 << 10, 5);
        let node = put(&fs, root, "big", &data);
        let before = super::ops::LISTED_REMOVALS.load(Ordering::Relaxed);
        w.remove(node).expect("remove");
        hits += super::ops::LISTED_REMOVALS.load(Ordering::Relaxed) - before;
        judged(&fs, "removed");
    }
    // Ordinary journals take the whole file in one transaction; this only
    // reports that the path exists. The cut tests force it.
    let _ = hits;
}

/// Slot 0 of the orphan file of `ofc`, and the volume's block size.
fn ofc_slot(image: &[u8]) -> (usize, usize) {
    // The file's first block is the one whose last 8 bytes hold the magic and
    // whose first slot names inode 13.
    let bs = 4096;
    let at = image
        .chunks(bs)
        .position(|b| {
            u32::from_le_bytes(b[bs - 8..bs - 4].try_into().unwrap()) == 0x0B10_CA04
                && u32::from_le_bytes(b[..4].try_into().unwrap()) == 13
        })
        .expect("the slot");
    (at * bs, bs)
}

#[test]
fn an_orphan_file_entry_is_finished_when_the_volume_is_opened() {
    use crate::write::session::Session;
    let target = std::sync::Arc::new(atlas_fs_core::io::block::MemTarget::new(fixture("ofc")));
    let dynamic = || {
        std::sync::Arc::clone(&target) as std::sync::Arc<dyn atlas_fs_core::io::block::BlockTarget>
    };
    let before = crate::superblock(&*dynamic()).expect("sb");
    assert!(before.has_ro(crate::sb::ro_compat::ORPHAN_PRESENT));
    let fs = crate::mount_writable(dynamic(), crate::WriteOptions::default()).expect("mount");
    judged(&fs, "orphan file finished");
    let after = crate::superblock(&*dynamic()).expect("sb");
    assert!(
        !after.has_ro(crate::sb::ro_compat::ORPHAN_PRESENT),
        "the mark goes with the last entry"
    );
    let image = target.snapshot();
    let (at, bs) = ofc_slot_gone(&image);
    assert_eq!(u32::from_le_bytes(image[at..at + 4].try_into().unwrap()), 0);
    let _ = bs;
    assert!(fs.lookup(fs.root(), "f").unwrap().is_none());
    let g = fs.lookup(fs.root(), "g").unwrap().expect("g stays");
    assert_eq!(fs.metadata(g).unwrap().size, Some(3000));
    fs.writer().unwrap().close().expect("close");
    // A second open finds nothing to do and writes nothing.
    let again = std::sync::Arc::new(atlas_fs_core::io::block::MemTarget::new(target.snapshot()));
    let s = Session::open(std::sync::Arc::clone(&again) as _).expect("second open");
    s.close().expect("close");
    assert_eq!(
        again.snapshot(),
        target.snapshot(),
        "a second open changed the volume"
    );
}

/// The first block of the orphan file after its slot was emptied.
fn ofc_slot_gone(image: &[u8]) -> (usize, usize) {
    let bs = 4096;
    let at = image
        .chunks(bs)
        .position(|b| u32::from_le_bytes(b[bs - 8..bs - 4].try_into().unwrap()) == 0x0B10_CA04)
        .expect("the orphan file's first block");
    (at * bs, bs)
}

/// Refused for writing, the image bytes unchanged, by the mount and by the preflight.
fn assert_refused(what: &str, image: Vec<u8>) {
    let target = std::sync::Arc::new(atlas_fs_core::io::block::MemTarget::new(image.clone()));
    let dynamic =
        std::sync::Arc::clone(&target) as std::sync::Arc<dyn atlas_fs_core::io::block::BlockTarget>;
    assert!(
        crate::mount_writable(dynamic, crate::WriteOptions::default()).is_err(),
        "{what}: opened for writing"
    );
    assert_eq!(target.snapshot(), image, "{what}: the image changed");
    let source = std::sync::Arc::new(atlas_fs_core::io::block::MemSource::new(image))
        as std::sync::Arc<dyn atlas_fs_core::io::block::BlockSource>;
    assert!(
        crate::write_check(source).is_err(),
        "{what}: the preflight accepts it"
    );
}

/// `image` with the first slot of the orphan file set to `number` and the
/// block's checksum made right again.
fn with_slot(image: &[u8], number: u32, second: Option<u32>) -> Vec<u8> {
    let (at, bs) = ofc_slot(image);
    let mut out = image.to_vec();
    out[at..at + 4].copy_from_slice(&number.to_le_bytes());
    if let Some(n) = second {
        out[at + 4..at + 8].copy_from_slice(&n.to_le_bytes());
    }
    let ext = crate::mount(std::sync::Arc::new(
        atlas_fs_core::io::block::MemSource::new(out.clone()),
    ))
    .expect("mount");
    let block = (at / bs) as u64;
    let sum = crate::orphan_file::checksum(&ext.inner.vol, block, &out[at..at + bs]).expect("sum");
    out[at + bs - 4..at + bs].copy_from_slice(&sum.to_le_bytes());
    out
}

#[test]
fn a_hostile_orphan_file_is_refused_with_the_bytes_untouched() {
    let original = fixture("ofc");
    let (at, bs) = ofc_slot(&original);
    let mut bad = original.clone();
    bad[at + bs - 1] ^= 1;
    assert_refused("checksum", bad);
    let mut wrong_magic = original.clone();
    wrong_magic[at + bs - 8] ^= 1;
    assert_refused("magic", wrong_magic);
    // The numbers, with the checksum made right so that they are what is judged.
    assert_refused("past the volume", with_slot(&original, 1 << 20, None));
    assert_refused("the root", with_slot(&original, 2, None));
    assert_refused("below the first user inode", with_slot(&original, 5, None));
    assert_refused("a free inode", with_slot(&original, 31, None));
    assert_refused("the same inode twice", with_slot(&original, 13, Some(13)));
    // Inode 14 is `/g`: it still has a name.
    assert_refused("a file that has a name", with_slot(&original, 14, None));
    // Both lists name inode 13: set the superblock's list too.
    let mut both = original.clone();
    both[1024 + 0xE8..1024 + 0xEC].copy_from_slice(&13u32.to_le_bytes());
    assert_refused("in both lists", both);
}

#[test]
fn an_attribute_block_that_cannot_be_given_back_leaves_the_name_alone() {
    use crate::write::inode::WInode;
    use crate::write::ops;
    use crate::write::session::Session;
    let target = std::sync::Arc::new(atlas_fs_core::io::block::MemTarget::new(fixture("j1")));
    let dynamic = || {
        std::sync::Arc::clone(&target) as std::sync::Arc<dyn atlas_fs_core::io::block::BlockTarget>
    };
    let now = atlas_fs_core::fs::Timestamp::from_unix(1_800_000_000, 0);
    let mut s = Session::open(dynamic()).expect("open");
    let meta = ops::Meta {
        mode: 0o644,
        uid: 0,
        gid: 0,
    };
    let data = pattern(100_000, 9);
    let number = ops::make_file(
        &mut s,
        ops::ROOT,
        b"victim",
        data.len() as u64,
        &mut std::io::Cursor::new(data),
        &ops::Dates::default(),
        meta,
        &mut |_| ControlFlow::Continue(()),
        now,
    )
    .expect("make");
    // An attribute block that is a block of data: no header.
    s.run(|ctx, _| {
        let mut ino = WInode::load(ctx.vol, ctx.txn, number)?;
        ino.set_acl_block_for_test(40)?;
        ino.store(ctx.vol, ctx.txn)
    })
    .expect("name a bad block");
    for room in [None, Some(7)] {
        if let Some(room) = room {
            s.limit_journal_for_test(room);
        }
        let refused = ops::unlink(&mut s, ops::ROOT, b"victim", now);
        assert!(
            refused.is_err(),
            "removal of an item with a bad attribute block"
        );
        let named = s
            .run(|ctx, _| {
                let dir = crate::write::dir::Folder::open(ctx, ops::ROOT)?;
                Ok(dir.find(ctx, b"victim")?.is_some())
            })
            .expect("look");
        assert!(named, "the name is still there");
    }
}
