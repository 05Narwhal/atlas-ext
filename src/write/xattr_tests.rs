// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Attributes written, through the public writable mount: every step is
//! followed by the reader's view and our own check. Also the block that
//! several inodes share, and the blocks a damaged volume holds.

use std::io::Cursor;
use std::ops::ControlFlow;
use std::sync::Arc;

use atlas_fs_core::error::Error;
use atlas_fs_core::fs::{FileSystem, LinkKind, NewTimes, NodeId, Timestamp};
use atlas_fs_core::io::block::{BlockTarget, MemTarget};

use super::inode::WInode;
use super::ops_tests::{bed, judged, put};
use super::txn::Txn;
use super::xattr;
use crate::test_image::{fixture, pattern};
use crate::{ExtWrite, WriteOptions, mount_writable};

const ACL_ACCESS: &str = "system.posix_acl_access";
const ACL_DEFAULT: &str = "system.posix_acl_default";

/// A valid access ACL: version 1, owner rw, a user (id 1000) rw, group r, mask rw, other r.
fn acl() -> Vec<u8> {
    let mut v = vec![1, 0, 0, 0];
    for (tag, perm, id) in [
        (1u16, 6u16, None),
        (2, 6, Some(1000u32)),
        (4, 4, None),
        (0x10, 6, None),
        (0x20, 4, None),
    ] {
        v.extend(tag.to_le_bytes());
        v.extend(perm.to_le_bytes());
        if let Some(id) = id {
            v.extend(id.to_le_bytes());
        }
    }
    v
}

fn write(
    fs: &ExtWrite,
    node: NodeId,
    name: &str,
    value: &[u8],
) -> atlas_fs_core::error::Result<()> {
    fs.writer().expect("writer").write_xattr(
        node,
        name,
        &mut Cursor::new(value.to_vec()),
        value.len() as u64,
        &mut |_| ControlFlow::Continue(()),
    )
}

fn read(fs: &ExtWrite, node: NodeId, name: &str) -> Option<Vec<u8>> {
    fs.read_xattr(node, name, 1 << 20).expect("read_xattr")
}

fn names(fs: &ExtWrite, node: NodeId) -> Vec<String> {
    let mut v: Vec<String> = fs
        .xattrs(node)
        .expect("xattrs")
        .into_iter()
        .map(|x| x.name)
        .collect();
    v.sort();
    v
}

/// The block of attributes an inode names and its `i_blocks`.
fn peek(target: &Arc<MemTarget>, number: u32) -> (u64, u64) {
    // The session holds the volume dirty: look at it without the writer's refusal.
    let t = Arc::clone(target) as Arc<dyn BlockTarget>;
    let sb = crate::superblock(&*t).expect("superblock");
    let vol = crate::Volume::new(t, sb);
    let ino = WInode::load(&vol, &Txn::new(), number).expect("inode");
    (ino.acl_block(), ino.sectors())
}

fn run_volume(name: &str) {
    let (target, fs) = bed(name);
    let w = fs.writer().expect("writer");
    let root = fs.root();
    let dir = w
        .create_dir(root, "xdir", &NewTimes::default())
        .expect("dir");
    let f = put(&fs, dir, "xfile", &pattern(100, 3));
    let number = u32::try_from(f.0).expect("number");
    let (_, sectors0) = peek(&target, number);
    let mut model: std::collections::BTreeMap<String, Vec<u8>> = Default::default();
    let check = |fs: &ExtWrite, model: &std::collections::BTreeMap<String, Vec<u8>>, step: &str| {
        assert_eq!(
            names(fs, f),
            model.keys().cloned().collect::<Vec<_>>(),
            "{name}: {step}: the names"
        );
        for (k, v) in model {
            assert_eq!(
                read(fs, f, k).as_deref(),
                Some(v.as_slice()),
                "{name}: {step}: {k}"
            );
        }
        judged(fs, step);
    };
    let big = |n: usize, seed: u8| pattern(n, seed);

    for (k, v) in [
        ("user.small", b"v1".to_vec()),
        ("user.big", big(600, 1)),
        (
            "security.selinux",
            b"unconfined_u:object_r:user_home_t:s0\0".to_vec(),
        ),
        ("trusted.t", b"tt".to_vec()),
        (ACL_ACCESS, acl()),
        ("user.empty", Vec::new()),
        ("user.\u{e9}t\u{e9}", b"utf8 name".to_vec()),
    ] {
        write(&fs, f, k, &v).unwrap_or_else(|e| panic!("{name}: {k}: {e}"));
        model.insert(k.to_owned(), v);
        check(&fs, &model, k);
    }
    // Replacing: larger, smaller, the same, across the inode and the block.
    for (k, v) in [
        ("user.big", big(700, 2)),
        ("user.big", big(3, 3)),
        ("user.small", big(500, 4)),
        ("user.small", b"v2".to_vec()),
        ("user.small", b"v2".to_vec()),
        (ACL_ACCESS, {
            let mut a = acl();
            a.extend(8u16.to_le_bytes());
            a.extend(4u16.to_le_bytes());
            a.extend(77u32.to_le_bytes());
            a
        }),
    ] {
        write(&fs, f, k, &v).unwrap_or_else(|e| panic!("{name}: replace {k}: {e}"));
        model.insert(k.to_owned(), v);
        check(&fs, &model, &format!("replace {k}"));
    }
    // A value no block can hold, and a name that is not kept: nothing changes.
    let before = target.snapshot();
    for (k, v) in [
        ("user.huge", big(70_000, 5)),
        ("user.toobig", big(2_000_000, 5)),
        ("system.data", b"x".to_vec()),
        ("system.richacl", b"x".to_vec()),
        ("lustre.x", b"x".to_vec()),
        ("user.", b"x".to_vec()),
        (ACL_ACCESS, b"not an acl".to_vec()),
        (ACL_ACCESS, vec![2, 0, 0, 0]),
        (ACL_DEFAULT, acl()),
    ] {
        assert!(write(&fs, f, k, &v).is_err(), "{name}: {k} is refused");
    }
    assert!(
        write(&fs, f, &format!("user.{}", "n".repeat(300)), b"v").is_err(),
        "{name}: a name that long"
    );
    assert_eq!(target.snapshot(), before, "{name}: refusals write nothing");
    check(&fs, &model, "after refusals");

    // A folder takes a default ACL and keeps it.
    write(&fs, dir, ACL_DEFAULT, &acl()).expect("default ACL on a folder");
    assert_eq!(read(&fs, dir, ACL_DEFAULT), Some(acl()));
    judged(&fs, "folder acl");

    // Removing: one at a time; a name that is not there is said so.
    let keys: Vec<String> = model.keys().cloned().collect();
    for k in keys {
        w.remove_xattr(f, &k).expect("remove_xattr");
        model.remove(&k);
        check(&fs, &model, &format!("remove {k}"));
    }
    assert!(matches!(
        w.remove_xattr(f, "user.small"),
        Err(Error::NoSuchStream { .. })
    ));
    let (acl_block, sectors) = peek(&target, number);
    assert_eq!(acl_block, 0, "{name}: no block left");
    assert_eq!(sectors, sectors0, "{name}: the count of sectors is back");
}

#[test]
fn attributes_on_volumes_with_and_without_room_in_the_inode() {
    for name in ["inl", "j1", "j4k", "p2", "ind", "cluster", "k4", "j8"] {
        run_volume(name);
    }
}

#[test]
fn an_attribute_stays_in_the_inode_when_it_fits() {
    // `inl` has 256-byte inodes: a short value needs no block.
    let (target, fs) = bed("inl");
    let f = put(&fs, fs.root(), "f", &pattern(2000, 1));
    write(&fs, f, "user.a", b"short").expect("write");
    let number = u32::try_from(f.0).expect("number");
    assert_eq!(peek(&target, number).0, 0, "no block for a short value");
    write(&fs, f, "user.b", &pattern(500, 2)).expect("write");
    assert_ne!(peek(&target, number).0, 0, "a long value takes the block");
    // The short one stays where it was: removing the long one frees the block.
    fs.writer()
        .expect("w")
        .remove_xattr(f, "user.b")
        .expect("rm");
    assert_eq!(peek(&target, number).0, 0);
    assert_eq!(read(&fs, f, "user.a").as_deref(), Some(&b"short"[..]));
    judged(&fs, "in the inode");
}

#[test]
fn an_inline_file_keeps_its_data_beside_attributes() {
    let (_target, fs) = bed("inl");
    let data = pattern(50, 9);
    let f = put(&fs, fs.root(), "tiny", &data);
    write(&fs, f, "user.k", b"value").expect("write");
    judged(&fs, "inline file with an attribute");
    let src = fs.open(f, atlas_fs_core::fs::Stream::Data).expect("open");
    let mut buf = vec![0u8; 50];
    src.read_at(0, &mut buf).expect("read");
    assert_eq!(buf, data);
    // The file grows past the inline room and the attribute survives.
    let grown = pattern(20_000, 4);
    fs.writer()
        .expect("w")
        .overwrite(
            f,
            &mut Cursor::new(grown.clone()),
            grown.len() as u64,
            &NewTimes::default(),
            &mut |_| ControlFlow::Continue(()),
        )
        .expect("overwrite");
    assert_eq!(read(&fs, f, "user.k").as_deref(), Some(&b"value"[..]));
    judged(&fs, "grown");
    // And an attribute that does not fit beside the inline data goes to the block.
    write(&fs, f, "user.big", &pattern(700, 5)).expect("write");
    judged(&fs, "block after growth");
}

#[test]
fn links_and_special_files_keep_their_kind_of_attributes() {
    let (_target, fs) = bed("j1");
    let root = fs.root();
    let w = fs.writer().expect("writer");
    let l = w
        .create_link(
            root,
            "l",
            "target",
            LinkKind::Symlink { directory: false },
            &NewTimes::default(),
        )
        .expect("link");
    // Linux keeps `user.*` off symbolic links; `security.*` and `trusted.*` are fine.
    assert!(write(&fs, l, "user.a", b"x").is_err());
    write(&fs, l, "security.selinux", b"ctx").expect("security on a link");
    judged(&fs, "link");
    // A file copied to a second name keeps one set of attributes.
    let f = put(&fs, root, "f", &pattern(10, 1));
    write(&fs, f, "user.a", &pattern(300, 1)).expect("write");
    w.link(f, root, "g").expect("link");
    assert_eq!(read(&fs, f, "user.a"), Some(pattern(300, 1)));
    judged(&fs, "hard linked");
    w.remove_name(root, "g").expect("remove_name");
    w.remove(f).expect("remove");
    judged(&fs, "removed with its block");
}

/// A session of its own, for what the public mount cannot be made to do.
fn session_with_two_files() -> (Arc<MemTarget>, super::session::Session, u32, u32) {
    use super::ops;
    let target = Arc::new(MemTarget::new(fixture("j1")));
    let mut s =
        super::session::Session::open(Arc::clone(&target) as Arc<dyn BlockTarget>).expect("open");
    let now = Timestamp::from_unix(1_800_000_000, 0);
    let meta = ops::Meta {
        mode: 0o644,
        uid: 0,
        gid: 0,
    };
    let make = |s: &mut super::session::Session, name: &[u8]| {
        let data = pattern(100, 1);
        ops::make_file(
            s,
            ops::ROOT,
            name,
            data.len() as u64,
            &mut Cursor::new(data),
            &ops::Dates::default(),
            meta,
            &mut |_| ControlFlow::Continue(()),
            now,
        )
        .expect("make")
    };
    let a = make(&mut s, b"a");
    let b = make(&mut s, b"b");
    (target, s, a, b)
}

fn checked(s: &mut super::session::Session, step: &str) {
    let report = super::check::check(s).expect("check");
    assert!(report.problems.is_empty(), "{step}: {:?}", report.problems);
}

#[test]
fn a_block_that_two_inodes_share_is_copied_not_changed() {
    let now = Timestamp::from_unix(1_800_000_100, 0);
    let (target, mut s, a, b) = session_with_two_files();
    xattr::set(&mut s, a, "user.big", &pattern(600, 1), now).expect("set");
    let (shared, _) = peek_block(&mut s, a);
    assert_ne!(shared, 0);
    // The second inode names the same block, as the kernel does for equal contents.
    s.run(|ctx, _| {
        let mut ino = WInode::load(ctx.vol, ctx.txn, b)?;
        let at = shared;
        let mut raw = ctx.txn.read(ctx.vol, at)?.to_vec();
        raw[4..8].copy_from_slice(&2u32.to_le_bytes());
        if ctx.vol.sb.metadata_csum() {
            let sum = super::xattr::sum_for_test(ctx.vol.sb.csum_seed, at, &raw);
            raw[16..20].copy_from_slice(&sum.to_le_bytes());
        }
        ctx.txn.put(ctx.vol, at, raw)?;
        ino.set_acl_block(at)?;
        let more = ino.sectors().saturating_add(super::xattr::unit(ctx));
        ino.set_sectors(ctx.vol, more)?;
        ino.store(ctx.vol, ctx.txn)
    })
    .expect("share");
    checked(&mut s, "shared");
    // Changing b's attributes copies the block: a's keeps its contents.
    let a_before = block_bytes(&mut s, shared);
    xattr::set(&mut s, b, "user.other", b"x", now).expect("set on the sharer");
    checked(&mut s, "copied");
    let (b_block, _) = peek_block(&mut s, b);
    assert_ne!(b_block, shared, "the sharer got a block of its own");
    let (a_block, _) = peek_block(&mut s, a);
    assert_eq!(a_block, shared, "the other keeps the old block");
    let a_after = block_bytes(&mut s, shared);
    assert_eq!(&a_after[4..8], &1u32.to_le_bytes(), "one owner left");
    assert_eq!(
        a_after.get(32..),
        a_before.get(32..),
        "its entries are as they were"
    );
    drop(target);
    // Removing the last attribute of the sharer frees its block; a's stays.
    xattr::remove(&mut s, b, "user.other", now).expect("remove");
    xattr::remove(&mut s, b, "user.big", now).expect("remove");
    assert_eq!(peek_block(&mut s, b).0, 0);
    assert_eq!(peek_block(&mut s, a).0, shared);
}

fn peek_block(s: &mut super::session::Session, number: u32) -> (u64, u64) {
    s.run(|ctx, _| {
        let ino = WInode::load(ctx.vol, ctx.txn, number)?;
        Ok((ino.acl_block(), ino.sectors()))
    })
    .expect("peek")
}

fn block_bytes(s: &mut super::session::Session, at: u64) -> Vec<u8> {
    s.run(|ctx, _| Ok(ctx.txn.read(ctx.vol, at)?.to_vec()))
        .expect("block")
}

#[test]
fn the_check_names_a_wrong_owner_count_a_wrong_hash_and_an_order_that_is_not() {
    let now = Timestamp::from_unix(1_800_000_100, 0);
    let (_target, mut s, a, _b) = session_with_two_files();
    xattr::set(&mut s, a, "user.big", &pattern(600, 1), now).expect("set");
    xattr::set(&mut s, a, "user.aa", &pattern(300, 2), now).expect("set");
    checked(&mut s, "as written");
    let (at, _) = peek_block(&mut s, a);
    let damage = |s: &mut super::session::Session, f: &dyn Fn(&mut Vec<u8>)| {
        s.run(|ctx, _| {
            let mut raw = ctx.txn.read(ctx.vol, at)?.to_vec();
            f(&mut raw);
            if ctx.vol.sb.metadata_csum() {
                let sum = super::xattr::sum_for_test(ctx.vol.sb.csum_seed, at, &raw);
                raw[16..20].copy_from_slice(&sum.to_le_bytes());
            }
            ctx.txn.put(ctx.vol, at, raw)
        })
        .expect("damage");
    };
    let original = block_bytes(&mut s, at);
    let restore = |s: &mut super::session::Session| {
        let original = original.clone();
        damage(s, &move |raw| raw.copy_from_slice(&original));
    };
    // The count says two, one inode names it.
    damage(&mut s, &|raw| {
        raw[4..8].copy_from_slice(&2u32.to_le_bytes())
    });
    let report = super::check::check(&mut s).expect("check");
    assert!(
        report.problems.iter().any(|p| p.message.contains("owners")),
        "{:?}",
        report.problems
    );
    restore(&mut s);
    checked(&mut s, "restored");
    // An entry's hash.
    damage(&mut s, &|raw| raw[32 + 12] ^= 1);
    let report = super::check::check(&mut s).expect("check");
    assert!(
        report.problems.iter().any(|p| p.message.contains("hash")),
        "{:?}",
        report.problems
    );
    restore(&mut s);
    // The header's hash.
    damage(&mut s, &|raw| raw[12] ^= 1);
    let report = super::check::check(&mut s).expect("check");
    assert!(
        report.problems.iter().any(|p| p.message.contains("hash")),
        "{:?}",
        report.problems
    );
    restore(&mut s);
    // The first two entries swapped: out of order (each entry is 20 bytes for these names).
    damage(&mut s, &|raw| {
        let (x, y) = (raw[32..52].to_vec(), raw[52..72].to_vec());
        raw[32..52].copy_from_slice(&y);
        raw[52..72].copy_from_slice(&x);
    });
    let report = super::check::check(&mut s).expect("check");
    assert!(
        report.problems.iter().any(|p| p.message.contains("order")),
        "{:?}",
        report.problems
    );
    restore(&mut s);
    checked(&mut s, "restored again");
}

#[test]
fn damaged_attribute_blocks_are_refused_and_nothing_is_written() {
    let now = Timestamp::from_unix(1_800_000_100, 0);
    for (what, damage) in [
        ("bad magic", (0usize, 0xFFu8)),
        ("blocks count", (8, 2)),
        ("owner count zero", (4, 0)),
    ] {
        let (target, mut s, a, _b) = session_with_two_files();
        xattr::set(&mut s, a, "user.big", &pattern(600, 1), now).expect("set");
        let (at, _) = peek_block(&mut s, a);
        s.run(|ctx, _| {
            let mut raw = ctx.txn.read(ctx.vol, at)?.to_vec();
            if damage.0 == 4 {
                raw[4..8].fill(0);
            } else {
                raw[damage.0] = damage.1;
            }
            if ctx.vol.sb.metadata_csum() {
                let sum = super::xattr::sum_for_test(ctx.vol.sb.csum_seed, at, &raw);
                raw[16..20].copy_from_slice(&sum.to_le_bytes());
            }
            ctx.txn.put(ctx.vol, at, raw)
        })
        .expect("damage");
        let before = target.snapshot();
        assert!(
            xattr::set(&mut s, a, "user.x", b"v", now).is_err(),
            "{what}"
        );
        assert!(xattr::remove(&mut s, a, "user.big", now).is_err(), "{what}");
        assert_eq!(target.snapshot(), before, "{what}: nothing written");
    }
}

#[test]
fn a_value_in_an_inode_of_its_own_is_refused_not_guessed() {
    let now = Timestamp::from_unix(1_800_000_100, 0);
    let (target, mut s, a, _b) = session_with_two_files();
    xattr::set(&mut s, a, "user.big", &pattern(600, 1), now).expect("set");
    let (at, _) = peek_block(&mut s, a);
    s.run(|ctx, _| {
        let mut raw = ctx.txn.read(ctx.vol, at)?.to_vec();
        raw[32 + 4..32 + 8].copy_from_slice(&15u32.to_le_bytes());
        if ctx.vol.sb.metadata_csum() {
            let sum = super::xattr::sum_for_test(ctx.vol.sb.csum_seed, at, &raw);
            raw[16..20].copy_from_slice(&sum.to_le_bytes());
        }
        ctx.txn.put(ctx.vol, at, raw)
    })
    .expect("damage");
    let before = target.snapshot();
    assert!(matches!(
        xattr::set(&mut s, a, "user.x", b"v", now),
        Err(Error::Unsupported(_))
    ));
    assert_eq!(target.snapshot(), before);
}

#[test]
fn the_volume_closes_and_opens_again_with_its_attributes() {
    let (target, fs) = bed("j4k");
    let f = put(&fs, fs.root(), "f", &pattern(100, 1));
    write(&fs, f, "user.a", &pattern(300, 1)).expect("write");
    write(&fs, f, ACL_ACCESS, &acl()).expect("acl");
    fs.writer().expect("w").close().expect("close");
    let fs2 = mount_writable(
        Arc::clone(&target) as Arc<dyn BlockTarget>,
        WriteOptions::default(),
    )
    .expect("again");
    assert_eq!(read(&fs2, f, "user.a"), Some(pattern(300, 1)));
    assert_eq!(read(&fs2, f, ACL_ACCESS), Some(acl()));
    judged(&fs2, "reopened");
}

#[test]
fn a_full_block_says_so_and_changes_nothing() {
    // 1 KiB blocks: three values of 400 bytes do not share one block.
    let (target, fs) = bed("j1");
    let f = put(&fs, fs.root(), "f", &pattern(10, 1));
    write(&fs, f, "user.a", &pattern(400, 1)).expect("first");
    write(&fs, f, "user.b", &pattern(400, 2)).expect("second");
    let before = target.snapshot();
    let refused = write(&fs, f, "user.c", &pattern(400, 3));
    assert!(matches!(refused, Err(Error::NoSpace { .. })), "{refused:?}");
    // Growing one of them past the block is refused the same way.
    let refused = write(&fs, f, "user.a", &pattern(900, 4));
    assert!(matches!(refused, Err(Error::NoSpace { .. })), "{refused:?}");
    assert_eq!(target.snapshot(), before, "nothing written");
    assert_eq!(read(&fs, f, "user.a"), Some(pattern(400, 1)));
    judged(&fs, "after a full block");
}
