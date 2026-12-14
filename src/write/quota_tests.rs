// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Quotas: every operation through the writable mount on volumes the kernel
//! filled (`q4`, `q1`), judged by our own check, which works the usage out
//! from every inode and compares it with the quota files; a count set wrong
//! by hand is named (the oracle's negative control); hostile quota files are
//! refused by the mount and the preflight with the image unchanged.

use std::io::Cursor;
use std::ops::ControlFlow;
use std::sync::Arc;

use atlas_fs_core::fs::{FileSystem, LinkKind, NewTimes, NodeId};
use atlas_fs_core::io::block::{BlockSource, BlockTarget, MemSource, MemTarget};

use super::ops_tests::{bed, judged, put};
use super::quota::{Found, QFile};
use super::session::Session;
use crate::test_image::{fixture, pattern};

/// Byte offset in the image of quota block `q` of the file of `kind`.
fn qblock(image: &[u8], kind: usize, q: u32) -> usize {
    let target = Arc::new(MemTarget::new(image.to_vec()));
    let mut s = Session::open(target as Arc<dyn BlockTarget>).expect("open");
    let bs = s.vol.block_len();
    let (p, at) = s
        .run(|ctx, _| {
            let n = ctx.vol.sb.quota_inodes[kind];
            QFile::open(ctx, kind, n)?.locate(ctx, q)
        })
        .expect("locate");
    usize::try_from(p * bs).unwrap() + at
}

/// The leaf and slot of `id` in the file of `kind`.
fn entry_of(image: &[u8], kind: usize, id: u32) -> (u32, usize) {
    let target = Arc::new(MemTarget::new(image.to_vec()));
    let mut s = Session::open(target as Arc<dyn BlockTarget>).expect("open");
    s.run(|ctx, _| {
        let n = ctx.vol.sb.quota_inodes[kind];
        match QFile::open(ctx, kind, n)?.find(ctx, id)? {
            Found::Entry(l, s) => Ok((l, s)),
            _ => panic!("no entry for {id}"),
        }
    })
    .expect("find")
}

fn le32_at(image: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(image[at..at + 4].try_into().unwrap())
}

fn set32(image: &mut [u8], at: usize, v: u32) {
    image[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// The project id and flags of `node`, read from the image by the reader.
fn project_of(target: &Arc<MemTarget>, node: NodeId) -> (u32, u32) {
    let source = Arc::new(MemSource::new(target.snapshot())) as Arc<dyn BlockSource>;
    let ext = crate::mount(source).expect("mount");
    let inode = ext
        .inner
        .vol
        .inode(u32::try_from(node.0).unwrap())
        .expect("inode");
    (inode.projid, inode.flags)
}

fn kernel_volumes_are_judged_clean(name: &str) {
    let (_t, fs) = bed(name);
    judged(&fs, &format!("{name} as the kernel left it"));
}

#[test]
fn kernel_volumes_check_clean() {
    kernel_volumes_are_judged_clean("q4");
    kernel_volumes_are_judged_clean("q1");
}

fn run_volume(name: &str) {
    let (target, fs) = bed(name);
    let w = fs.writer().expect("writer");
    let root = fs.root();
    let x = w.create_dir(root, "x", &NewTimes::default()).expect("dir");
    judged(&fs, "folder");
    // New ids: more than one leaf holds (14), and ids whose high bytes need
    // new nodes at every level.
    let mut ids: Vec<u32> = (0..20).map(|i| 3000 + i).collect();
    ids.extend([70_000, 0x0100_0000, 0xFFFF_FFF0, 0x0201_0203]);
    let mut nodes = Vec::new();
    for (i, &id) in ids.iter().enumerate() {
        let f = put(&fs, x, &format!("f{i}"), &pattern(1000 + i * 700, 3));
        w.set_owner(f, id, id.wrapping_add(1)).expect("owner");
        judged(&fs, &format!("owner {id}"));
        nodes.push(f);
    }
    // Grow, shrink and empty files of the new ids.
    w.overwrite(
        nodes[0],
        &mut Cursor::new(pattern(300_000, 5)),
        300_000,
        &NewTimes::default(),
        &mut |_| ControlFlow::Continue(()),
    )
    .expect("grow");
    judged(&fs, "grow");
    w.overwrite(
        nodes[0],
        &mut Cursor::new(Vec::new()),
        0,
        &NewTimes::default(),
        &mut |_| ControlFlow::Continue(()),
    )
    .expect("empty");
    judged(&fs, "empty");

    // Items made in the project folder take its project; folders its flag.
    let p = fs.lookup(root, "p").unwrap().expect("/p");
    let pf = put(&fs, p, "new", &pattern(9000, 1));
    let pd = w.create_dir(p, "sub", &NewTimes::default()).expect("dir");
    let pl = w
        .create_link(
            p,
            "l",
            "new",
            LinkKind::Symlink { directory: false },
            &NewTimes::default(),
        )
        .expect("link");
    judged(&fs, "project items");
    let inherit = crate::inode::flags::PROJINHERIT;
    assert_eq!(project_of(&target, pf).0, 7, "{name}: file project");
    assert_eq!(project_of(&target, pl).0, 7, "{name}: link project");
    assert_eq!(
        project_of(&target, pd),
        (7, project_of(&target, pd).1 | inherit)
    );
    assert_eq!(
        project_of(&target, pf).1 & inherit,
        0,
        "{name}: files take no flag"
    );
    // An item of another project is not moved or linked in.
    assert!(
        w.rename(nodes[1], p, "moved").is_err(),
        "{name}: moved into a project"
    );
    assert!(
        w.link(nodes[1], p, "linked").is_err(),
        "{name}: linked into a project"
    );
    // Inside the project it moves freely.
    w.rename(pf, pd, "moved").expect("move inside the project");
    judged(&fs, "refused moves");

    // Hard links charge once; removal gives back.
    w.link(nodes[2], root, "second").expect("link");
    judged(&fs, "hard link");
    for (i, &f) in nodes.iter().enumerate() {
        if i == 2 {
            w.remove_name(root, "second").expect("remove_name");
        }
        w.remove(f).expect("remove");
        judged(&fs, &format!("remove {i}"));
    }
    w.remove(fs.lookup(p, "l").unwrap().unwrap())
        .expect("remove link");
    judged(&fs, "removed all");
    // The ids keep their (now empty) entries; a new item of one charges again.
    let again = put(&fs, x, "again", &pattern(5000, 9));
    w.set_owner(again, 3005, 0).expect("owner");
    judged(&fs, "an id charged again");
    w.close().expect("close");
}

#[test]
fn charges_follow_every_operation() {
    run_volume("q4");
    run_volume("q1");
}

/// The oracle names a count set wrong by hand.
#[test]
fn a_wrong_count_is_named() {
    let image = fixture("q4");
    let (leaf, slot) = entry_of(&image, 0, 1000);
    let at = qblock(&image, 0, leaf) + 16 + slot * 72 + 48;
    let mut bad = image.clone();
    let used = u64::from_le_bytes(bad[at..at + 8].try_into().unwrap());
    bad[at..at + 8].copy_from_slice(&(used + 4096).to_le_bytes());
    let target = Arc::new(MemTarget::new(bad));
    let fs = crate::mount_writable(
        Arc::clone(&target) as Arc<dyn BlockTarget>,
        crate::WriteOptions::default(),
    )
    .expect("a wrong count is no reason to refuse");
    let report = fs.writer().unwrap().check().unwrap();
    assert!(
        report
            .problems
            .iter()
            .any(|p| format!("{p:?}").contains("user quota of id 1000")),
        "{:?}",
        report.problems
    );
}

/// Refused for writing, the image bytes unchanged, by the mount and by the preflight.
fn assert_refused(what: &str, image: Vec<u8>) {
    let target = Arc::new(MemTarget::new(image.clone()));
    assert!(
        crate::mount_writable(
            Arc::clone(&target) as Arc<dyn BlockTarget>,
            crate::WriteOptions::default()
        )
        .is_err(),
        "{what}: opened for writing"
    );
    assert_eq!(target.snapshot(), image, "{what}: the image changed");
    let source = Arc::new(MemSource::new(image)) as Arc<dyn BlockSource>;
    assert!(
        crate::write_check(source).is_err(),
        "{what}: the preflight accepts it"
    );
}

#[test]
fn hostile_quota_files_are_refused() {
    let image = fixture("q4");
    let head = qblock(&image, 0, 0);
    let root = qblock(&image, 0, 1);
    let (leaf, slot) = entry_of(&image, 0, 1000);
    let leaf_at = qblock(&image, 0, leaf);
    let first = le32_at(&image, root);
    let blocks = le32_at(&image, head + 0x14);
    type Mutation = Box<dyn Fn(&mut Vec<u8>)>;
    let cases: Vec<(&str, Mutation)> = vec![
        ("magic", Box::new(move |i| set32(i, head, 0))),
        ("version", Box::new(move |i| set32(i, head + 4, 2))),
        (
            "block count",
            Box::new(move |i| set32(i, head + 0x14, blocks + 1)),
        ),
        (
            "pointer past the end",
            Box::new(move |i| set32(i, root, blocks + 5)),
        ),
        ("pointer at the root", Box::new(move |i| set32(i, root, 1))),
        (
            "node reached twice",
            Box::new(move |i| set32(i, root + 4, first)),
        ),
        ("leaf count", Box::new(move |i| set32(i, leaf_at + 8, 9))),
        (
            "entry off its path",
            Box::new(move |i| set32(i, leaf_at + 16 + slot * 72, 1234)),
        ),
        (
            "free list at a node",
            Box::new(move |i| set32(i, head + 0x1C, first)),
        ),
        (
            "free list loop",
            Box::new(move |i| {
                set32(i, head + 0x1C, leaf);
                set32(i, leaf_at, leaf);
            }),
        ),
    ];
    for (what, f) in cases {
        let mut bad = image.clone();
        f(&mut bad);
        assert_refused(what, bad);
    }
}
