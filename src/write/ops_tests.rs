// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Julian A. Loy.

//! The operations through the public writable mount, against a model of what
//! the volume must list: every step is followed by the reader's view, our own
//! check, and the identity moving.

use std::collections::BTreeMap;
use std::io::{Cursor, Read};
use std::ops::ControlFlow;
use std::sync::Arc;

use atlas_fs_core::error::Error;
use atlas_fs_core::fs::{
    DirBatch, DirProgress, FileSystem, NewTimes, NodeId, NodeKind, SetTimes, Stream, Timestamp,
};
use atlas_fs_core::io::block::{BlockTarget, MemTarget};

use crate::test_image::{fixture, pattern};
use crate::{ExtWrite, WriteOptions, mount_writable};

fn bed(name: &str) -> (Arc<MemTarget>, ExtWrite) {
    let target = Arc::new(MemTarget::new(fixture(name)));
    let fs = mount_writable(
        Arc::clone(&target) as Arc<dyn BlockTarget>,
        WriteOptions::default(),
    )
    .expect("mount for writing");
    (target, fs)
}

/// Every path under `dir` with its bytes (`None` for a folder).
fn walk(fs: &ExtWrite, dir: NodeId, prefix: &str, out: &mut BTreeMap<String, Option<Vec<u8>>>) {
    let mut stream = fs.read_dir(dir).expect("read_dir");
    let mut items = Vec::new();
    loop {
        let mut batch = DirBatch::new();
        let more = stream.next_batch(&mut batch, 64).expect("batch");
        for e in batch.iter() {
            items.push((e.node, e.name.to_owned(), e.kind));
        }
        if more == DirProgress::Done {
            break;
        }
    }
    for (node, name, kind) in items {
        let path = format!("{prefix}/{name}");
        match kind {
            NodeKind::Directory => {
                out.insert(path.clone(), None);
                walk(fs, node, &path, out);
            }
            NodeKind::File => {
                let size = fs.metadata(node).expect("metadata").size.unwrap_or(0);
                let mut buf = vec![0u8; usize::try_from(size).expect("size")];
                if size > 0 {
                    let src = fs.open(node, Stream::Data).expect("open");
                    src.read_at(0, &mut buf).expect("read");
                }
                out.insert(path, Some(buf));
            }
            _ => {
                out.insert(path, Some(Vec::new()));
            }
        }
    }
}

fn state(fs: &ExtWrite) -> BTreeMap<String, Option<Vec<u8>>> {
    let mut out = BTreeMap::new();
    walk(fs, fs.root(), "", &mut out);
    out
}

fn judged(fs: &ExtWrite, step: &str) {
    let report = fs.writer().expect("writer").check().expect("check");
    assert!(report.problems.is_empty(), "{step}: {:?}", report.problems);
}

fn put(fs: &ExtWrite, parent: NodeId, name: &str, data: &[u8]) -> NodeId {
    let w = fs.writer().expect("writer");
    w.create_file(
        parent,
        name,
        &mut Cursor::new(data.to_vec()),
        data.len() as u64,
        &NewTimes::default(),
        &mut |_| ControlFlow::Continue(()),
    )
    .expect("create_file")
}

fn run_volume(name: &str) {
    let (_target, fs) = bed(name);
    let w = fs.writer().expect("writer");
    let root = fs.root();
    let mut model = state(&fs);
    let before = fs.identity().expect("identity");
    let sizes = [0usize, 1, 60, 61, 1023, 1024, 4097, 70_000, 400_000];
    let top = w
        .create_dir(root, "ops", &NewTimes::default())
        .expect("dir");
    model.insert("/ops".into(), None);
    judged(&fs, "folder");
    for (i, &n) in sizes.iter().enumerate() {
        let data = pattern(n, u8::try_from(i).expect("small"));
        put(&fs, top, &format!("f{i}"), &data);
        model.insert(format!("/ops/f{i}"), Some(data));
        assert_eq!(state(&fs), model, "{name}: create {n}");
        judged(&fs, &format!("create {n}"));
    }
    assert_ne!(fs.identity().expect("identity"), before, "identity moves");
    // Overwrite: grow, then shrink.
    let node = fs.lookup(top, "f3").expect("lookup").expect("there");
    for (n, seed) in [(9000usize, 40u8), (10, 41)] {
        let data = pattern(n, seed);
        w.overwrite(
            node,
            &mut Cursor::new(data.clone()),
            n as u64,
            &NewTimes::default(),
            &mut |_| ControlFlow::Continue(()),
        )
        .expect("overwrite");
        model.insert("/ops/f3".into(), Some(data));
        assert_eq!(state(&fs), model, "{name}: overwrite {n}");
        judged(&fs, "overwrite");
    }
    // Rename in place, and move into a new folder.
    let sub = w.create_dir(top, "sub", &NewTimes::default()).expect("sub");
    model.insert("/ops/sub".into(), None);
    let f1 = fs.lookup(top, "f1").expect("lookup").expect("there");
    w.rename(f1, top, "renamed").expect("rename");
    let moved = model.remove("/ops/f1").expect("model");
    model.insert("/ops/renamed".into(), moved);
    w.rename(f1, sub, "moved").expect("move");
    let moved = model.remove("/ops/renamed").expect("model");
    model.insert("/ops/sub/moved".into(), moved);
    assert_eq!(state(&fs), model, "{name}: rename and move");
    judged(&fs, "rename and move");
    // A folder moves with its content, and cannot move into itself.
    let inner = w
        .create_dir(sub, "inner", &NewTimes::default())
        .expect("inner");
    model.insert("/ops/sub/inner".into(), None);
    let err = w.rename(top, inner, "loop").expect_err("into itself");
    assert!(matches!(err, Error::InvalidName { .. }), "{err:?}");
    w.rename(sub, root, "sub2").expect("move folder");
    for k in ["", "/moved", "/inner"] {
        if let Some(v) = model.remove(&format!("/ops/sub{k}")) {
            model.insert(format!("/sub2{k}"), v);
        }
    }
    assert_eq!(state(&fs), model, "{name}: folder move");
    judged(&fs, "folder move");
    // Taken names are refused and cost nothing.
    assert!(matches!(
        w.create_dir(top, "f0", &NewTimes::default()),
        Err(Error::AlreadyExists { .. })
    ));
    assert!(w.check_name(top, "f0").is_err());
    assert!(w.check_name(top, "new").is_ok());
    // Mode, owner and dates.
    let f2 = fs.lookup(top, "f2").expect("lookup").expect("there");
    w.set_mode(f2, 0o600).expect("mode");
    w.set_owner(f2, 1234, 5678).expect("owner");
    let t = Timestamp::from_unix(1_600_000_000, 0);
    w.set_times(
        f2,
        &SetTimes {
            modified: Some(t),
            ..SetTimes::default()
        },
    )
    .expect("times");
    let md = fs.metadata(f2).expect("metadata");
    let o = md.owner.expect("owner");
    assert_eq!((o.user, o.group, o.mode & 0o7777), (1234, 5678, 0o600));
    assert_eq!(md.modified, Some(t));
    judged(&fs, "metadata");
    // A folder with content is not removed; empty ones and files are.
    assert!(matches!(w.remove(top), Err(Error::NotEmpty)));
    for path in model.keys().cloned().collect::<Vec<_>>().into_iter().rev() {
        let mut node = root;
        for part in path.trim_start_matches('/').split('/') {
            node = fs.lookup(node, part).expect("lookup").expect("there");
        }
        if path.starts_with("/ops") || path.starts_with("/sub2") {
            w.remove(node)
                .unwrap_or_else(|e| panic!("{name}: remove {path}: {e}"));
            model.remove(&path);
            assert_eq!(state(&fs), model, "{name}: remove {path}");
        }
    }
    judged(&fs, "removals");
    w.close().expect("close");
}

#[test]
fn operations_on_a_journaled_1k_volume() {
    run_volume("j1");
}

#[test]
fn operations_on_a_journaled_4k_volume() {
    run_volume("j4k");
}

#[test]
fn operations_on_a_volume_without_a_journal() {
    run_volume("p2");
}

#[test]
fn operations_on_a_volume_with_bigalloc_clusters() {
    run_volume("cluster");
}

#[test]
fn the_check_names_a_link_count_that_is_wrong() {
    use super::inode::WInode;
    use super::session::Session;

    let target = Arc::new(MemTarget::new(fixture("j4k")));
    let number = {
        let fs = mount_writable(
            Arc::clone(&target) as Arc<dyn BlockTarget>,
            WriteOptions::default(),
        )
        .expect("mount");
        let node = put(&fs, fs.root(), "victim", &pattern(100, 1));
        fs.writer().expect("writer").close().expect("close");
        u32::try_from(node.0).expect("inode")
    };
    let mut s = Session::open(Arc::clone(&target) as Arc<dyn BlockTarget>).expect("open");
    let clean = super::check::check(&mut s).expect("check");
    assert!(clean.problems.is_empty(), "{:?}", clean.problems);
    s.run(|ctx, _| {
        let mut ino = WInode::load(ctx.vol, ctx.txn, number)?;
        ino.set_links(5)?;
        ino.store(ctx.vol, ctx.txn)
    })
    .expect("damage");
    let report = super::check::check(&mut s).expect("check");
    assert!(
        report
            .problems
            .iter()
            .any(|p| p.message.contains("5 links, 1 names")),
        "{:?}",
        report.problems
    );
}

#[test]
fn a_name_that_cannot_be_stored_is_refused_before_anything_is_written() {
    let (target, fs) = bed("j4k");
    let w = fs.writer().expect("writer");
    let before = target.snapshot();
    for name in ["", ".", "..", "a/b", "a\0b", &"x".repeat(256)] {
        assert!(
            matches!(
                w.create_dir(fs.root(), name, &NewTimes::default()),
                Err(Error::InvalidName { .. })
            ),
            "{name:?}"
        );
    }
    assert!(
        w.rename(fs.root(), fs.root(), "x").is_err(),
        "the top folder stays"
    );
    assert_eq!(target.snapshot(), before, "nothing was written");
}

#[test]
fn a_cancelled_create_leaves_no_name_and_a_clean_volume() {
    for name in ["j1", "j4k", "p2"] {
        let (_t, fs) = bed(name);
        let w = fs.writer().expect("writer");
        let data = pattern(300_000, 3);
        let mut calls = 0;
        let result = w.create_file(
            fs.root(),
            "half",
            &mut Cursor::new(data.clone()),
            data.len() as u64,
            &NewTimes::default(),
            &mut |_| {
                calls += 1;
                if calls > 0 {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            },
        );
        assert!(
            matches!(result, Err(Error::Cancelled)),
            "{name}: {result:?}"
        );
        assert!(
            fs.lookup(fs.root(), "half").expect("lookup").is_none(),
            "{name}"
        );
        judged(&fs, "cancelled create");
        // The name is free again, and so is the space.
        put(&fs, fs.root(), "half", &data);
        judged(&fs, "created after a cancel");
    }
}

#[test]
fn a_source_that_fails_part_way_leaves_no_name_either() {
    struct Failing(usize);
    impl Read for Failing {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.0 == 0 {
                return Err(std::io::Error::other("the stick went away"));
            }
            let n = buf.len().min(self.0);
            buf[..n].fill(7);
            self.0 -= n;
            Ok(n)
        }
    }
    let (_t, fs) = bed("j4k");
    let w = fs.writer().expect("writer");
    let result = w.create_file(
        fs.root(),
        "stick",
        &mut Failing(50_000),
        120_000,
        &NewTimes::default(),
        &mut |_| ControlFlow::Continue(()),
    );
    assert!(result.is_err());
    assert!(fs.lookup(fs.root(), "stick").expect("lookup").is_none());
    judged(&fs, "failed source");
}

#[test]
fn a_case_only_rename_works_on_a_casefold_folder() {
    let (_t, fs) = bed("cf");
    let w = fs.writer().expect("writer");
    // The fixture's root is casefold.
    let node = put(&fs, fs.root(), "Foo", b"x");
    w.rename(node, fs.root(), "foo").expect("case-only rename");
    assert!(fs.lookup(fs.root(), "foo").expect("lookup").is_some());
    let shown = state(&fs);
    assert!(
        shown.contains_key("/foo") && !shown.contains_key("/Foo"),
        "{:?}",
        shown.keys()
    );
    judged(&fs, "case-only rename");
}
