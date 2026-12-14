// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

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

pub(super) fn bed(name: &str) -> (Arc<MemTarget>, ExtWrite) {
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
            NodeKind::Symlink => {
                let size = fs.metadata(node).expect("metadata").size.unwrap_or(0);
                let src = fs.open(node, Stream::Data).expect("open link");
                let size = usize::try_from(size).expect("size");
                let mut buf = vec![0u8; size];
                src.read_at(0, &mut buf).expect("read link");
                out.insert(format!("{path} -> link"), Some(buf));
            }
            _ => {
                out.insert(path, Some(Vec::new()));
            }
        }
    }
}

pub(super) fn state(fs: &ExtWrite) -> BTreeMap<String, Option<Vec<u8>>> {
    let mut out = BTreeMap::new();
    walk(fs, fs.root(), "", &mut out);
    out
}

pub(super) fn judged(fs: &ExtWrite, step: &str) {
    let report = fs.writer().expect("writer").check().expect("check");
    assert!(report.problems.is_empty(), "{step}: {:?}", report.problems);
}

pub(super) fn put(fs: &ExtWrite, parent: NodeId, name: &str, data: &[u8]) -> NodeId {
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

fn overwrite_with(
    fs: &ExtWrite,
    node: NodeId,
    data: &mut dyn Read,
    len: u64,
    progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
) -> Result<(), Error> {
    fs.writer()
        .expect("writer")
        .overwrite(node, data, len, &NewTimes::default(), progress)
}

#[test]
fn an_overwrite_that_is_cancelled_or_fails_leaves_the_file_as_it_was() {
    struct Failing(usize);
    impl Read for Failing {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.0 == 0 {
                return Err(std::io::Error::other("the stick went away"));
            }
            let n = buf.len().min(self.0);
            buf[..n].fill(9);
            self.0 -= n;
            Ok(n)
        }
    }
    let mut inline_seen = false;
    for name in ["j1", "j4k", "p2", "cluster", "inl", "ind"] {
        let (t, fs) = bed(name);
        // Small, medium and big old files; the small one may be kept inline.
        for (i, old_len) in [30usize, 5_000, 250_000].into_iter().enumerate() {
            let old = pattern(old_len, 5);
            let node = put(&fs, fs.root(), &format!("old{i}"), &old);
            let before = state(&fs);
            let source = Arc::clone(&t) as Arc<dyn atlas_fs_core::io::block::BlockSource>;
            if let Ok(reader) = crate::mount(source)
                && reader
                    .inner
                    .vol
                    .inode(u32::try_from(node.0).expect("number"))
                    .is_ok_and(|ino| ino.flags & crate::inode::flags::INLINE_DATA != 0)
            {
                inline_seen = true;
            }
            let new = pattern(180_000, 8);
            let cancelled = overwrite_with(
                &fs,
                node,
                &mut Cursor::new(new.clone()),
                new.len() as u64,
                &mut |_| ControlFlow::Break(()),
            );
            assert!(
                matches!(cancelled, Err(Error::Cancelled)),
                "{name} {old_len}: {cancelled:?}"
            );
            assert_eq!(state(&fs), before, "{name} {old_len}: after a cancel");
            judged(&fs, "cancelled overwrite");
            let failed = overwrite_with(&fs, node, &mut Failing(50_000), 120_000, &mut |_| {
                ControlFlow::Continue(())
            });
            assert!(failed.is_err(), "{name} {old_len}");
            assert_eq!(
                state(&fs),
                before,
                "{name} {old_len}: after a failing source"
            );
            judged(&fs, "failed overwrite");
            // And it still works, to a smaller, a bigger and an empty file.
            for (k, n) in [10usize, 300_000, 0].into_iter().enumerate() {
                let data = pattern(n, u8::try_from(k).expect("small"));
                overwrite_with(
                    &fs,
                    node,
                    &mut Cursor::new(data.clone()),
                    data.len() as u64,
                    &mut |_| ControlFlow::Continue(()),
                )
                .expect("overwrite");
                let mut want = before.clone();
                want.insert(format!("/old{i}"), Some(data));
                assert_eq!(state(&fs), want, "{name} {old_len} -> {n}");
                judged(&fs, "overwrite");
            }
        }
    }
    assert!(
        inline_seen,
        "no old file was inline: the swap of an inline file is not covered"
    );
}

#[test]
fn an_unfinished_orphan_is_finished_when_the_volume_is_opened() {
    use crate::write::orphan;
    use crate::write::session::Session;
    for name in ["j1", "j4k"] {
        let target = Arc::new(MemTarget::new(fixture(name)));
        let dynamic = || Arc::clone(&target) as Arc<dyn BlockTarget>;
        let now = Timestamp::from_unix(1_800_000_000, 0);
        {
            let mut s = Session::open(dynamic()).expect("open");
            let tmp = s
                .run(|ctx, _| orphan::begin(ctx, 2, 77, now))
                .expect("begin");
            let data = pattern(150_000, 4);
            s.write_stream(
                tmp,
                0,
                data.len() as u64,
                &mut |at, out| {
                    let at = usize::try_from(at).expect("offset");
                    out.copy_from_slice(&data[at..at + out.len()]);
                    Ok(())
                },
                now,
            )
            .expect("fill");
            // Dropped without closing: a crash right here.
        }
        let mut s = Session::open(dynamic()).expect("reopen finishes the orphan");
        assert_eq!(
            s.run(|ctx, _| orphan::head(ctx)).expect("head"),
            0,
            "{name}"
        );
        s.close().expect("close");
        let fs = mount_writable(dynamic(), WriteOptions::default()).expect("mount");
        judged(&fs, "after finishing an orphan");
        let plain = Arc::new(MemTarget::new(fixture(name)));
        let reference = mount_writable(plain as Arc<dyn BlockTarget>, WriteOptions::default())
            .expect("mount reference");
        assert_eq!(state(&fs), state(&reference), "{name}");
        assert_eq!(
            fs.info().free_bytes,
            reference.info().free_bytes,
            "{name}: the space came back"
        );
    }
}

#[test]
fn a_hostile_orphan_list_is_refused_before_anything_is_written() {
    use crate::write::orphan;
    use crate::write::session::Session;
    use atlas_fs_core::io::block::BlockSource;
    type Edit = fn(&mut crate::write::Ctx<'_>, u32, u32) -> atlas_fs_core::error::Result<()>;
    let cases: [(&str, Edit); 7] = [
        ("a loop", |ctx, t, _| {
            let mut ino = crate::write::inode::WInode::load(ctx.vol, ctx.txn, t)?;
            ino.set_dtime(t)?;
            ino.store(ctx.vol, ctx.txn)
        }),
        ("an inode the bitmap calls free", |ctx, t, _| {
            let mut ino = crate::write::inode::WInode::load(ctx.vol, ctx.txn, t)?;
            ino.set_dtime(ctx.vol.sb.inodes)?;
            ino.store(ctx.vol, ctx.txn)
        }),
        ("a number past the volume", |ctx, t, _| {
            let mut ino = crate::write::inode::WInode::load(ctx.vol, ctx.txn, t)?;
            ino.set_dtime(0xFFFF_FF00)?;
            ino.store(ctx.vol, ctx.txn)
        }),
        ("the root folder", |ctx, _, _| orphan::set_head(ctx, 2)),
        ("the journal inode", |ctx, _, _| orphan::set_head(ctx, 8)),
        ("a file that still has a name", |ctx, _, named| {
            orphan::set_head(ctx, named)
        }),
        ("a number below the first user inode", |ctx, _, _| {
            orphan::set_head(ctx, 3)
        }),
    ];
    for (what, edit) in cases {
        let target = Arc::new(MemTarget::new(fixture("j4k")));
        let dynamic = || Arc::clone(&target) as Arc<dyn BlockTarget>;
        let named = {
            let fs = mount_writable(dynamic(), WriteOptions::default()).expect("mount");
            let node = put(&fs, fs.root(), "named", &pattern(3000, 1));
            fs.writer().expect("writer").close().expect("close");
            u32::try_from(node.0).expect("inode number")
        };
        let now = Timestamp::from_unix(1_800_000_000, 0);
        let mut s = Session::open(dynamic()).expect("open");
        let tmp = s
            .run(|ctx, _| orphan::begin(ctx, 2, 5, now))
            .expect("begin");
        s.run(|ctx, _| edit(ctx, tmp, named)).expect("damage");
        s.close().expect("close");
        let snapshot = |t: &MemTarget| {
            let mut all = vec![0u8; usize::try_from(t.len()).expect("len")];
            t.read_at(0, &mut all).expect("read");
            all
        };
        let before = snapshot(&target);
        assert!(Session::open(dynamic()).is_err(), "{what}: opened");
        assert_eq!(snapshot(&target), before, "{what}: something was written");
        let source = Arc::clone(&target) as Arc<dyn BlockSource>;
        assert!(
            crate::write_check(source).is_err(),
            "{what}: the preflight passed"
        );
    }
}
