// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Seed inputs for ext fuzz targets, and the walk they run.

use std::collections::HashSet;
#[cfg(test)]
use std::sync::Arc;

use atlas_fs_core::fs::{DirBatch, DirProgress, FileSystem, NodeId, NodeKind, Stream};
#[cfg(test)]
use atlas_fs_core::io::block::MemSource;

use crate::Ext;
use crate::test_image::{FIXTURES, Item, build, fixture};

/// Entries one walk visits at most.
const MAX_VISITS: usize = 600;

/// Reads everything a user can reach: listings, lookups, metadata,
/// attributes, content, extents, the allocation map and the orphan list.
/// Every call may fail; none may panic or run on without end.
pub fn exercise(fs: &Ext) {
    let _ = fs.allocation_map(64);
    let _ = fs.orphans();
    let mut folders = vec![fs.root()];
    let mut seen = HashSet::new();
    let mut visits = 0;
    while let Some(dir) = folders.pop() {
        if !seen.insert(dir) {
            continue;
        }
        let Ok(mut stream) = fs.read_dir(dir) else {
            continue;
        };
        let mut batch = DirBatch::new();
        let mut rounds = 0;
        while rounds < 64 && matches!(stream.next_batch(&mut batch, 64), Ok(DirProgress::More)) {
            rounds += 1;
        }
        let rows: Vec<(NodeId, String, NodeKind)> = batch
            .iter()
            .map(|e| (e.node, e.name.to_owned(), e.kind))
            .collect();
        let _ = fs.lookup(dir, "no such name");
        for (node, name, kind) in rows {
            visits += 1;
            if visits > MAX_VISITS {
                return;
            }
            let _ = fs.lookup(dir, &name);
            let _ = fs.metadata(node);
            for attr in fs.xattrs(node).unwrap_or_default() {
                let _ = fs.read_xattr(node, &attr.name, 1 << 16);
            }
            if kind == NodeKind::Directory {
                folders.push(node);
                continue;
            }
            let _ = fs.extents(node, Stream::Data);
            if let Ok(source) = fs.open(node, Stream::Data) {
                let mut buf = vec![0u8; source.len().min(1 << 16) as usize];
                let _ = source.read_at(0, &mut buf);
                let _ = source.read_at(source.len() - buf.len() as u64, &mut buf);
            }
        }
    }
}

/// The largest input a fuzz run accepts (`-max_len=4194304`).
#[cfg(test)]
const MAX_SEED: usize = 4 << 20;

fn tree() -> Vec<Item> {
    vec![
        Item::File("readme.txt", b"hello ext".to_vec()),
        Item::Dir("Docs", vec![Item::File("Report.txt", vec![7u8; 3000])]),
        Item::File("big.bin", vec![9u8; 20_000]),
        Item::Link("current", "Docs/Report.txt"),
    ]
}

pub fn volumes() -> Vec<(&'static str, Vec<u8>)> {
    let mut out = vec![("ext-small", build(&tree())), ("ext-empty", build(&[]))];
    out.extend(FIXTURES.map(|name| (name, fixture(name))));
    // Clean journaled volumes, for the journal writer (the larger ones do not fit a run).
    out.extend(["j3", "j1"].map(|name| (name, fixture(name))));
    out
}

/// Every seed fits the run's input limit, mounts and lists its root.
#[test]
fn mount_seeds_are_valid_and_small() {
    for (name, image) in volumes() {
        assert!(image.len() <= MAX_SEED, "{name}: {} bytes", image.len());
        let volume =
            crate::mount(Arc::new(MemSource::new(image))).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(volume.read_dir(volume.root()).is_ok(), "{name}");
    }
}

#[test]
#[ignore = "writes files; run before fuzzing"]
fn write_crate_fuzz_seeds() {
    let Some(root) = std::env::var_os("ATLAS_FUZZ_SEEDS") else {
        return;
    };
    let root = std::path::Path::new(&root);
    std::fs::create_dir_all(root).expect("create seed directory");
    for (name, image) in volumes() {
        std::fs::write(root.join(name), image).expect("write seed");
    }
    // The orphan file a crashed kernel left (16 MiB: the writer target takes it with a larger input limit).
    std::fs::write(root.join("orphan-file"), crate::test_image::fixture("ofc"))
        .expect("write seed");
    // Volumes with quota files and with multi-mount protection (8 and 16 MiB).
    for name in ["q1", "q4", "mmp"] {
        std::fs::write(
            root.join(format!("writer-{name}")),
            crate::test_image::fixture(name),
        )
        .expect("write seed");
    }
    // Volumes whose files carry attributes in the inode and in a block, written by our own writer.
    for name in ["inl", "j1", "j4k"] {
        let target = Arc::new(atlas_fs_core::io::block::MemTarget::new(
            crate::test_image::fixture(name),
        ));
        {
            let fs = crate::mount_writable(
                Arc::clone(&target) as Arc<dyn atlas_fs_core::io::block::BlockTarget>,
                crate::WriteOptions::default(),
            )
            .expect("mount for writing");
            let w = fs.writer().expect("writer");
            let file = w
                .create_file(
                    fs.root(),
                    "attributes",
                    &mut std::io::Cursor::new(vec![7u8; 100]),
                    100,
                    &atlas_fs_core::fs::NewTimes::default(),
                    &mut |_| std::ops::ControlFlow::Continue(()),
                )
                .expect("create");
            for (attr, len) in [
                ("user.a", 5usize),
                ("security.selinux", 40),
                ("user.big", 600),
                ("trusted.t", 90),
            ] {
                w.write_xattr(
                    file,
                    attr,
                    &mut std::io::Cursor::new(vec![9u8; len]),
                    len as u64,
                    &mut |_| std::ops::ControlFlow::Continue(()),
                )
                .expect("attribute");
            }
            w.close().expect("close");
        }
        std::fs::write(root.join(format!("writer-xattr-{name}")), target.snapshot())
            .expect("write seed");
    }
    // Volumes with a hashed folder, for the folder writer.
    for name in ["ind", "plain", "nft", "cf", "inl", "k4"] {
        let image = crate::test_image::fixture(name);
        let seeded = crate::write::dir_probe::hashed_seed(image).expect("hashed seed");
        std::fs::write(root.join(format!("hashed-{name}")), seeded).expect("write seed");
    }
}
