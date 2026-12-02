// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Julian A. Loy.

//! Seed inputs for ext fuzz targets.

use std::sync::Arc;

use crate::test_image::{Item, build};
use atlas_fs_core::fs::FileSystem;
use atlas_fs_core::io::block::MemSource;

/// The largest input the fuzz run accepts (`-max_len=1048576`).
const MAX_SEED: usize = 1 << 20;

fn tree() -> Vec<Item> {
    vec![
        Item::File("readme.txt", b"hello ext".to_vec()),
        Item::Dir("Docs", vec![Item::File("Report.txt", vec![7u8; 3000])]),
        Item::File("big.bin", vec![9u8; 20_000]),
        Item::Link("current", "Docs/Report.txt"),
    ]
}

pub fn volumes() -> Vec<(&'static str, Vec<u8>)> {
    vec![("ext-small", build(&tree())), ("ext-empty", build(&[]))]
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
