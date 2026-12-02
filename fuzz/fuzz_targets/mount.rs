// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Julian A. Loy.

//! Mounts arbitrary bytes as an ext volume and reads everything reachable.

#![no_main]

use std::sync::Arc;

use atlas_fs_core::io::block::MemSource;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(volume) = atlas_ext::mount(Arc::new(MemSource::new(data.to_vec()))) {
        atlas_ext::fuzz_seeds::exercise(&volume);
    }
});
