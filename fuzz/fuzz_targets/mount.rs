// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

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
