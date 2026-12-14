// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Opens a volume image for writing and closes it again: the journal is
//! replayed and the orphan list finished, as a mount does. Writes to the
//! image: use a copy.
//!
//! `settle <image>`

#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::path::Path;
use std::sync::Arc;

use atlas_ext::{WriteOptions, mount_writable};
use atlas_fs_core::fs::FileSystemWrite;
use atlas_fs_core::io::file::FileTarget;

fn main() {
    let Some(path) = std::env::args().nth(1) else {
        eprintln!("settle <image>");
        std::process::exit(2);
    };
    let target = match FileTarget::open(Path::new(&path)) {
        Ok(t) => Arc::new(t),
        Err(e) => {
            eprintln!("open: {e}");
            std::process::exit(1);
        }
    };
    let fs = match mount_writable(target, WriteOptions::default()) {
        Ok(fs) => fs,
        Err(e) => {
            eprintln!("mount: {e}");
            std::process::exit(1);
        }
    };
    if let Err(e) = fs.close() {
        eprintln!("close: {e}");
        std::process::exit(1);
    }
}
