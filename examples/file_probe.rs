// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Changes files of a volume image at random, for checking the result with
//! `e2fsck` and the kernel. Writes to the image: use a copy.
//!
//! `file_probe <image> <seed> <rounds> <cap> <inode>...` prints `inode size sha256` per file.

#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::path::Path;
use std::sync::Arc;

use atlas_ext::write::probe;
use atlas_fs_core::error::Error;
use atlas_fs_core::io::file::FileTarget;
use sha2::{Digest, Sha256};

fn main() -> Result<(), Error> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [image, seed, rounds, cap, inodes @ ..] = args.as_slice() else {
        eprintln!("usage: file_probe <image> <seed> <rounds> <cap> <inode>...");
        std::process::exit(2);
    };
    let n = |s: &String| s.parse::<u64>().unwrap_or(1);
    let inodes: Vec<u32> = inodes.iter().filter_map(|s| s.parse().ok()).collect();
    let target = Arc::new(FileTarget::open(Path::new(image))?);
    // Seed 0 builds a deep tree in the first file, seed 1 a file past 3 GiB.
    if n(seed) < 2 {
        let first = inodes.first().copied().unwrap_or(0);
        if n(seed) == 1 {
            println!("{first} {}", probe::huge_file(target, first)?);
        } else {
            let data = probe::deep_file(target, first, u32::try_from(n(rounds)).unwrap_or(1))?;
            let sum: String = Sha256::digest(&data)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            println!("{first} {} {sum}", data.len());
        }
        return Ok(());
    }
    let held = probe::file_ops(
        target,
        n(seed),
        u32::try_from(n(rounds)).unwrap_or(1),
        n(cap),
        &inodes,
    )?;
    for (ino, data) in held {
        let sum: String = Sha256::digest(&data)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        println!("{ino} {} {sum}", data.len());
    }
    Ok(())
}
