// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Changes the folders of a volume image at random, for checking the result
//! with `e2fsck` and the kernel. Writes to the image: use a copy.
//!
//! `dir_probe <image> ops <seed> <count> <longest> <under|-> [existing...]`
//! `dir_probe <image> fill <count> <longest>`
//!
//! Prints `d|f inode path` for everything that must be listed afterwards.

#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::path::Path;
use std::sync::Arc;

use atlas_ext::write::dir_probe;
use atlas_fs_core::error::Error;
use atlas_fs_core::io::file::FileTarget;

fn main() -> Result<(), Error> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize| args.get(i).map(String::as_str).unwrap_or_default();
    let number = |i: usize| arg(i).parse::<u64>().unwrap_or(0);
    let target = Arc::new(FileTarget::open(Path::new(arg(0)))?);
    let count = |v: u64| u32::try_from(v).unwrap_or(u32::MAX);
    let listed = if arg(1) == "fill" {
        let (listed, full, levels) = dir_probe::dir_fill(target, count(number(2)), number(3))?;
        eprintln!("full: {full}, index levels under the root: {levels}");
        listed
    } else {
        let under = Some(arg(5)).filter(|&u| u != "-" && !u.is_empty());
        let existing: Vec<&str> = args.iter().skip(6).map(String::as_str).collect();
        dir_probe::dir_ops(
            target,
            number(2),
            count(number(3)),
            number(4),
            &existing,
            under,
        )?
    };
    for l in listed {
        let kind = if l.folder { 'd' } else { 'f' };
        println!("{kind} {} {}", l.inode, l.path);
    }
    Ok(())
}
