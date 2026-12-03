// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Julian A. Loy.

//! Drives the allocator on a volume image, for checking the result with
//! `e2fsck` and `dumpe2fs`. Writes to the image: use a copy.
//!
//! `alloc_probe <image> check | materialise | churn <seed> <rounds> | leak <seed> <runs>`

#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::path::Path;
use std::sync::Arc;

use atlas_ext::write::probe;
use atlas_fs_core::error::Error;
use atlas_fs_core::io::file::FileTarget;

fn main() -> Result<(), Error> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let number = |i: usize, or: u64| args.get(i).and_then(|a| a.parse().ok()).unwrap_or(or);
    let [image, command, ..] = args.as_slice() else {
        eprintln!("usage: alloc_probe <image> check|materialise|churn|leak [seed] [count]");
        std::process::exit(2);
    };
    let target = Arc::new(FileTarget::open(Path::new(image))?);
    match command.as_str() {
        "check" => {
            let problems = probe::check(target)?;
            for p in &problems {
                println!("{p}");
            }
            println!("{} problems", problems.len());
        }
        "materialise" => println!("{} groups", probe::materialise(target)?),
        "churn" => {
            let rounds = u32::try_from(number(3, 60)).unwrap_or(60);
            println!(
                "{} allocations",
                probe::churn(target, number(2, 1), rounds)?
            );
        }
        "leak" => {
            let runs = u32::try_from(number(3, 40)).unwrap_or(40);
            for r in probe::leak(target, number(2, 1), runs)? {
                println!("{} {}", r.start, r.end - 1);
            }
        }
        other => {
            eprintln!("unknown command {other}");
            std::process::exit(2);
        }
    }
    Ok(())
}
