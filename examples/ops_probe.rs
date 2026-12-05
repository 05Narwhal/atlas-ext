// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Julian A. Loy.

//! Changes a volume image through the writable mount at random, for checking
//! the result with `e2fsck` and the kernel. Writes to the image: use a copy.
//!
//! `ops_probe <image> <seed> <count> [big]`
//!
//! Prints `d <path>` and `f <size> <sha256> <path>` for what must be listed
//! afterwards (only what this run made), then our own check's verdict on
//! stderr.

#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::collections::BTreeMap;
use std::io::Cursor;
use std::ops::ControlFlow;
use std::path::Path;
use std::sync::Arc;

use atlas_ext::{WriteOptions, mount_writable};
use atlas_fs_core::error::Error;
use atlas_fs_core::fs::{FileSystem, NewTimes, NodeId};
use atlas_fs_core::io::file::FileTarget;
use sha2::{Digest, Sha256};

struct Random(u64);

impl Random {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(0x2545_F491_4F6C_DD1D)
            .wrapping_add(0x9E37_79B9);
        (self.0 ^ (self.0 >> 29)) % n.max(1)
    }
}

fn data(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            (x >> 33) as u8
        })
        .collect()
}

fn main() -> Result<(), Error> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize| args.get(i).map(String::as_str).unwrap_or_default();
    let seed: u64 = arg(1).parse().unwrap_or(1);
    let count: u64 = arg(2).parse().unwrap_or(100);
    let big = arg(3) == "big";
    let target = Arc::new(FileTarget::open(Path::new(arg(0)))?);
    let fs = mount_writable(target, WriteOptions::default())?;
    let w = fs.writer().ok_or(Error::unsupported("no writer"))?;
    let mut random = Random(seed);
    let top = w.create_dir(fs.root(), &format!("probe{seed}"), &NewTimes::default())?;
    // path -> (node, folder, contents hash and size)
    let mut folders: Vec<(String, NodeId)> = vec![(format!("/probe{seed}"), top)];
    let mut files: BTreeMap<String, (NodeId, usize, [u8; 32], usize)> = BTreeMap::new();
    let digest = |b: &[u8]| -> [u8; 32] { Sha256::digest(b).into() };
    let none = NewTimes::default();
    for i in 0..count {
        let (dir_path, dir) =
            folders[usize::try_from(random.below(folders.len() as u64)).unwrap_or(0)].clone();
        match random.below(10) {
            0 | 1 if folders.len() < 60 => {
                let name = format!("d{i}");
                let node = w.create_dir(dir, &name, &none)?;
                folders.push((format!("{dir_path}/{name}"), node));
            }
            2..=5 => {
                let len = match random.below(10) {
                    0 => 0,
                    1..=5 => usize::try_from(random.below(5000)).unwrap_or(0),
                    6..=8 => usize::try_from(random.below(300_000)).unwrap_or(0),
                    _ if big => usize::try_from(random.below(40 << 20)).unwrap_or(0),
                    _ => usize::try_from(random.below(2_000_000)).unwrap_or(0),
                };
                let bytes = data(len, seed ^ i);
                let name = format!("f{i}-Ä");
                let node = w.create_file(
                    dir,
                    &name,
                    &mut Cursor::new(bytes.clone()),
                    len as u64,
                    &none,
                    &mut |_| ControlFlow::Continue(()),
                )?;
                files.insert(format!("{dir_path}/{name}"), (node, len, digest(&bytes), 0));
            }
            6 if !files.is_empty() => {
                let pick = usize::try_from(random.below(files.len() as u64)).unwrap_or(0);
                let path = files.keys().nth(pick).cloned().unwrap_or_default();
                let (node, ..) = files[&path];
                let len = usize::try_from(random.below(200_000)).unwrap_or(0);
                let bytes = data(len, seed ^ i ^ 0xFF);
                w.overwrite(
                    node,
                    &mut Cursor::new(bytes.clone()),
                    len as u64,
                    &none,
                    &mut |_| ControlFlow::Continue(()),
                )?;
                files.insert(path, (node, len, digest(&bytes), 0));
            }
            7 if !files.is_empty() => {
                let pick = usize::try_from(random.below(files.len() as u64)).unwrap_or(0);
                let path = files.keys().nth(pick).cloned().unwrap_or_default();
                let entry = files.remove(&path).ok_or(Error::Cancelled)?;
                let name = format!("m{i}");
                w.rename(entry.0, dir, &name)?;
                files.insert(format!("{dir_path}/{name}"), entry);
            }
            8 if !files.is_empty() => {
                let pick = usize::try_from(random.below(files.len() as u64)).unwrap_or(0);
                let path = files.keys().nth(pick).cloned().unwrap_or_default();
                let entry = files.remove(&path).ok_or(Error::Cancelled)?;
                w.remove(entry.0)?;
            }
            _ => {
                w.set_mode(dir, 0o750)?;
            }
        }
    }
    // Folders that are empty and not the top go, as a last round of removal.
    let report = w.check()?;
    eprintln!(
        "check: {} problems, {} looked at",
        report.problems.len(),
        report.checked
    );
    for p in &report.problems {
        eprintln!("  {}", p.message);
    }
    w.close()?;
    for (path, _) in &folders {
        println!("d {path}");
    }
    for (path, (_, len, hash, _)) in &files {
        let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
        println!("f {len} {hex} {path}");
    }
    Ok(())
}
