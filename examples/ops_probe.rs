// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Changes a volume image through the writable mount at random, for checking
//! the result with `e2fsck` and the kernel. Writes to the image: use a copy.
//!
//! `ops_probe <image> <seed> <count> [big] [plain]` (`plain`: no links, as `ext2`-style
//! kernels of old would not mind, but kept for comparing runs)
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
    // Pairs of names of one file (path a, path b, node, len, hash), made and
    // later cut down to one name; symbolic links (path, node, target).
    let mut pairs: Vec<(String, String, NodeId, usize, [u8; 32])> = Vec::new();
    let mut halves: BTreeMap<String, (usize, [u8; 32])> = BTreeMap::new();
    let mut links: BTreeMap<String, (NodeId, String)> = BTreeMap::new();
    let kinds = if arg(4) == "plain" { 10 } else { 14 };
    for i in 0..count {
        let (dir_path, dir) =
            folders[usize::try_from(random.below(folders.len() as u64)).unwrap_or(0)].clone();
        match random.below(kinds) {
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
            10 | 11 => {
                // Two names for one new file, in this folder and in another.
                let (other_path, other) = folders
                    [usize::try_from(random.below(folders.len() as u64)).unwrap_or(0)]
                .clone();
                let len = usize::try_from(random.below(70_000)).unwrap_or(0);
                let bytes = data(len, seed ^ i ^ 0xAA);
                let (na, nb) = (format!("ha{i}"), format!("hb{i}"));
                let node = w.create_file(
                    dir,
                    &na,
                    &mut Cursor::new(bytes.clone()),
                    len as u64,
                    &none,
                    &mut |_| ControlFlow::Continue(()),
                )?;
                w.link(node, other, &nb)?;
                pairs.push((
                    format!("{dir_path}/{na}"),
                    format!("{other_path}/{nb}"),
                    node,
                    len,
                    digest(&bytes),
                ));
            }
            12 if !pairs.is_empty() => {
                // One of the two names goes: by its parent and name, or by node.
                let pick = usize::try_from(random.below(pairs.len() as u64)).unwrap_or(0);
                let (pa, pb, node, len, hash) = pairs.swap_remove(pick);
                let (gone, kept) = if random.below(2) == 0 {
                    (pa, pb)
                } else {
                    (pb, pa)
                };
                let (parent, name) = gone.rsplit_once('/').unwrap_or_default();
                let parent_node = folders
                    .iter()
                    .find(|(p, _)| p == parent)
                    .map(|(_, n)| *n)
                    .ok_or(Error::Cancelled)?;
                let _ = node;
                w.remove_name(parent_node, name)?;
                halves.insert(kept, (len, hash));
            }
            _ if kinds == 14 && random.below(2) == 0 => {
                let n =
                    [5usize, 40, 59, 60, 100, 900][usize::try_from(random.below(6)).unwrap_or(0)];
                let target: String = (0..n)
                    .map(|k| char::from(b'a' + u8::try_from((k + i as usize) % 26).unwrap_or(0)))
                    .collect();
                let name = format!("s{i}");
                let node = w.create_link(
                    dir,
                    &name,
                    &target,
                    atlas_fs_core::fs::LinkKind::Symlink { directory: false },
                    &none,
                )?;
                links.insert(format!("{dir_path}/{name}"), (node, target));
            }
            _ if kinds == 14 && !links.is_empty() => {
                let pick = usize::try_from(random.below(links.len() as u64)).unwrap_or(0);
                let path = links.keys().nth(pick).cloned().unwrap_or_default();
                let (node, _) = links.remove(&path).ok_or(Error::Cancelled)?;
                w.remove(node)?;
            }
            // A new owner from 40 ids, some far apart (new quota leaves and
            // nodes on a volume with quotas).
            9 if !files.is_empty() => {
                let pick = usize::try_from(random.below(files.len() as u64)).unwrap_or(0);
                let path = files.keys().nth(pick).cloned().unwrap_or_default();
                let (node, ..) = files[&path];
                let k = u32::try_from(random.below(40)).unwrap_or(0);
                let id = if k < 30 { 5000 + k } else { k << 20 };
                w.set_owner(node, id, id ^ 1)?;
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
    for (path, (target_node, target)) in &links {
        let _ = target_node;
        println!("l {target} {path}");
    }
    for (a, b, _, len, hash) in &pairs {
        let hex: String = hash.iter().map(|x| format!("{x:02x}")).collect();
        println!("f {len} {hex} {a}");
        println!("f {len} {hex} {b}");
        println!("h {a} {b}");
    }
    for (path, (len, hash)) in &halves {
        let hex: String = hash.iter().map(|x| format!("{x:02x}")).collect();
        println!("f {len} {hex} {path}");
    }
    for (path, (_, len, hash, _)) in &files {
        let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
        println!("f {len} {hex} {path}");
    }
    Ok(())
}
