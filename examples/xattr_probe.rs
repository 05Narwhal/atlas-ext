// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Sets, replaces and removes attributes on the files and folders of a volume
//! image at random through the writable mount, for checking the result with
//! `e2fsck` and the kernel. Writes to the image: use a copy.
//!
//! `xattr_probe <image> <seed> <count>`
//!
//! Prints `<path>\t<name>\t<hex value>` for every attribute that must be there
//! afterwards (only what this run set), `acl <path> <access|default>` for the
//! ACLs it set, then our own check's verdict on stderr.

#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::collections::BTreeMap;
use std::io::Cursor;
use std::ops::ControlFlow;
use std::path::Path;
use std::sync::Arc;

use atlas_ext::{WriteOptions, mount_writable};
use atlas_fs_core::error::Error;
use atlas_fs_core::fs::{DirBatch, DirProgress, FileSystem, NodeId, NodeKind};
use atlas_fs_core::io::file::FileTarget;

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

/// An ACL in ext's form: owner rw, user 1000 rw, group r, mask rw, other r.
fn acl() -> Vec<u8> {
    let mut v = vec![1, 0, 0, 0];
    for (tag, perm, id) in [
        (1u16, 6u16, None),
        (2, 6, Some(1000u32)),
        (4, 4, None),
        (0x10, 6, None),
        (0x20, 4, None),
    ] {
        v.extend(tag.to_le_bytes());
        v.extend(perm.to_le_bytes());
        if let Some(id) = id {
            v.extend(id.to_le_bytes());
        }
    }
    v
}

fn items(fs: &dyn FileSystem, dir: NodeId, prefix: &str, out: &mut Vec<(NodeId, String, bool)>) {
    let Ok(mut stream) = fs.read_dir(dir) else {
        return;
    };
    let mut list = Vec::new();
    loop {
        let mut batch = DirBatch::new();
        let Ok(more) = stream.next_batch(&mut batch, 256) else {
            return;
        };
        for e in batch.iter() {
            list.push((e.node, e.name.to_owned(), e.kind));
        }
        if more == DirProgress::Done || out.len() + list.len() > 400 {
            break;
        }
    }
    for (node, name, kind) in list {
        let path = format!("{prefix}/{name}");
        match kind {
            NodeKind::Directory => {
                out.push((node, path.clone(), true));
                if out.len() < 400 {
                    items(fs, node, &path, out);
                }
            }
            NodeKind::File => out.push((node, path, false)),
            _ => {}
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let image = args.first().ok_or("xattr_probe <image> <seed> <count>")?;
    let seed: u64 = args.get(1).ok_or("seed")?.parse()?;
    let count: u64 = args.get(2).ok_or("count")?.parse()?;
    let target = Arc::new(FileTarget::open(Path::new(image))?);
    let fs = mount_writable(target, WriteOptions::default())?;
    let w = fs.writer().ok_or("no writer")?;
    let mut rng = Random(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let mut nodes = vec![(fs.root(), String::new(), true)];
    items(&fs, fs.root(), "", &mut nodes);
    let names = [
        "user.a",
        "user.bb",
        "user.long-name-for-the-hash-0123456789",
        "user.\u{e9}t\u{e9}",
        "security.selinux",
        "security.ima",
        "trusted.t",
        "user.zz",
        "user.m",
    ];
    let sizes = [0usize, 1, 3, 4, 5, 30, 100, 255, 300, 700, 1500, 3000];
    let mut model: BTreeMap<(usize, String), Vec<u8>> = BTreeMap::new();
    let (mut refused, mut sets, mut removes) = (0u32, 0u32, 0u32);
    for step in 0..count {
        let which = usize::try_from(rng.below(nodes.len() as u64))?;
        let (node, path, folder) = nodes[which].clone();
        let roll = rng.below(100);
        if roll < 70 {
            let (name, value) = if roll < 6 {
                let n = if folder && rng.below(2) == 0 {
                    "system.posix_acl_default"
                } else {
                    "system.posix_acl_access"
                };
                (n.to_owned(), acl())
            } else {
                let n = names[usize::try_from(rng.below(names.len() as u64))?];
                let len = sizes[usize::try_from(rng.below(sizes.len() as u64))?];
                let value: Vec<u8> = (0..len)
                    .map(|i| u8::try_from((i as u64 * 31 + rng.below(251)) % 256).unwrap_or(0))
                    .collect();
                (n.to_owned(), value)
            };
            match w.write_xattr(
                node,
                &name,
                &mut Cursor::new(value.clone()),
                value.len() as u64,
                &mut |_| ControlFlow::Continue(()),
            ) {
                Ok(()) => {
                    sets += 1;
                    model.insert((which, name), value);
                }
                Err(Error::NoSpace { .. }) => refused += 1,
                Err(e) => return Err(format!("step {step}: set on {path}: {e}").into()),
            }
        } else if let Some(((_, name), _)) = model
            .range((which, String::new())..)
            .find(|((n, _), _)| *n == which)
            .map(|(k, v)| (k.clone(), v.clone()))
        {
            w.remove_xattr(node, &name)?;
            removes += 1;
            model.remove(&(which, name));
        }
        if step % 25 == 24 {
            let report = w.check()?;
            if !report.problems.is_empty() {
                return Err(format!("step {step}: check: {}", report.problems[0].message).into());
            }
        }
    }
    // The reader agrees with the model, attribute by attribute.
    for ((which, name), value) in &model {
        let (node, path, _) = &nodes[*which];
        let got = fs.read_xattr(*node, name, 1 << 20)?;
        if got.as_deref() != Some(value.as_slice()) {
            return Err(format!("{path}: {name} reads back wrong").into());
        }
    }
    let report = w.check()?;
    eprintln!(
        "check: {} problems; {sets} sets, {removes} removes, {refused} refused for room",
        report.problems.len()
    );
    for p in &report.problems {
        eprintln!("  {}", p.message);
    }
    for ((which, name), value) in &model {
        let (_, path, _) = &nodes[*which];
        let shown = if path.is_empty() { "/" } else { path };
        if let Some(kind) = name.strip_prefix("system.posix_acl_") {
            println!("acl\t{shown}\t{kind}");
        } else {
            let hex: String = value.iter().map(|b| format!("{b:02x}")).collect();
            println!("{shown}\t{name}\t{hex}");
        }
    }
    w.close()?;
    Ok(())
}
