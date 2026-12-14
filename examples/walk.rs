// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Prints every entry of a volume as a tab-separated manifest, to compare
//! with the same manifest made by the Linux kernel's view of the volume.

#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::io::Write;
use std::sync::Arc;

use atlas_fs_core::fs::{DirBatch, DirProgress, FileSystem, NodeId, NodeKind, Stream};
use atlas_fs_core::io::file::FileSource;
use sha2::{Digest, Sha256};

fn short(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn walk(fs: &dyn FileSystem, dir: NodeId, path: &str, rows: &mut Vec<(String, String)>) {
    let mut stream = fs.read_dir(dir).unwrap_or_else(|e| panic!("{path}: {e}"));
    let mut batch = DirBatch::new();
    loop {
        batch.clear();
        let progress = stream
            .next_batch(&mut batch, 500)
            .unwrap_or_else(|e| panic!("{path}: {e}"));
        for e in batch.iter() {
            let rel = format!("{path}/{}", e.name);
            if rel == "/lost+found" {
                continue;
            }
            let found = fs
                .lookup(dir, e.name)
                .unwrap_or_else(|x| panic!("{rel}: {x}"));
            assert_eq!(found, Some(e.node), "lookup {rel}");
            let meta = fs.metadata(e.node).unwrap_or_else(|x| panic!("{rel}: {x}"));
            let mode = meta.owner.map_or(0, |o| o.mode & 0o7777);
            let mut names: Vec<String> = fs
                .xattrs(e.node)
                .unwrap()
                .into_iter()
                .map(|x| x.name)
                .filter(|n| n.starts_with("user."))
                .collect();
            names.sort();
            let attrs: Vec<String> = names
                .iter()
                .map(|n| {
                    format!(
                        "{n}={}",
                        short(&fs.read_xattr(e.node, n, 1 << 16).unwrap().unwrap())
                    )
                })
                .collect();
            let (kind, size, what) = match meta.kind {
                NodeKind::Directory => ("d", String::new(), String::new()),
                NodeKind::Symlink => (
                    "l",
                    meta.size.unwrap().to_string(),
                    meta.link_target.clone().unwrap(),
                ),
                _ => {
                    let source = fs
                        .open(e.node, Stream::Data)
                        .unwrap_or_else(|x| panic!("{rel}: {x}"));
                    let mut hash = Sha256::new();
                    let mut buf = vec![0u8; 1 << 20];
                    let mut at = 0;
                    while at < source.len() {
                        let n = buf.len().min((source.len() - at) as usize);
                        source
                            .read_at(at, &mut buf[..n])
                            .unwrap_or_else(|x| panic!("{rel}: {x}"));
                        hash.update(&buf[..n]);
                        at += n as u64;
                    }
                    fs.extents(e.node, Stream::Data)
                        .unwrap_or_else(|x| panic!("{rel}: {x}"));
                    let hex: String = hash
                        .finalize()
                        .iter()
                        .take(8)
                        .map(|b| format!("{b:02x}"))
                        .collect();
                    ("f", source.len().to_string(), hex)
                }
            };
            rows.push((
                rel.clone(),
                format!("{rel}\t{kind}\t{size}\t{what}\t{}\t{mode}", attrs.join(",")),
            ));
            if meta.kind == NodeKind::Directory {
                walk(fs, e.node, &rel, rows);
            }
        }
        if progress == DirProgress::Done {
            break;
        }
    }
}

fn main() {
    let path = std::env::args().nth(1).expect("image path");
    let source = Arc::new(FileSource::open(path.as_ref()).expect("open image"));
    let started = std::time::Instant::now();
    let fs = atlas_ext::mount(source).unwrap_or_else(|e| panic!("mount: {e}"));
    let mut rows = Vec::new();
    walk(&fs, fs.root(), "", &mut rows);
    let map = fs
        .allocation_map(100)
        .unwrap_or_else(|e| panic!("allocation map: {e}"));
    assert!(map.density.iter().any(|&d| d > 0));
    eprintln!(
        "{}: {} entries, {:?}, journal {:?}, {} blocks replayed, {} orphans",
        fs.info().name,
        rows.len(),
        started.elapsed(),
        fs.info().journal,
        fs.replayed_blocks(),
        fs.orphans()
            .map_or_else(|e| e.to_string(), |o| o.len().to_string())
    );
    rows.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let out = std::io::stdout();
    let mut out = out.lock();
    for (_, row) in rows {
        writeln!(out, "{row}").unwrap();
    }
}
