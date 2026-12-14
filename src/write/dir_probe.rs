// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Drives the folder writer on a whole volume: files and folders made, removed
//! and moved at random, for `e2fsck` and the kernel to judge. Removing a file
//! or a folder is only as complete as these volumes need.

use std::collections::BTreeMap;
use std::sync::Arc;

use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::fs::Timestamp;
use atlas_fs_core::io::block::{BlockSource, BlockTarget, MemTarget};

use super::Ctx;
use super::alloc::Allocator;
use super::dir::{FT_DIR, Folder, NewFolder, Target};
use super::file::File;
use super::inode::WInode;
use super::txn::Txn;
use crate::Volume;
use crate::bytes::other;

pub(super) const ROOT: u32 = 2;
const FT_FILE: u8 = 1;

/// One thing the volume must now list.
pub struct Listed {
    pub folder: bool,
    pub inode: u32,
    /// From the root, without a leading slash.
    pub path: String,
}

struct Random(u64);

impl Random {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(0x2545_F491_4F6C_DD1D)
            .wrapping_add(0x9E37_79B9);
        (self.0 ^ (self.0 >> 31)) % n.max(1)
    }

    fn name(&mut self, serial: u32, longest: u64) -> String {
        let mut name = format!("n{serial:06}-Ä");
        let len = (name.len() as u64)
            .saturating_add(self.below(longest))
            .min(250);
        while (name.len() as u64) < len {
            name.push('x');
        }
        name
    }
}

struct Writer {
    vol: Volume,
    alloc: Allocator,
    target: Arc<dyn BlockTarget>,
}

impl Writer {
    fn open(target: Arc<dyn BlockTarget>) -> Result<Self> {
        let (vol, alloc) = super::open(Arc::clone(&target))?;
        Ok(Self { vol, alloc, target })
    }

    /// One transaction; nothing of it stays when `f` fails.
    fn run<R>(&mut self, f: impl FnOnce(&mut Ctx<'_>, &dyn BlockTarget) -> Result<R>) -> Result<R> {
        let mut txn = Txn::new();
        let out = {
            let mut ctx = Ctx {
                vol: &self.vol,
                alloc: &self.alloc,
                txn: &mut txn,
            };
            f(&mut ctx, &*self.target)?
        };
        self.alloc.commit(&self.vol, &*self.target, txn)?;
        Ok(out)
    }
}

pub(super) fn now() -> Timestamp {
    Timestamp::from_unix(1_800_000_000, 9)
}

pub(super) fn new_folder(generation: u32) -> NewFolder {
    NewFolder {
        mode: 0o755,
        uid: 0,
        gid: 0,
        generation,
    }
}

pub(super) fn with<R>(
    ctx: &mut Ctx<'_>,
    number: u32,
    f: impl FnOnce(&mut Folder, &mut Ctx<'_>) -> Result<R>,
) -> Result<R> {
    let mut dir = Folder::open(ctx, number)?;
    let out = f(&mut dir, ctx)?;
    dir.finish(ctx)?;
    Ok(out)
}

/// A new empty file named `name` in the folder `dir`.
pub(super) fn add_file(ctx: &mut Ctx<'_>, dir: &mut Folder, name: &[u8]) -> Result<u32> {
    let number = ctx
        .alloc
        .alloc_inode(ctx.vol, ctx.txn, dir.number(), false)?;
    let mut ino = WInode::fresh(ctx.vol, number, 0o100_644, number ^ 0xA5A5, now())?;
    ino.set_links(1)?;
    File::create(ctx, ino)?.finish(ctx)?;
    let target = Target {
        inode: number,
        file_type: FT_FILE,
    };
    dir.insert(ctx, name, target, now())?;
    Ok(number)
}

/// Gives back the blocks and the inode of something no folder names any more.
pub(super) fn discard(
    ctx: &mut Ctx<'_>,
    target: &dyn BlockTarget,
    number: u32,
    folder: bool,
) -> Result<()> {
    let ino = WInode::load(ctx.vol, ctx.txn, number)?;
    let mut file = if folder {
        File::open_folder(ctx, ino)?
    } else {
        File::open(ctx, ino)?
    };
    file.truncate(ctx, target, 0, now())?;
    file.ino.set_deleted(now())?;
    file.finish(ctx)?;
    ctx.alloc.free_inode(ctx.vol, ctx.txn, number, folder)
}

struct Dir {
    parent: Option<usize>,
    inode: u32,
    name: String,
    files: BTreeMap<String, u32>,
    gone: bool,
}

fn path(dirs: &[Dir], at: usize) -> String {
    let Some(d) = dirs.get(at) else {
        return String::new();
    };
    match d.parent {
        Some(p) => format!("{}/{}", path(dirs, p), d.name),
        None => d.name.clone(),
    }
}

fn within(dirs: &[Dir], mut at: usize, of: usize) -> bool {
    loop {
        if at == of {
            return true;
        }
        match dirs.get(at).and_then(|d| d.parent) {
            Some(p) => at = p,
            None => return false,
        }
    }
}

fn listing(dirs: &[Dir]) -> Vec<Listed> {
    let mut out = Vec::new();
    for (i, d) in dirs.iter().enumerate().filter(|(_, d)| !d.gone) {
        let at = path(dirs, i);
        out.push(Listed {
            folder: true,
            inode: d.inode,
            path: at.clone(),
        });
        for (name, &inode) in &d.files {
            out.push(Listed {
                folder: false,
                inode,
                path: format!("{at}/{name}"),
            });
        }
    }
    out
}

/// Random changes under a new folder `probe` and the existing folders of the
/// root named in `existing` (which must hold files only). `casefold` names an
/// existing folder to put `probe` in, in place of the root. Returns what must
/// be listed afterwards.
pub fn dir_ops(
    target: Arc<dyn BlockTarget>,
    seed: u64,
    ops: u32,
    longest: u64,
    existing: &[&str],
    under: Option<&str>,
) -> Result<Vec<Listed>> {
    let mut w = Writer::open(target)?;
    let mut random = Random(seed);
    let mut dirs: Vec<Dir> = Vec::new();
    let top = format!("probe{seed}");
    let (made, prefix) = w.run(|ctx, _| {
        let mut base = ROOT;
        let mut prefix = String::new();
        if let Some(name) = under {
            base = with(ctx, ROOT, |d, ctx| d.find(ctx, name.as_bytes()))?
                .ok_or_else(|| other("no such folder"))?
                .inode;
            prefix = format!("{name}/");
        }
        let made = with(ctx, base, |d, ctx| {
            d.make_folder(ctx, top.as_bytes(), &new_folder(1), now())
        })?;
        Ok((made, prefix))
    })?;
    dirs.push(Dir {
        parent: None,
        inode: made,
        name: format!("{prefix}{top}"),
        files: BTreeMap::new(),
        gone: false,
    });
    let mut waiting = Vec::new();
    for &name in existing {
        let inode = w.run(|ctx, _| {
            Ok(with(ctx, ROOT, |d, ctx| d.find(ctx, name.as_bytes()))?
                .ok_or_else(|| other("no such folder"))?
                .inode)
        })?;
        waiting.push(dirs.len());
        dirs.push(Dir {
            parent: None,
            inode,
            name: name.to_owned(),
            files: BTreeMap::new(),
            gone: false,
        });
    }
    let tops = dirs.len();
    // What earlier rounds left in those folders, subfolders included.
    while let Some(at) = waiting.pop() {
        let Some(inode) = dirs.get(at).map(|d| d.inode) else {
            continue;
        };
        let entries = w.run(|ctx, _| {
            let mut out = Vec::new();
            for (name, t) in with(ctx, inode, |d, ctx| d.entries(ctx))? {
                let folder = WInode::load(ctx.vol, ctx.txn, t.inode)?.mode() & 0xF000 == 0x4000;
                out.push((String::from_utf8_lossy(&name).into_owned(), t.inode, folder));
            }
            Ok(out)
        })?;
        for (name, inode, folder) in entries {
            if folder {
                waiting.push(dirs.len());
                dirs.push(Dir {
                    parent: Some(at),
                    inode,
                    name,
                    files: BTreeMap::new(),
                    gone: false,
                });
            } else if let Some(d) = dirs.get_mut(at) {
                d.files.insert(name, inode);
            }
        }
    }
    // Names of one round never meet those of another.
    let mut serial = u32::try_from(seed % 4000)
        .unwrap_or(0)
        .saturating_mul(100_000);
    let mut done = 0u32;
    while done < ops {
        let batch = u32::try_from(random.below(40))
            .unwrap_or(0)
            .saturating_add(1);
        done = done.saturating_add(batch);
        w.run(|ctx, target| {
            for _ in 0..batch {
                serial = serial.saturating_add(1);
                let live: Vec<usize> = (0..dirs.len())
                    .filter(|&i| dirs.get(i).is_some_and(|d| !d.gone))
                    .collect();
                let pick = |r: &mut Random| {
                    let n = r.below(live.len() as u64);
                    live.get(usize::try_from(n).unwrap_or(0))
                        .copied()
                        .unwrap_or(0)
                };
                // Most things happen in few folders, so some of them grow.
                let at = if random.below(2) == 0 {
                    let n = random.below(tops as u64);
                    usize::try_from(n).unwrap_or(0)
                } else {
                    pick(&mut random)
                };
                let kind = random.below(100);
                let Some(inode) = dirs.get(at).map(|d| d.inode) else {
                    continue;
                };
                if kind < 60 {
                    let name = random.name(serial, longest);
                    let file = with(ctx, inode, |d, ctx| add_file(ctx, d, name.as_bytes()))?;
                    if let Some(d) = dirs.get_mut(at) {
                        d.files.insert(name, file);
                    }
                } else if kind < 68 {
                    if live.len() < tops.saturating_add(120) {
                        let name = random.name(serial, longest);
                        let made = with(ctx, inode, |d, ctx| {
                            d.make_folder(ctx, name.as_bytes(), &new_folder(serial), now())
                        })?;
                        dirs.push(Dir {
                            parent: Some(at),
                            inode: made,
                            name,
                            files: BTreeMap::new(),
                            gone: false,
                        });
                    }
                } else if kind < 90 {
                    let Some(count) = dirs.get(at).map(|d| d.files.len()).filter(|&c| c > 0) else {
                        continue;
                    };
                    let n = usize::try_from(random.below(count as u64)).unwrap_or(0);
                    let Some((name, file)) = dirs
                        .get(at)
                        .and_then(|d| d.files.iter().nth(n))
                        .map(|(n, &i)| (n.clone(), i))
                    else {
                        continue;
                    };
                    with(ctx, inode, |d, ctx| d.remove(ctx, name.as_bytes(), now()))?;
                    discard(ctx, target, file, false)?;
                    if let Some(d) = dirs.get_mut(at) {
                        d.files.remove(&name);
                    }
                } else {
                    // Remove an empty folder, or move one.
                    let which = pick(&mut random);
                    if which < tops {
                        continue;
                    }
                    let Some((parent, name, folder)) = dirs
                        .get(which)
                        .and_then(|d| d.parent.map(|p| (p, d.name.clone(), d.inode)))
                    else {
                        continue;
                    };
                    let Some(from) = dirs.get(parent).map(|d| d.inode) else {
                        continue;
                    };
                    let empty = dirs.get(which).is_some_and(|d| d.files.is_empty())
                        && !dirs.iter().any(|d| !d.gone && d.parent == Some(which));
                    if empty && kind < 95 {
                        with(ctx, from, |d, ctx| {
                            d.remove(ctx, name.as_bytes(), now())?;
                            d.drop_subfolder()
                        })?;
                        discard(ctx, target, folder, true)?;
                        if let Some(d) = dirs.get_mut(which) {
                            d.gone = true;
                        }
                        continue;
                    }
                    if at == parent || within(&dirs, at, which) {
                        continue;
                    }
                    let renamed = random.name(serial, longest);
                    let entry = Target {
                        inode: folder,
                        file_type: FT_DIR,
                    };
                    with(ctx, inode, |d, ctx| {
                        d.insert(ctx, renamed.as_bytes(), entry, now())?;
                        d.add_subfolder(ctx)
                    })?;
                    with(ctx, from, |d, ctx| {
                        d.remove(ctx, name.as_bytes(), now())?;
                        d.drop_subfolder()
                    })?;
                    with(ctx, folder, |d, ctx| d.set_parent(ctx, inode, now()))?;
                    if let Some(d) = dirs.get_mut(which) {
                        d.parent = Some(at);
                        d.name = renamed;
                    }
                }
            }
            Ok(())
        })?;
    }
    Ok(listing(&dirs))
}

/// Fills a new folder `fill` of the root with up to `count` empty files, stops
/// early when the folder is full, then removes every third one. Returns what
/// is listed, whether the folder filled up, and its index levels under the
/// root.
pub fn dir_fill(
    target: Arc<dyn BlockTarget>,
    count: u32,
    longest: u64,
) -> Result<(Vec<Listed>, bool, u8)> {
    let mut w = Writer::open(target)?;
    let mut random = Random(u64::from(count));
    let folder = w.run(|ctx, _| {
        with(ctx, ROOT, |d, ctx| {
            d.make_folder(ctx, b"fill", &new_folder(2), now())
        })
    })?;
    let mut files = BTreeMap::new();
    let mut serial = 0u32;
    let mut batch = 500u32;
    let mut full = false;
    while serial < count {
        let end = serial.saturating_add(batch).min(count);
        let out = w.run(|ctx, _| {
            with(ctx, folder, |d, ctx| {
                let mut added = Vec::new();
                for i in serial..end {
                    let name = random.name(i, longest);
                    let file = add_file(ctx, d, name.as_bytes())?;
                    added.push((name, file));
                }
                Ok(added)
            })
        });
        match out {
            Ok(added) => {
                files.extend(added);
                serial = end;
            }
            Err(Error::NoSpace { what, .. }) if what.starts_with("folder") => {
                // Smaller steps up to the very end.
                if batch == 1 {
                    full = true;
                    break;
                }
                batch /= 10;
                batch = batch.max(1);
            }
            Err(e) => return Err(e),
        }
    }
    let doomed: Vec<(String, u32)> = files
        .iter()
        .step_by(3)
        .map(|(n, &i)| (n.clone(), i))
        .collect();
    for some in doomed.chunks(300) {
        w.run(|ctx, target| {
            with(ctx, folder, |d, ctx| {
                for (name, _) in some {
                    d.remove(ctx, name.as_bytes(), now())?;
                }
                Ok(())
            })?;
            for &(_, file) in some {
                discard(ctx, target, file, false)?;
            }
            Ok(())
        })?;
        for (name, _) in some {
            files.remove(name);
        }
    }
    let levels = w.run(|ctx, _| {
        let dir = Folder::open(ctx, folder)?;
        let block = dir.physical(ctx, 0)?;
        Ok(ctx
            .txn
            .read(ctx.vol, block)?
            .get(0x1E)
            .copied()
            .unwrap_or(0))
    })?;
    let dirs = [Dir {
        parent: None,
        inode: folder,
        name: "fill".to_owned(),
        files,
        gone: false,
    }];
    Ok((listing(&dirs), full, levels))
}

/// A volume with a hashed folder `many` in its root, as a fuzzing seed.
pub fn hashed_seed(image: Vec<u8>) -> Result<Vec<u8>> {
    let target = Arc::new(MemTarget::new(image));
    let mut w = Writer::open(Arc::clone(&target) as Arc<dyn BlockTarget>)?;
    w.run(|ctx, _| {
        let many = with(ctx, ROOT, |d, ctx| {
            d.make_folder(ctx, b"many", &new_folder(3), now())
        })?;
        with(ctx, many, |d, ctx| {
            for i in 0..160u32 {
                let name = format!("entry-number-{i:04}");
                let target = Target {
                    inode: 11,
                    file_type: FT_FILE,
                };
                d.insert(ctx, name.as_bytes(), target, now())?;
            }
            Ok(())
        })
    })?;
    drop(w);
    let mut out = vec![0u8; usize::try_from(target.len()).map_err(|_| other("seed"))?];
    target.read_at(0, &mut out)?;
    Ok(out)
}

/// Opens arbitrary bytes for writing and, as the last bytes of the input say,
/// changes folders: any inode asked for as one, the root and what it holds.
/// Nothing may panic or hang.
pub fn fuzz_dirs(data: &[u8]) {
    let target = Arc::new(MemTarget::new(data.to_vec()));
    let Ok(mut w) = Writer::open(target) else {
        return;
    };
    let mut known = vec![ROOT];
    let root = w.run(|ctx, _| with(ctx, ROOT, |d, ctx| d.entries(ctx)));
    known.extend(
        root.unwrap_or_default()
            .iter()
            .filter(|(_, t)| t.file_type == FT_DIR || t.file_type == 0)
            .take(8)
            .map(|(_, t)| t.inode),
    );
    let script = data
        .get(data.len().saturating_sub(192)..)
        .unwrap_or_default();
    let inodes = w.vol.sb.inodes.max(1);
    for &[op, a, b, c, d, e] in script.as_chunks::<6>().0 {
        let any = u32::from_le_bytes([b, c, 0, 0]) % inodes;
        let folder = if a < 230 {
            let at = usize::from(a) % known.len().max(1);
            known.get(at).copied().unwrap_or(ROOT)
        } else {
            any.saturating_add(1)
        };
        let mut name = format!("f{c}-{d}-é");
        name.push_str(&"y".repeat(usize::from(e)));
        let made = w.run(|ctx, _| {
            let mut dir = Folder::open(ctx, folder)?;
            let mut made = None;
            match op & 7 {
                0..=2 => {
                    for k in 0..=(op >> 3) {
                        let name = format!("{k}{name}");
                        let target = Target {
                            inode: any.saturating_add(1),
                            file_type: FT_FILE,
                        };
                        dir.insert(ctx, name.as_bytes(), target, now())?;
                    }
                }
                3 | 7 => {
                    let listed = dir.entries(ctx)?;
                    let at = usize::from(d) % listed.len().max(1);
                    for (name, _) in listed.iter().skip(at).take(usize::from(op >> 3) + 1) {
                        dir.remove(ctx, name, now())?;
                    }
                }
                4 => made = Some(dir.make_folder(ctx, name.as_bytes(), &new_folder(1), now())?),
                5 => dir.set_parent(ctx, any.saturating_add(1), now())?,
                _ => {
                    let _ = dir.find(ctx, name.as_bytes())?;
                }
            }
            dir.finish(ctx)?;
            Ok(made)
        });
        if let Ok(Some(n)) = made {
            known.push(n);
        }
    }
    let _ = w.alloc.check_allocation(&w.vol);
}
