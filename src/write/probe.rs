// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Drives the allocator on a whole volume, so the outside checkers and the
//! fuzzer can judge it before there are file operations that use it.

use std::ops::Range;
use std::sync::Arc;

use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::io::block::{BlockTarget, MemTarget};

use super::alloc::{Allocator, Purpose};
use super::txn::Txn;
use crate::Volume;

/// A small repeatable generator.
struct Random(u64);

impl Random {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(0x2545_F491_4F6C_DD1D)
            .wrapping_add(0x9E37_79B9);
        (self.0 ^ (self.0 >> 31)) % n.max(1)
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

    fn commit(&mut self, txn: Txn) -> Result<()> {
        self.alloc.commit(&self.vol, &*self.target, txn)
    }
}

/// What the allocation check finds, in words.
pub fn check(target: Arc<dyn BlockTarget>) -> Result<Vec<String>> {
    let writer = Writer::open(target)?;
    writer.alloc.check_allocation(&writer.vol)
}

/// Writes every bitmap that was never written. Returns the number of groups.
pub fn materialise(target: Arc<dyn BlockTarget>) -> Result<u64> {
    let mut writer = Writer::open(target)?;
    let mut txn = Txn::new();
    for g in 0..writer.vol.sb.groups {
        writer.alloc.materialise(&writer.vol, &mut txn, g)?;
    }
    writer.commit(txn)?;
    Ok(writer.vol.sb.groups)
}

/// Allocates runs of blocks and keeps them, for comparing the free ranges
/// with another reader's. Returns what was taken.
pub fn leak(target: Arc<dyn BlockTarget>, seed: u64, runs: u32) -> Result<Vec<Range<u64>>> {
    let mut writer = Writer::open(target)?;
    let mut random = Random(seed);
    let mut taken = Vec::new();
    let mut txn = Txn::new();
    for _ in 0..runs {
        let goal = random.below(writer.vol.sb.blocks);
        let want = 1 + random.below(3000);
        let got = writer
            .alloc
            .alloc_blocks(&writer.vol, &mut txn, goal, want, Purpose::Data)?;
        taken.extend(got);
    }
    writer.commit(txn)?;
    Ok(taken)
}

/// What a round of `churn` holds.
#[derive(Default)]
struct Held {
    blocks: Vec<Range<u64>>,
    inodes: Vec<(u32, bool)>,
}

/// Allocates and frees blocks and inodes in many transactions, abandons every
/// seventh one, and gives everything back at the end. Returns the allocations
/// made.
pub fn churn(target: Arc<dyn BlockTarget>, seed: u64, rounds: u32) -> Result<u64> {
    let mut writer = Writer::open(target)?;
    let mut random = Random(seed);
    let mut held = Held::default();
    let mut made = 0u64;
    for round in 0..rounds {
        let mut txn = Txn::new();
        let mut new = Held::default();
        // Freed in this round: gone only if the round is committed.
        let mut gone = Held::default();
        let mut abandon = round % 7 == 6;
        for _ in 0..40 {
            match random.below(5) {
                0 | 1 => {
                    let goal = match held.inodes.first() {
                        Some(&(n, _)) if random.below(4) == 0 => {
                            writer.alloc.goal_of(&writer.vol, n)?
                        }
                        _ => random.below(writer.vol.sb.blocks),
                    };
                    let long = if random.below(20) == 0 { 40_000 } else { 200 };
                    let want = 1 + random.below(long);
                    let purpose = if random.below(2) == 0 {
                        Purpose::Data
                    } else {
                        Purpose::Metadata
                    };
                    match writer
                        .alloc
                        .alloc_blocks(&writer.vol, &mut txn, goal, want, purpose)
                    {
                        Ok(got) => new.blocks.extend(got),
                        // A small volume fills up: the round is given up.
                        Err(Error::NoSpace { .. }) => {
                            abandon = true;
                            break;
                        }
                        Err(e) => return Err(e),
                    }
                    made += 1;
                }
                2 => {
                    let folder = random.below(3) == 0;
                    let parent = match held.inodes.iter().find(|(_, d)| *d) {
                        Some(&(n, _)) if random.below(2) == 0 => n,
                        _ => 2,
                    };
                    let number = writer
                        .alloc
                        .alloc_inode(&writer.vol, &mut txn, parent, folder)?;
                    new.inodes.push((number, folder));
                    made += 1;
                }
                3 if !held.blocks.is_empty() => {
                    let i = random.below(held.blocks.len() as u64) as usize;
                    let run = held.blocks.swap_remove(i);
                    let metadata = random.below(8) == 0;
                    writer
                        .alloc
                        .free_blocks(&writer.vol, &mut txn, run.clone(), metadata)?;
                    gone.blocks.push(run);
                }
                4 if !held.inodes.is_empty() => {
                    let i = random.below(held.inodes.len() as u64) as usize;
                    let (number, folder) = held.inodes.swap_remove(i);
                    writer
                        .alloc
                        .free_inode(&writer.vol, &mut txn, number, folder)?;
                    gone.inodes.push((number, folder));
                }
                _ => {}
            }
        }
        let keep = if abandon {
            drop(txn);
            gone
        } else {
            writer.commit(txn)?;
            new
        };
        held.blocks.extend(keep.blocks);
        held.inodes.extend(keep.inodes);
    }
    let mut txn = Txn::new();
    for run in held.blocks {
        writer
            .alloc
            .free_blocks(&writer.vol, &mut txn, run, false)?;
    }
    for (number, folder) in held.inodes {
        writer
            .alloc
            .free_inode(&writer.vol, &mut txn, number, folder)?;
    }
    writer.commit(txn)?;
    if !writer.alloc.check_allocation(&writer.vol)?.is_empty() {
        return Err(crate::bytes::other("the volume does not check after churn"));
    }
    Ok(made)
}

/// Opens arbitrary bytes for writing and does as their last bytes say.
/// Nothing may panic.
pub fn fuzz(data: &[u8]) {
    let target = Arc::new(MemTarget::new(data.to_vec()));
    let Ok(mut writer) = Writer::open(target) else {
        return;
    };
    let _ = writer.alloc.check_allocation(&writer.vol);
    let script = data
        .get(data.len().saturating_sub(256)..)
        .unwrap_or_default();
    let mut txn = Txn::new();
    let mut held: Vec<Range<u64>> = Vec::new();
    for step in script.as_chunks::<4>().0 {
        let &[op, a, b, c] = step;
        let value = u64::from(u32::from_le_bytes([a, b, c, 0]));
        let number = u32::from_le_bytes([a, b, c, 0]);
        let flag = op & 8 != 0;
        let result = match op % 7 {
            0 | 1 => writer
                .alloc
                .alloc_blocks(&writer.vol, &mut txn, value, 1 + value % 700, Purpose::Data)
                .map(|got| held.extend(got)),
            2 => writer
                .alloc
                .alloc_inode(&writer.vol, &mut txn, u32::from(a), flag)
                .map(|_| ()),
            3 => {
                let run = held.pop().unwrap_or_else(|| value..value + u64::from(op));
                writer.alloc.free_blocks(&writer.vol, &mut txn, run, flag)
            }
            4 => writer.alloc.free_inode(&writer.vol, &mut txn, number, flag),
            5 => writer.alloc.materialise(&writer.vol, &mut txn, value),
            _ => {
                held.clear();
                writer.commit(std::mem::take(&mut txn))
            }
        };
        // A failed step leaves the transaction unusable.
        if result.is_err() {
            held.clear();
            txn = Txn::new();
        }
    }
    let _ = writer.commit(txn);
    let _ = writer.alloc.check_allocation(&writer.vol);
}

impl Writer {
    /// One transaction: `f` runs, then everything it staged is committed.
    fn run<R>(
        &mut self,
        f: impl FnOnce(&mut super::Ctx<'_>, &dyn BlockTarget) -> Result<R>,
    ) -> Result<R> {
        let mut txn = Txn::new();
        let out = {
            let mut ctx = super::Ctx {
                vol: &self.vol,
                alloc: &self.alloc,
                txn: &mut txn,
            };
            f(&mut ctx, &*self.target)?
        };
        self.commit(txn)?;
        Ok(out)
    }
}

/// Random writes, truncations, punches and rebuilds of the files `inos`,
/// against a model of each; returns what each file should now hold. A
/// rebuild frees the file's blocks and gives it a new inode in the same slot.
pub fn file_ops(
    target: Arc<dyn BlockTarget>,
    seed: u64,
    rounds: u32,
    cap: u64,
    inos: &[u32],
) -> Result<Vec<(u32, Vec<u8>)>> {
    use atlas_fs_core::fs::Timestamp;

    use super::file::File;
    use super::inode::WInode;

    let mut w = Writer::open(target)?;
    let mut random = Random(seed);
    let mut models: Vec<(u32, Vec<u8>)> = Vec::new();
    for &n in inos {
        let data = w.run(|ctx, _| {
            let file = File::open(ctx, WInode::load(ctx.vol, ctx.txn, n)?)?;
            let size = usize::try_from(file.size()).map_err(|_| crate::bytes::other("size"))?;
            file.read(ctx, 0, size)
        })?;
        models.push((n, data));
    }
    let to_usize = |v: u64| usize::try_from(v).unwrap_or(0);
    for round in 0..rounds {
        let i = to_usize(random.below(models.len() as u64));
        let now = Timestamp::from_unix(1_800_000_000, round);
        let Some((n, model)) = models.get_mut(i) else {
            break;
        };
        let n = *n;
        let at = random.below(cap);
        let len = 1 + random.below(20_000).min(cap.saturating_sub(at));
        match random.below(12) {
            0..=6 => {
                let data: Vec<u8> = (0..len)
                    .map(|_| 1 + u8::try_from(random.below(250)).unwrap_or(0))
                    .collect();
                let end = to_usize(at + len);
                if model.len() < end {
                    model.resize(end, 0);
                }
                if let Some(dst) = model.get_mut(to_usize(at)..end) {
                    dst.copy_from_slice(&data);
                }
                w.run(|ctx, t| {
                    let mut f = File::open(ctx, WInode::load(ctx.vol, ctx.txn, n)?)?;
                    f.write_at(ctx, t, at, &data, now)?;
                    f.finish(ctx).map(|_| ())
                })?;
            }
            7 | 8 => {
                let to = random.below(cap);
                model.resize(to_usize(to), 0);
                w.run(|ctx, t| {
                    let mut f = File::open(ctx, WInode::load(ctx.vol, ctx.txn, n)?)?;
                    f.truncate(ctx, t, to, now)?;
                    f.finish(ctx).map(|_| ())
                })?;
            }
            9 | 10 => {
                let size = model.len() as u64;
                let end = (at + len).min(size);
                if at < end
                    && let Some(dst) = model.get_mut(to_usize(at)..to_usize(end))
                {
                    dst.fill(0);
                }
                w.run(|ctx, t| {
                    let mut f = File::open(ctx, WInode::load(ctx.vol, ctx.txn, n)?)?;
                    f.punch(ctx, t, at, len, now)?;
                    f.finish(ctx).map(|_| ())
                })?;
            }
            _ => {
                let data = model.clone();
                let generation = u32::try_from(random.below(1 << 30)).unwrap_or(1);
                w.run(|ctx, t| {
                    let old = WInode::load(ctx.vol, ctx.txn, n)?;
                    let (mode, links) = (old.mode(), old.links());
                    let mut f = File::open(ctx, old)?;
                    f.truncate(ctx, t, 0, now)?;
                    f.finish(ctx)?;
                    let mut ino = WInode::fresh(ctx.vol, n, mode, generation, now)?;
                    ino.set_links(links)?;
                    ino.set_owner(0, 0)?;
                    let mut f = File::create(ctx, ino)?;
                    f.write_at(ctx, t, 0, &data, now)?;
                    f.finish(ctx).map(|_| ())
                })?;
            }
        }
    }
    Ok(models)
}

/// Rebuilds file `ino` as `extents` separate pieces: a short run of bytes at
/// the start of every second block, so its tree grows deep. Returns what the
/// file now holds.
pub fn deep_file(target: Arc<dyn BlockTarget>, ino: u32, extents: u32) -> Result<Vec<u8>> {
    use atlas_fs_core::fs::Timestamp;

    use super::file::File;
    use super::inode::WInode;

    let mut w = Writer::open(target)?;
    let now = Timestamp::from_unix(1_800_000_000, 1);
    let bs = w.vol.block_len();
    let mut model = Vec::new();
    w.run(|ctx, t| {
        let mut f = File::open(ctx, WInode::load(ctx.vol, ctx.txn, ino)?)?;
        f.truncate(ctx, t, 0, now)?;
        for i in 0..u64::from(extents) {
            let at = i.saturating_mul(2).saturating_mul(bs);
            let data: Vec<u8> = (0..100u64)
                .map(|b| u8::try_from(1 + (i + b) % 250).unwrap_or(1))
                .collect();
            f.write_at(ctx, t, at, &data, now)?;
            let end = usize::try_from(at + 100).unwrap_or(0);
            model.resize(end, 0);
            if let Some(dst) = model.get_mut(end - 100..end) {
                dst.copy_from_slice(&data);
            }
        }
        f.finish(ctx).map(|_| ())
    })?;
    Ok(model)
}

/// Writes 100 bytes at 3 GiB and at the start of file `ino`, which needs
/// `large_file` and reaches the deepest block map level. Returns the size.
pub fn huge_file(target: Arc<dyn BlockTarget>, ino: u32) -> Result<u64> {
    use atlas_fs_core::fs::Timestamp;

    use super::file::File;
    use super::inode::WInode;

    let mut w = Writer::open(target)?;
    let now = Timestamp::from_unix(1_800_000_000, 2);
    w.run(|ctx, t| {
        let mut f = File::open(ctx, WInode::load(ctx.vol, ctx.txn, ino)?)?;
        f.truncate(ctx, t, 0, now)?;
        f.write_at(ctx, t, 0, &[b'h'; 100], now)?;
        f.write_at(ctx, t, (3 << 30) + 5, &[b't'; 100], now)?;
        let size = f.size();
        f.finish(ctx)?;
        Ok(size)
    })
}

/// Opens arbitrary bytes for writing and, as the last bytes of the input say,
/// writes, truncates and punches files of any inode number, and makes new
/// ones. Nothing may panic, and a step that fails changes nothing.
pub fn fuzz_files(data: &[u8]) {
    use atlas_fs_core::fs::Timestamp;

    use super::file::File;
    use super::inode::WInode;

    let target = Arc::new(MemTarget::new(data.to_vec()));
    let Ok(mut w) = Writer::open(target) else {
        return;
    };
    let script = data
        .get(data.len().saturating_sub(256)..)
        .unwrap_or_default();
    let inodes = w.vol.sb.inodes.max(1);
    for (i, step) in script.as_chunks::<6>().0.iter().enumerate() {
        let &[op, a, b, c, d, e] = step;
        let n = 1 + u32::from_le_bytes([a, b, 0, 0]) % inodes;
        let at = u64::from(u32::from_le_bytes([c, d, e, 0])) * 7;
        let len = usize::from(op >> 3) * 97 + 1;
        let now = Timestamp::from_unix(1_800_000_000, u32::try_from(i).unwrap_or(0));
        let bytes = vec![op | 1; len];
        let _ = w.run(|ctx, t| {
            if op & 7 == 7 {
                let n = ctx.alloc.alloc_inode(ctx.vol, ctx.txn, 2, false)?;
                let mut ino = WInode::fresh(ctx.vol, n, 0o100_644, u32::from(a), now)?;
                ino.set_links(1)?;
                let mut f = File::create(ctx, ino)?;
                f.write_at(ctx, t, at % 70_000, &bytes, now)?;
                return f.finish(ctx).map(|_| ());
            }
            let mut f = File::open(ctx, WInode::load(ctx.vol, ctx.txn, n)?)?;
            match op & 7 {
                0..=3 => f.write_at(ctx, t, at, &bytes, now)?,
                4 => f.truncate(ctx, t, at, now)?,
                5 => f.punch(ctx, t, at, (len as u64).saturating_mul(3), now)?,
                _ => {
                    let _ = f.read(ctx, at, len)?;
                }
            }
            f.finish(ctx).map(|_| ())
        });
    }
    let _ = w.alloc.check_allocation(&w.vol);
}

/// Opens arbitrary bytes as a volume for writing through a [`Session`]
/// (recovery of whatever journal the bytes hold included), then makes a few
/// files and folders as the last bytes of the input say. Nothing may panic,
/// and a session that fails leaves nothing it was not allowed to write.
pub fn fuzz_session(data: &[u8]) {
    use atlas_fs_core::fs::Timestamp;

    use super::file::File;
    use super::inode::WInode;
    use super::session::Session;

    let target = Arc::new(MemTarget::new(data.to_vec()));
    let Ok(mut s) = Session::open(target) else {
        return;
    };
    let script = data
        .get(data.len().saturating_sub(48)..)
        .unwrap_or_default();
    for (i, step) in script.as_chunks::<4>().0.iter().enumerate() {
        let &[op, a, b, c] = step;
        let now = Timestamp::from_unix(1_800_000_000, u32::try_from(i).unwrap_or(0));
        let len = usize::from(b) * 61 + 1;
        let bytes = vec![op | 1; len];
        let result = s.run(|ctx, t| {
            let n = ctx.alloc.alloc_inode(ctx.vol, ctx.txn, 2, false)?;
            let mut ino = WInode::fresh(ctx.vol, n, 0o100_644, u32::from(a), now)?;
            ino.set_links(1)?;
            let mut f = File::create(ctx, ino)?;
            f.write_at(ctx, t, u64::from(c) * 13, &bytes, now)?;
            f.finish(ctx).map(|_| ())
        });
        if result.is_err() {
            break;
        }
    }
    let _ = s.alloc.check_allocation(&s.vol);
    let _ = s.close();
}

/// What the `ext_write` fuzz target runs: the bytes are a volume, opened for
/// writing (journal replay and the orphan list finished on the way), then the
/// last bytes script the operations of a file explorer on its top folder:
/// create, replace (some cancelled half way), remove, rename, folder, mode.
/// Nothing may panic or loop, and what is written must stay checkable.
pub fn fuzz_ops(data: &[u8]) {
    use std::collections::BTreeMap;
    use std::io::Cursor;
    use std::ops::ControlFlow;

    use atlas_fs_core::fs::Timestamp;

    use super::ops::{self, Change, Dates, Meta};
    use super::session::Session;

    let target = Arc::new(MemTarget::new(data.to_vec()));
    let Ok(mut s) = Session::open(target) else {
        return;
    };
    let script = data
        .get(data.len().saturating_sub(64)..)
        .unwrap_or_default();
    let mut names: BTreeMap<u8, u32> = BTreeMap::new();
    let meta = Meta {
        mode: 0o644,
        uid: 0,
        gid: 0,
    };
    for (i, step) in script.as_chunks::<4>().0.iter().enumerate() {
        let &[op, a, b, c] = step;
        let now = Timestamp::from_unix(1_800_000_000, u32::try_from(i).unwrap_or(0));
        let name = format!("f{}", a % 16);
        let len = u64::from(b) * 211;
        let mut cancel_at = if c % 5 == 0 { u64::from(c) } else { u64::MAX };
        let mut progress = |done: u64| {
            if done >= cancel_at {
                cancel_at = u64::MAX;
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        };
        let mut bytes = Cursor::new(vec![op | 1; usize::try_from(len).unwrap_or(0)]);
        let done = match op % 10 {
            0 => ops::make_file(
                &mut s,
                ops::ROOT,
                name.as_bytes(),
                len,
                &mut bytes,
                &Dates::default(),
                meta,
                &mut progress,
                now,
            )
            .map(|n| {
                names.insert(a % 16, n);
            }),
            1 => match names.get(&(a % 16)) {
                Some(&n) => ops::replace_data(
                    &mut s,
                    n,
                    len,
                    &mut bytes,
                    &Dates::default(),
                    &mut progress,
                    now,
                ),
                None => Ok(()),
            },
            2 => ops::unlink(&mut s, ops::ROOT, name.as_bytes(), now).map(|()| {
                names.remove(&(a % 16));
            }),
            3 => {
                let to = format!("f{}", b % 16);
                ops::rename(
                    &mut s,
                    ops::ROOT,
                    name.as_bytes(),
                    ops::ROOT,
                    to.as_bytes(),
                    now,
                )
                .map(|()| {
                    if let Some(n) = names.remove(&(a % 16)) {
                        names.insert(b % 16, n);
                    }
                })
            }
            4 => ops::make_dir(
                &mut s,
                ops::ROOT,
                format!("d{}", a % 8).as_bytes(),
                &Dates::default(),
                meta,
                now,
            )
            .map(|_| ()),
            5 => match names.get(&(a % 16)) {
                // Odd: a new owner (new quota ids, far apart); even: a mode.
                Some(&n) if b % 2 == 1 => {
                    let id = u32::from(b).rotate_left(u32::from(a % 32));
                    ops::change(&mut s, n, &Change::Owner(id, id ^ 1), now)
                }
                Some(&n) => ops::change(&mut s, n, &Change::Mode(u16::from(b) * 7), now),
                None => Ok(()),
            },
            6 => match names.get(&(a % 16)) {
                Some(&n) => ops::link(&mut s, n, ops::ROOT, format!("l{}", b % 16).as_bytes(), now),
                None => Ok(()),
            },
            8 => match names.get(&(a % 16)) {
                // An attribute of a size from nothing to a block and more.
                Some(&n) => {
                    const ATTRS: [&str; 7] = [
                        "user.a",
                        "user.bb",
                        "security.s",
                        "trusted.t",
                        "user.a-longer-name-0123456789",
                        "user.zz",
                        "system.posix_acl_access",
                    ];
                    let attr = ATTRS
                        .get(usize::from(b) % ATTRS.len())
                        .copied()
                        .unwrap_or("user.a");
                    let value: Vec<u8> = if attr.starts_with("system.") {
                        vec![1, 0, 0, 0, 1, 0, 6, 0, 4, 0, 4, 0, 0x20, 0, 4, 0]
                    } else {
                        vec![c | 1; usize::from(c) * 9]
                    };
                    super::xattr::set(&mut s, n, attr, &value, now)
                }
                None => Ok(()),
            },
            9 => match names.get(&(a % 16)) {
                Some(&n) => {
                    const ATTRS: [&str; 4] = ["user.a", "user.bb", "security.s", "trusted.t"];
                    let attr = ATTRS
                        .get(usize::from(b) % ATTRS.len())
                        .copied()
                        .unwrap_or("user.a");
                    super::xattr::remove(&mut s, n, attr, now)
                }
                None => Ok(()),
            },
            _ => {
                let target: Vec<u8> = (0..usize::from(b) % 120 + 1)
                    .map(|k| b'a' + (k % 26) as u8)
                    .collect();
                ops::make_symlink(
                    &mut s,
                    ops::ROOT,
                    format!("s{}", a % 16).as_bytes(),
                    &target,
                    &Dates::default(),
                    meta,
                    now,
                )
                .map(|_| ())
            }
        };
        let _ = done;
    }
    let _ = s.alloc.check_allocation(&s.vol);
    let _ = s.run(|ctx, _| super::quota::verify(ctx));
    let _ = super::check::check(&mut s);
    let _ = s.close();
}
