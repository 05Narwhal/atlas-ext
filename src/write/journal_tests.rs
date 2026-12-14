// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The journal writer and the session: recovery of what a journal holds, the
//! order of a commit, and the volume after a cut at every write of an
//! operation. `e2fsck` and the kernel judge the same cuts outside the tests.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use atlas_fs_core::error::Result;
use atlas_fs_core::fs::{DirBatch, DirProgress, FileSystem, NodeId, NodeKind, Stream};
use atlas_fs_core::io::block::{BlockSource, BlockTarget, MemSource, MemTarget};
use atlas_fs_core::testkit::{CutMode, run_crash_cuts};

use super::dir::Target;
use super::dir_probe::{ROOT, add_file, discard, new_folder, now, with};
use super::file::File;
use super::inode::WInode;
use super::journal::{Journal, is_too_big};
use super::ops;
use super::session::Session;
use crate::Volume;
use crate::test_image::{fixture, pattern};

type Tree = BTreeMap<String, String>;

/// Clean volumes with a journal of each kind.
const JOURNALED: [&str; 6] = ["j3", "j1", "j4k", "v2", "j8", "q4"];
/// Volumes copied while mounted: a journal to apply, and unfinished deletions.
const PENDING: [&str; 3] = ["dirty4", "dirty3", "v2"];
const MODES: [CutMode; 3] = [CutMode::Fail, CutMode::DropSilently, CutMode::TearSector];

fn mem(image: Vec<u8>) -> Arc<MemTarget> {
    Arc::new(MemTarget::new(image))
}

fn dynamic(target: &Arc<MemTarget>) -> Arc<dyn BlockTarget> {
    Arc::clone(target) as Arc<dyn BlockTarget>
}

fn open(target: &Arc<MemTarget>) -> Session {
    Session::open(dynamic(target)).expect("open for writing")
}

fn recover_only(target: &Arc<MemTarget>) -> Result<()> {
    Session::recover(&dynamic(target))
}

fn fnv(data: &[u8]) -> u64 {
    data.iter().fold(0xCBF2_9CE4_8422_2325u64, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x100_0000_01B3)
    })
}

/// Everything the volume lists, with the size and a hash of each file, as a
/// reader that replays the journal in memory sees it.
fn tree(image: &[u8]) -> std::result::Result<Tree, String> {
    let fs = crate::mount(Arc::new(MemSource::new(image.to_vec()))).map_err(|e| e.to_string())?;
    let mut rows = Tree::new();
    walk(&fs, fs.root(), "", &mut rows)?;
    Ok(rows)
}

fn walk(
    fs: &dyn FileSystem,
    dir: NodeId,
    path: &str,
    rows: &mut Tree,
) -> std::result::Result<(), String> {
    walk_with(fs, dir, path, rows, false)
}

/// As `walk`; with `lossy` a folder or file that cannot be read is left out
/// of the rows instead of failing the walk.
fn walk_with(
    fs: &dyn FileSystem,
    dir: NodeId,
    path: &str,
    rows: &mut Tree,
    lossy: bool,
) -> std::result::Result<(), String> {
    let mut stream = match fs.read_dir(dir) {
        Ok(s) => s,
        Err(_) if lossy => return Ok(()),
        Err(e) => return Err(format!("{path}: {e}")),
    };
    let mut batch = DirBatch::new();
    loop {
        batch.clear();
        let progress = match stream.next_batch(&mut batch, 500) {
            Ok(p) => p,
            Err(_) if lossy => return Ok(()),
            Err(e) => return Err(format!("{path}: {e}")),
        };
        let found: Vec<(NodeId, String, NodeKind)> = batch
            .iter()
            .map(|e| (e.node, e.name.to_owned(), e.kind))
            .collect();
        for (node, name, kind) in found {
            let rel = format!("{path}/{name}");
            if rel == "/lost+found" {
                continue;
            }
            if kind == NodeKind::Directory {
                rows.insert(rel.clone(), "d".into());
                walk_with(fs, node, &rel, rows, lossy)?;
            } else if kind == NodeKind::Symlink {
                let target = fs.open(node, Stream::Data).ok().and_then(|source| {
                    let mut data = vec![0u8; usize::try_from(source.len()).ok()?];
                    source.read_at(0, &mut data).ok()?;
                    Some(data)
                });
                rows.insert(
                    rel,
                    target.map_or("l".into(), |t| format!("l {:016x}", fnv(&t))),
                );
            } else {
                let read = fs
                    .open(node, Stream::Data)
                    .map_err(|e| format!("{rel}: {e}"))
                    .and_then(|source| {
                        let mut data = vec![0u8; usize::try_from(source.len()).unwrap_or(0)];
                        source
                            .read_at(0, &mut data)
                            .map_err(|e| format!("{rel}: {e}"))?;
                        Ok(data)
                    });
                let data = match read {
                    Ok(d) => d,
                    Err(_) if lossy => continue,
                    Err(e) => return Err(e),
                };
                rows.insert(rel, format!("f {} {:016x}", data.len(), fnv(&data)));
            }
        }
        if progress == DirProgress::Done {
            return Ok(());
        }
    }
}

/// The fixture with its journal applied and its flag clear.
fn cleaned(name: &str) -> Vec<u8> {
    let target = mem(fixture(name));
    open(&target).close().expect("close");
    target.snapshot()
}

fn problems(target: &Arc<MemTarget>) -> Vec<String> {
    let mut s = open(target);
    let mut found = s.alloc.check_allocation(&s.vol).expect("check");
    found.extend(
        s.run(|ctx, _| super::quota::verify(ctx))
            .expect("quota check"),
    );
    found
}

/// The journal of an image, as it stands (it may hold transactions).
fn journal_of(image: &[u8]) -> Journal {
    let src: Arc<dyn BlockSource> = Arc::new(MemSource::new(image.to_vec()));
    let sb = crate::superblock(&*src).expect("sb");
    Journal::open(&Volume::new(src, sb), true).expect("journal")
}

/// Where in the count of an operation's writes the superblock is written
/// outside the journal: a sector tear there leaves a checksum that does not
/// match (1 KiB over two sectors; the kernel has the same exposure).
fn superblock_writes(
    image: &[u8],
    op: &mut dyn FnMut(Arc<dyn BlockTarget>) -> Result<()>,
) -> Vec<u64> {
    let recorder = Arc::new(Recorder {
        inner: mem(image.to_vec()),
        events: Mutex::new(Vec::new()),
    });
    op(Arc::clone(&recorder) as Arc<dyn BlockTarget>).expect("uncut run");
    let events = recorder.events.lock().unwrap().clone();
    events
        .iter()
        .filter_map(|e| match e {
            Event::Write { at, data } => Some((*at, data.len())),
            Event::Flush => None,
        })
        .enumerate()
        .filter(|(_, (at, len))| *at == 1024 && *len == 1024)
        .map(|(i, _)| i as u64)
        .collect()
}

/// A torn write of the superblock is the one failure a sector tear may
/// cause that the journal cannot cover.
fn excused(mode: CutMode, after: u64, positions: &[u64], what: &str) -> bool {
    mode == CutMode::TearSector && positions.contains(&after) && what.contains("superblock")
}

// ---- operations, each a list of steps of one or more transactions ----

type Step = Box<dyn Fn(&mut Session) -> Result<()>>;

/// The file's name and inode, with nothing in it.
fn create_file(folder: u32, name: &'static str) -> Step {
    Box::new(move |s: &mut Session| {
        s.run(|ctx, _| with(ctx, folder, |d, ctx| add_file(ctx, d, name.as_bytes())))
            .map(|_| ())
    })
}

/// The contents of a file in the root, in as many transactions as it takes.
fn fill_file(name: &'static str, len: usize, seed: u8) -> Step {
    Box::new(move |s: &mut Session| {
        let n = inode_of(s, ROOT, name)?;
        let data = pattern(len, seed);
        s.write_stream(
            n,
            0,
            len as u64,
            &mut |at, buf| {
                let at = usize::try_from(at).unwrap_or(0);
                buf.copy_from_slice(&data[at..at + buf.len()]);
                Ok(())
            },
            now(),
        )
    })
}

fn make_file(folder: u32, name: &'static str, len: usize, seed: u8) -> Step {
    Box::new(move |s: &mut Session| {
        let n = s.run(|ctx, _| with(ctx, folder, |d, ctx| add_file(ctx, d, name.as_bytes())))?;
        if len > 0 {
            let data = pattern(len, seed);
            s.write_stream(
                n,
                0,
                len as u64,
                &mut |at, buf| {
                    let at = usize::try_from(at).unwrap_or(0);
                    buf.copy_from_slice(&data[at..at + buf.len()]);
                    Ok(())
                },
                now(),
            )?;
        }
        Ok(())
    })
}

fn make_folder(parent: u32, name: &'static str) -> Step {
    Box::new(move |s: &mut Session| {
        s.run(|ctx, _| {
            with(ctx, parent, |d, ctx| {
                d.make_folder(ctx, name.as_bytes(), &new_folder(7), now())
            })
            .map(|_| ())
        })
    })
}

fn inode_of(s: &mut Session, folder: u32, name: &'static str) -> Result<u32> {
    s.run(|ctx, _| {
        Ok(with(ctx, folder, |d, ctx| d.find(ctx, name.as_bytes()))?
            .expect("named entry")
            .inode)
    })
}

fn overwrite(name: &'static str, len: usize, seed: u8) -> Step {
    Box::new(move |s: &mut Session| {
        let n = inode_of(s, ROOT, name)?;
        let data = pattern(len, seed);
        s.run(|ctx, t| {
            let mut f = File::open(ctx, WInode::load(ctx.vol, ctx.txn, n)?)?;
            f.write_at(ctx, t, 0, &data, now())?;
            f.finish(ctx).map(|_| ())
        })
    })
}

fn shrink(name: &'static str, to: u64) -> Step {
    Box::new(move |s: &mut Session| {
        let n = inode_of(s, ROOT, name)?;
        s.run(|ctx, t| {
            let mut f = File::open(ctx, WInode::load(ctx.vol, ctx.txn, n)?)?;
            f.truncate(ctx, t, to, now())?;
            f.finish(ctx).map(|_| ())
        })
    })
}

fn remove_file(name: &'static str) -> Step {
    Box::new(move |s: &mut Session| {
        let n = inode_of(s, ROOT, name)?;
        s.run(|ctx, t| {
            with(ctx, ROOT, |d, ctx| d.remove(ctx, name.as_bytes(), now()))?;
            discard(ctx, t, n, false)
        })
    })
}

fn remove_folder(name: &'static str) -> Step {
    Box::new(move |s: &mut Session| {
        let n = inode_of(s, ROOT, name)?;
        s.run(|ctx, t| {
            with(ctx, ROOT, |d, ctx| {
                d.remove(ctx, name.as_bytes(), now())?;
                d.drop_subfolder()
            })?;
            discard(ctx, t, n, true)
        })
    })
}

fn rename(from: &'static str, to: &'static str) -> Step {
    Box::new(move |s: &mut Session| {
        let n = inode_of(s, ROOT, from)?;
        s.run(|ctx, _| {
            let entry = Target {
                inode: n,
                file_type: 1,
            };
            with(ctx, ROOT, |d, ctx| {
                d.insert(ctx, to.as_bytes(), entry, now())
            })?;
            with(ctx, ROOT, |d, ctx| d.remove(ctx, from.as_bytes(), now())).map(|_| ())
        })
    })
}

fn move_into(name: &'static str, folder: &'static str) -> Step {
    Box::new(move |s: &mut Session| {
        let n = inode_of(s, ROOT, name)?;
        let dest = inode_of(s, ROOT, folder)?;
        s.run(|ctx, _| {
            let entry = Target {
                inode: n,
                file_type: 1,
            };
            with(ctx, dest, |d, ctx| {
                d.insert(ctx, name.as_bytes(), entry, now())
            })?;
            with(ctx, ROOT, |d, ctx| d.remove(ctx, name.as_bytes(), now())).map(|_| ())
        })
    })
}

/// The operations of `ops.rs` as steps: each is one journal transaction.
fn o_dir(name: &'static str) -> Step {
    Box::new(move |s: &mut Session| {
        let meta = ops::Meta {
            mode: 0o755,
            uid: 7,
            gid: 8,
        };
        ops::make_dir(
            s,
            ROOT,
            name.as_bytes(),
            &ops::Dates::default(),
            meta,
            now(),
        )
        .map(|_| ())
    })
}

fn o_empty_file(name: &'static str) -> Step {
    Box::new(move |s: &mut Session| {
        let meta = ops::Meta {
            mode: 0o640,
            uid: 7,
            gid: 8,
        };
        ops::make_file(
            s,
            ROOT,
            name.as_bytes(),
            0,
            &mut std::io::empty(),
            &ops::Dates::default(),
            meta,
            &mut |_| std::ops::ControlFlow::Continue(()),
            now(),
        )
        .map(|_| ())
    })
}

fn o_rename(from: &'static str, to: &'static str) -> Step {
    Box::new(move |s: &mut Session| {
        ops::rename(s, ROOT, from.as_bytes(), ROOT, to.as_bytes(), now())
    })
}

/// Moves `name` into the folder `into` (of the root), under `name`.
fn o_move(name: &'static str, into: &'static str) -> Step {
    Box::new(move |s: &mut Session| {
        let dest = inode_of(s, ROOT, into)?;
        ops::rename(s, ROOT, name.as_bytes(), dest, name.as_bytes(), now())
    })
}

/// A second name `to` in the root for `name`.
/// Sets the attribute `attr` of `name` to `len` bytes of a pattern.
fn o_setx(name: &'static str, attr: &'static str, len: usize) -> Step {
    Box::new(move |s: &mut Session| {
        let n = inode_of(s, ROOT, name)?;
        super::xattr::set(s, n, attr, &pattern(len, 5), now())
    })
}

/// Sets an access ACL (owner, a user, group, mask, other) on `name`.
fn o_acl(name: &'static str) -> Step {
    Box::new(move |s: &mut Session| {
        let n = inode_of(s, ROOT, name)?;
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
        super::xattr::set(s, n, "system.posix_acl_access", &v, now())
    })
}

fn o_rmx(name: &'static str, attr: &'static str) -> Step {
    Box::new(move |s: &mut Session| {
        let n = inode_of(s, ROOT, name)?;
        super::xattr::remove(s, n, attr, now())
    })
}

/// Makes `sharer` name the attribute block of `owner`, as the kernel does for
/// equal contents: the owner count goes to two.
fn o_share(owner: &'static str, sharer: &'static str) -> Step {
    Box::new(move |s: &mut Session| {
        let a = inode_of(s, ROOT, owner)?;
        let b = inode_of(s, ROOT, sharer)?;
        s.run(|ctx, _| {
            let at = WInode::load(ctx.vol, ctx.txn, a)?.acl_block();
            let mut raw = ctx.txn.read(ctx.vol, at)?.to_vec();
            raw[4..8].copy_from_slice(&2u32.to_le_bytes());
            if ctx.vol.sb.metadata_csum() {
                let sum = super::xattr::sum_for_test(ctx.vol.sb.csum_seed, at, &raw);
                raw[16..20].copy_from_slice(&sum.to_le_bytes());
            }
            ctx.txn.put(ctx.vol, at, raw)?;
            let mut ino = WInode::load(ctx.vol, ctx.txn, b)?;
            ino.set_acl_block(at)?;
            let more = ino.sectors().saturating_add(super::xattr::unit(ctx));
            ino.set_sectors(ctx.vol, more)?;
            ino.store(ctx.vol, ctx.txn)
        })
    })
}

fn o_link(name: &'static str, to: &'static str) -> Step {
    Box::new(move |s: &mut Session| {
        let n = inode_of(s, ROOT, name)?;
        ops::link(s, n, ROOT, to.as_bytes(), now())
    })
}

/// A symbolic link `name` in the root whose target is `len` bytes long.
fn o_symlink(name: &'static str, len: usize) -> Step {
    Box::new(move |s: &mut Session| {
        let meta = ops::Meta {
            mode: 0o777,
            uid: 7,
            gid: 8,
        };
        let target: Vec<u8> = (0..len).map(|k| b'a' + (k % 26) as u8).collect();
        ops::make_symlink(
            s,
            ROOT,
            name.as_bytes(),
            &target,
            &ops::Dates::default(),
            meta,
            now(),
        )
        .map(|_| ())
    })
}

/// Removes `name` with the journal cut down to `room` blocks, so that a file
/// that does not fit goes through the orphan list.
fn o_remove_small(name: &'static str, room: u64) -> Step {
    Box::new(move |s: &mut Session| {
        // A step that frees blocks also changes one leaf per quota file: the
        // smallest step needs that much more room (a real journal, 1024
        // blocks at least, always has it).
        let quotas = super::quota::tracked(&s.vol.sb)?
            .iter()
            .filter(|&&n| n != 0)
            .count() as u64;
        s.limit_journal_for_test(room + quotas);
        ops::unlink(s, ROOT, name.as_bytes(), now())
    })
}

fn o_remove(name: &'static str) -> Step {
    Box::new(move |s: &mut Session| ops::unlink(s, ROOT, name.as_bytes(), now()))
}

fn o_replace(name: &'static str, len: usize, seed: u8) -> Step {
    Box::new(move |s: &mut Session| {
        let n = inode_of(s, ROOT, name)?;
        let data = pattern(len, seed);
        ops::replace_data(
            s,
            n,
            len as u64,
            &mut std::io::Cursor::new(data),
            &ops::Dates::default(),
            &mut |_| std::ops::ControlFlow::Continue(()),
            now(),
        )
    })
}

fn o_change(name: &'static str, what: ops::Change) -> Step {
    Box::new(move |s: &mut Session| {
        let n = inode_of(s, ROOT, name)?;
        ops::change(s, n, &what, now())
    })
}

/// A folder that fills a few blocks: it turns into a hashed one.
fn many_files(count: usize) -> Step {
    Box::new(move |s: &mut Session| {
        s.run(|ctx, _| {
            let dir = with(ctx, ROOT, |d, ctx| {
                d.make_folder(ctx, b"bulk", &new_folder(9), now())
            })?;
            for i in 0..count {
                let name = format!("a-fairly-long-file-name-{i:05}");
                with(ctx, dir, |d, ctx| add_file(ctx, d, name.as_bytes()))?;
            }
            Ok(())
        })
    })
}

/// What a file may hold after a cut: the file's bytes and its new size give its possible content.
type Partial = fn(&[u8], usize) -> Vec<u8>;

struct Op {
    name: &'static str,
    setup: Vec<Step>,
    steps: Vec<Step>,
    /// Rows a file may show after a cut that the steps never commit: data is
    /// written over old data in place before the metadata commits (as the
    /// kernel does in ordered mode), so the old size can hold new bytes.
    partial: Vec<(&'static str, Partial)>,
}

fn operations() -> Vec<Op> {
    let op = |name, setup, steps| Op {
        name,
        setup,
        steps,
        partial: Vec::new(),
    };
    let mut all = vec![
        op("create 0 B", vec![], vec![create_file(ROOT, "f")]),
        op(
            "create 1 B",
            vec![],
            vec![create_file(ROOT, "f"), fill_file("f", 1, 2)],
        ),
        op(
            "create one block",
            vec![],
            vec![create_file(ROOT, "f"), fill_file("f", 1024, 3)],
        ),
        op(
            "create 3 blocks and a byte",
            vec![],
            vec![create_file(ROOT, "f"), fill_file("f", 3073, 4)],
        ),
        op(
            "create 200 KiB",
            vec![],
            vec![create_file(ROOT, "f"), fill_file("f", 200 << 10, 5)],
        ),
        op("create folder", vec![], vec![make_folder(ROOT, "d")]),
        op(
            "overwrite and grow",
            vec![make_file(ROOT, "f", 1000, 6)],
            vec![overwrite("f", 5000, 7)],
        ),
        op(
            "shrink",
            vec![make_file(ROOT, "f", 5000, 8)],
            vec![shrink("f", 100)],
        ),
        op(
            "remove file",
            vec![make_file(ROOT, "f", 3000, 9)],
            vec![remove_file("f")],
        ),
        op(
            "remove folder",
            vec![make_folder(ROOT, "d")],
            vec![remove_folder("d")],
        ),
        op(
            "rename in place",
            vec![make_file(ROOT, "old", 700, 10)],
            vec![rename("old", "new-name-that-is-longer")],
        ),
        op(
            "move across folders",
            vec![make_folder(ROOT, "d"), make_file(ROOT, "f", 900, 11)],
            vec![move_into("f", "d")],
        ),
        op("ops: create folder", vec![], vec![o_dir("d")]),
        op("ops: create empty file", vec![], vec![o_empty_file("f")]),
        op(
            "ops: rename in place",
            vec![make_file(ROOT, "old", 700, 20)],
            vec![o_rename("old", "a-new-name-that-is-quite-a-bit-longer")],
        ),
        op(
            "ops: move a file across folders",
            vec![make_folder(ROOT, "d"), make_file(ROOT, "f", 900, 21)],
            vec![o_move("f", "d")],
        ),
        op(
            "ops: move a folder across folders",
            vec![make_folder(ROOT, "d"), make_folder(ROOT, "e")],
            vec![o_move("e", "d")],
        ),
        op(
            "ops: remove a file",
            vec![make_file(ROOT, "f", 5000, 22)],
            vec![o_remove("f")],
        ),
        op(
            "ops: remove an empty folder",
            vec![make_folder(ROOT, "d")],
            vec![o_remove("d")],
        ),
        op(
            "ops: replace data and grow",
            vec![make_file(ROOT, "f", 1000, 23)],
            vec![o_replace("f", 6000, 24)],
        ),
        op(
            "ops: mode, owner and dates",
            vec![make_file(ROOT, "f", 100, 25)],
            vec![
                o_change("f", ops::Change::Mode(0o600)),
                o_change("f", ops::Change::Owner(1000, 1000)),
            ],
        ),
        op(
            // Ids no quota file holds: new tree nodes, a leaf, the file grows.
            "ops: owner to new ids",
            vec![make_file(ROOT, "f", 7000, 26)],
            vec![o_change("f", ops::Change::Owner(0x0201_0203, 0x0304_0506))],
        ),
        op(
            "ops: hard link",
            vec![make_file(ROOT, "f", 900, 30)],
            vec![o_link("f", "second-name")],
        ),
        op(
            "ops: remove one of two names",
            vec![make_file(ROOT, "f", 900, 31), o_link("f", "second")],
            vec![o_remove("f")],
        ),
        op(
            "ops: remove the last of two names",
            vec![make_file(ROOT, "f", 4000, 32), o_link("f", "second")],
            vec![o_remove("f"), o_remove("second")],
        ),
        op("ops: fast symlink", vec![], vec![o_symlink("l", 20)]),
        op("ops: slow symlink", vec![], vec![o_symlink("l", 300)]),
        op(
            "ops: remove a slow symlink",
            vec![o_symlink("l", 300)],
            vec![o_remove("l")],
        ),
        op(
            "ops: remove a big file through the list",
            vec![make_file(ROOT, "f", 300 << 10, 33)],
            vec![o_remove_small("f", 7)],
        ),
        op(
            "ops: a short attribute",
            vec![make_file(ROOT, "f", 100, 40)],
            vec![o_setx("f", "user.short", 20)],
        ),
        op(
            "ops: a long attribute takes a block",
            vec![make_file(ROOT, "f", 100, 41)],
            vec![o_setx("f", "user.long", 700)],
        ),
        op(
            "ops: an access ACL",
            vec![make_file(ROOT, "f", 100, 42)],
            vec![o_acl("f")],
        ),
        op(
            "ops: a block's attribute grows and another is added",
            vec![
                make_file(ROOT, "f", 100, 43),
                o_setx("f", "user.long", 300),
                o_setx("f", "user.other", 200),
            ],
            vec![
                o_setx("f", "user.long", 500),
                o_setx("f", "user.third", 100),
            ],
        ),
        op(
            "ops: the last attribute of a block goes",
            vec![make_file(ROOT, "f", 100, 44), o_setx("f", "user.long", 700)],
            vec![o_rmx("f", "user.long")],
        ),
        op(
            "ops: a shared block is copied",
            vec![
                make_file(ROOT, "xa", 100, 45),
                make_file(ROOT, "xb", 100, 46),
                o_setx("xa", "user.long", 600),
                o_share("xa", "xb"),
            ],
            vec![o_setx("xb", "user.other", 30)],
        ),
        op(
            "ops: a sharer loses its only attribute",
            vec![
                make_file(ROOT, "xa", 100, 47),
                make_file(ROOT, "xb", 100, 48),
                o_setx("xa", "user.long", 600),
                o_share("xa", "xb"),
            ],
            vec![o_rmx("xb", "user.long")],
        ),
        op(
            "a folder that grows an index",
            vec![],
            vec![many_files(180)],
        ),
    ];
    for o in &mut all {
        if o.name == "overwrite and grow" {
            // The new bytes are over the old ones before the size changes.
            o.partial = vec![("f", |old, _| pattern(5000, 7)[..old.len()].to_vec())];
        } else if o.name == "ops: replace data and grow" {
            o.partial = vec![("f", |old, _| pattern(6000, 24)[..old.len()].to_vec())];
        } else if o.name == "shrink" {
            // The rest of the last block is zeroed before the size changes.
            o.partial = vec![("f", |old, bs| {
                let mut torn = old.to_vec();
                if let Some(rest) = torn.get_mut(100..bs.min(old.len())) {
                    rest.fill(0);
                }
                torn
            })];
        }
    }
    // `ATLAS_EXT_CUT_ONLY=<text>` keeps the operations whose name has that text (a quick run of new kinds).
    if let Ok(only) = std::env::var("ATLAS_EXT_CUT_ONLY") {
        all.retain(|o| only.split(',').any(|p| o.name.contains(p)));
    }
    all
}

/// The bytes of the file `name` in the root.
fn file_bytes(image: &[u8], name: &str) -> Vec<u8> {
    let fs = crate::mount(Arc::new(MemSource::new(image.to_vec()))).expect("mount");
    let node = fs.lookup(fs.root(), name).expect("lookup").expect("file");
    let source = fs.open(node, Stream::Data).expect("open");
    let mut data = vec![0u8; usize::try_from(source.len()).unwrap()];
    source.read_at(0, &mut data).expect("read");
    data
}

fn run_steps(target: &Arc<MemTarget>, steps: &[Step]) {
    let mut s = open(target);
    for step in steps {
        step(&mut s).expect("step");
    }
    s.close().expect("close");
}

/// The trees an operation may be found in after a cut: the volume as the
/// operation found it, and after each of its steps.
fn allowed(image: &[u8], op: &Op) -> Vec<Tree> {
    let target = mem(image.to_vec());
    let mut out = vec![tree(&target.snapshot()).expect("before")];
    for step in &op.steps {
        run_steps(&target, std::slice::from_ref(step));
        out.push(tree(&target.snapshot()).expect("after step"));
    }
    let bs = usize::try_from(
        crate::superblock(&MemSource::new(image.to_vec()))
            .expect("sb")
            .block_size,
    )
    .unwrap();
    for (name, torn) in &op.partial {
        let old = file_bytes(image, name);
        let new = torn(&old, bs);
        // A write that was cut or torn at a sector got only its first sectors there.
        let ends = (0..=new.len()).step_by(512).chain([new.len()]);
        for k in ends {
            let mut mixed = new[..k].to_vec();
            mixed.extend_from_slice(&old[k..]);
            let mut state = out[0].clone();
            state.insert(
                format!("/{name}"),
                format!("f {} {:016x}", mixed.len(), fnv(&mixed)),
            );
            if !out.contains(&state) {
                out.push(state);
            }
        }
    }
    out
}

fn prepared(base: &[u8], op: &Op) -> Vec<u8> {
    let target = mem(base.to_vec());
    run_steps(&target, &op.setup);
    target.snapshot()
}

/// What must hold of an image a cut left: it reads, the journal's in-memory
/// replay shows one of the allowed trees, and opening it for writing (which
/// applies the journal) shows the same tree and an allocation that agrees
/// with itself; a second open changes nothing.
fn judge(allowed: &[Tree], image: &[u8]) -> std::result::Result<(), String> {
    let seen = tree(image).map_err(|e| format!("reading the cut image: {e}"))?;
    if !allowed.contains(&seen) {
        return Err(format!(
            "a tree that is none of the {} allowed",
            allowed.len()
        ));
    }
    let target = mem(image.to_vec());
    let s = Session::open(dynamic(&target)).map_err(|e| format!("opening for writing: {e}"))?;
    let found = s
        .alloc
        .check_allocation(&s.vol)
        .map_err(|e| e.to_string())?;
    if !found.is_empty() {
        return Err(format!("allocation: {found:?}"));
    }
    s.close().map_err(|e| e.to_string())?;
    let after = tree(&target.snapshot()).map_err(|e| format!("after recovery: {e}"))?;
    if after != seen {
        return Err("recovery changed what the journal's replay showed".into());
    }
    let again = mem(target.snapshot());
    let s = Session::open(dynamic(&again)).map_err(|e| format!("second open: {e}"))?;
    s.close().map_err(|e| e.to_string())?;
    if again.snapshot() != target.snapshot() {
        return Err("a second open changed the volume".into());
    }
    Ok(())
}

#[test]
fn recovery_applies_what_the_readers_replay_shows() {
    for name in PENDING {
        let raw = fixture(name);
        let shown = tree(&raw).expect("replayed view");
        let target = mem(raw.clone());
        recover_only(&target).expect("recover");
        let after = target.snapshot();
        assert_ne!(after, raw, "{name}: recovery wrote nothing");
        // For the kernel to replay the same log and compare (kern-recover.sh).
        keep(&format!("pending-{name}"), 0, &raw);
        keep(&format!("recovered-{name}"), 0, &after);
        assert_eq!(tree(&after).expect("after"), shown, "{name}");
        let sb = crate::superblock(&MemSource::new(after.clone())).expect("sb");
        assert!(!sb.has_incompat(crate::sb::incompat::RECOVER), "{name}");
        // The journal is empty now and so a plain read has nothing to replay.
        let fs = crate::mount(Arc::new(MemSource::new(after))).expect("mount");
        assert_eq!(fs.replayed_blocks(), 0, "{name}");
        let again = mem(target.snapshot());
        recover_only(&again).expect("second");
        assert_eq!(again.snapshot(), target.snapshot(), "{name}: idempotent");
    }
}

#[test]
fn recovery_survives_a_cut_anywhere() {
    for name in PENDING {
        let raw = fixture(name);
        let shown = tree(&raw).expect("replayed view");
        let positions = superblock_writes(&raw, &mut |d| Session::recover(&d));
        for mode in MODES {
            let report = run_crash_cuts(
                mode,
                &mut || raw.clone(),
                &mut |device: Arc<dyn BlockTarget>| Session::recover(&device),
                &mut |after, image| {
                    keep(&format!("recover-{name}-{mode:?}"), after, image);
                    let result = (|| -> std::result::Result<(), String> {
                        if tree(image)? != shown {
                            return Err("the replayed view changed".into());
                        }
                        let target = mem(image.to_vec());
                        recover_only(&target).map_err(|e| e.to_string())?;
                        if tree(&target.snapshot())? != shown {
                            return Err("recovery changed the tree".into());
                        }
                        let again = mem(target.snapshot());
                        recover_only(&again).map_err(|e| e.to_string())?;
                        if again.snapshot() != target.snapshot() {
                            return Err("a second recovery changed the volume".into());
                        }
                        Ok(())
                    })();
                    match result {
                        Err(e) if excused(mode, after, &positions, &e) => Ok(()),
                        other => other,
                    }
                },
            )
            .expect("uncut run");
            assert!(report.is_clean(), "{name} {mode:?}: {report}");
        }
    }
}

#[test]
fn every_operation_survives_a_cut_anywhere() {
    for name in JOURNALED {
        let base = cleaned(name);
        for op in operations() {
            let image = prepared(&base, &op);
            let ok = allowed(&image, &op);
            let run = |device: Arc<dyn BlockTarget>| -> Result<()> {
                let mut s = Session::open(device)?;
                for step in &op.steps {
                    step(&mut s)?;
                }
                s.close()
            };
            let positions = superblock_writes(&image, &mut |d| run(d));
            for mode in MODES {
                let report = run_crash_cuts(
                    mode,
                    &mut || image.clone(),
                    &mut |device: Arc<dyn BlockTarget>| run(device),
                    &mut |after, cut| {
                        keep(&format!("{name}-{}-{mode:?}", op.name), after, cut);
                        match judge(&ok, cut) {
                            Err(e) if excused(mode, after, &positions, &e) => Ok(()),
                            other => other,
                        }
                    },
                )
                .expect("uncut run");
                assert!(
                    report.is_clean(),
                    "{name} / {} / {mode:?}: {report}",
                    op.name
                );
            }
        }
    }
}

#[test]
fn an_uncut_operation_ends_clean_and_empty() {
    for name in JOURNALED {
        let base = cleaned(name);
        for op in operations() {
            let target = mem(prepared(&base, &op));
            run_steps(&target, &op.steps);
            keep(&format!("final-{name}-{}", op.name), 0, &target.snapshot());
            let sb = crate::superblock(&MemSource::new(target.snapshot())).expect("sb");
            assert!(
                !sb.has_incompat(crate::sb::incompat::RECOVER),
                "{name} {}",
                op.name
            );
            let found = problems(&target);
            assert!(found.is_empty(), "{name} / {}: {found:?}", op.name);
            let (vol, _) = super::open_charged(dynamic(&target)).expect("open");
            Journal::open(&vol, false).expect("journal empty");
            assert!(!tree(&target.snapshot()).expect("tree").is_empty());
        }
    }
}

// ---- the order of a commit ----

#[derive(Debug, Clone, PartialEq, Eq)]
enum Event {
    Write { at: u64, data: Vec<u8> },
    Flush,
}

/// A target that remembers the order of what is done to it.
struct Recorder {
    inner: Arc<MemTarget>,
    events: Mutex<Vec<Event>>,
}

impl BlockSource for Recorder {
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn sector_size(&self) -> u32 {
        self.inner.sector_size()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.inner.read_at(offset, buf)
    }
}

impl BlockTarget for Recorder {
    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Event::Write {
                at: offset,
                data: buf.to_vec(),
            });
        self.inner.write_at(offset, buf)
    }
    fn flush(&self) -> Result<()> {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Event::Flush);
        self.inner.flush()
    }
}

const MAGIC: [u8; 4] = [0xC0, 0x3B, 0x39, 0x98];

#[test]
fn a_commit_flushes_between_the_log_the_commit_block_and_the_checkpoint() {
    for name in JOURNALED {
        let base = cleaned(name);
        let inner = mem(base);
        let recorder = Arc::new(Recorder {
            inner: Arc::clone(&inner),
            events: Mutex::new(Vec::new()),
        });
        let mut s = Session::open(Arc::clone(&recorder) as Arc<dyn BlockTarget>).unwrap();
        let bs = s.vol.block_len();
        s.run(|ctx, _| with(ctx, ROOT, |d, ctx| add_file(ctx, d, b"f")))
            .unwrap();
        s.close().unwrap();
        let journal = journal_of(&inner.snapshot());
        let events = recorder.events.lock().unwrap().clone();
        let in_log = |at: u64, len: usize| {
            let first = at / bs;
            let last = (at + len as u64 - 1) / bs;
            (first..=last).all(|b| journal.holds(b))
        };
        let writes: Vec<(usize, u64, usize, &[u8])> = events
            .iter()
            .enumerate()
            .filter_map(|(i, e)| match e {
                Event::Write { at, data } => Some((i, *at, data.len(), data.as_slice())),
                Event::Flush => None,
            })
            .collect();
        // The commit block: a journal block of type 2.
        let commits: Vec<usize> = writes
            .iter()
            .filter(|(_, at, len, d)| {
                in_log(*at, *len)
                    && d.get(..4) == Some(&MAGIC[..])
                    && d.get(4..8) == Some(&[0, 0, 0, 2])
            })
            .map(|w| w.0)
            .collect();
        assert_eq!(commits.len(), 1, "{name}: one commit block");
        let commit = commits[0];
        let flush_between = |from: usize, to: usize| events[from..to].contains(&Event::Flush);
        // Log writes (descriptors, copies, the superblock that starts the
        // log) all come before the commit block, with a flush after them.
        let log_before: Vec<usize> = writes
            .iter()
            .filter(|(i, at, len, _)| *i < commit && in_log(*at, *len))
            .map(|w| w.0)
            .collect();
        assert!(!log_before.is_empty(), "{name}");
        let last_log = *log_before.last().unwrap();
        assert!(
            flush_between(last_log, commit),
            "{name}: flush before the commit block"
        );
        // Home writes come after the commit block, with a flush before them.
        let home_after: Vec<usize> = writes
            .iter()
            .filter(|(i, at, len, _)| *i > commit && !in_log(*at, *len))
            .map(|w| w.0)
            .collect();
        // The closing write of the flag is the last of these.
        assert!(home_after.len() >= 2, "{name}");
        assert!(
            flush_between(commit, home_after[0]),
            "{name}: flush after the commit block"
        );
        // The journal is emptied only after the checkpoint is flushed.
        let reset = writes
            .iter()
            .filter(|(i, at, len, _)| *i > commit && in_log(*at, *len))
            .map(|w| w.0)
            .next_back()
            .unwrap();
        let last_checkpoint = *home_after.iter().rfind(|&&i| i < reset).unwrap();
        assert!(
            flush_between(last_checkpoint, reset),
            "{name}: flush before emptying"
        );
        // The flag is set before anything of the log is written and cleared
        // after the journal is emptied, each followed by a flush.
        let sb_writes: Vec<usize> = writes
            .iter()
            .filter(|(_, at, len, _)| *at == 1024 && *len == 1024)
            .map(|w| w.0)
            .collect();
        assert!(sb_writes.len() >= 2, "{name}");
        assert!(sb_writes[0] < log_before[0] && flush_between(sb_writes[0], log_before[0]));
        let closing = *sb_writes.last().unwrap();
        assert!(closing > reset && flush_between(reset, closing));
        assert!(events[closing..].contains(&Event::Flush));
    }
}

// ---- escapes, limits ----

#[test]
fn a_block_that_starts_like_the_journal_is_escaped_and_comes_back() {
    for name in JOURNALED {
        let base = cleaned(name);
        let bs = u64::from(
            crate::superblock(&MemSource::new(base.clone()))
                .unwrap()
                .block_size,
        );
        let mut data = vec![0u8; usize::try_from(bs).unwrap()];
        data[..4].copy_from_slice(&MAGIC);
        let tail = pattern(data.len() - 4, 1);
        data[4..].copy_from_slice(&tail);
        // The block the allocator would hand to a structure first.
        let put = |s: &mut Session, data: Vec<u8>| -> Result<u64> {
            let mut got = 0;
            s.run(|ctx, _| {
                let runs = ctx.alloc.alloc_blocks(
                    ctx.vol,
                    ctx.txn,
                    0,
                    1,
                    super::alloc::Purpose::Metadata,
                )?;
                got = runs[0].start;
                ctx.txn.put(ctx.vol, got, data)
            })?;
            Ok(got)
        };
        let probe = mem(base.clone());
        let mut s = open(&probe);
        let block = put(&mut s, data.clone()).unwrap();
        s.close().unwrap();
        let read = |image: &[u8], b: u64| {
            image[usize::try_from(b * bs).unwrap()..usize::try_from((b + 1) * bs).unwrap()].to_vec()
        };
        assert_eq!(read(&probe.snapshot(), block), data, "{name}: written home");
        // A cut anywhere: replay (ours, in memory, and the session's
        // recovery) gives the block back with its magic, or leaves it alone.
        let cuts = run_crash_cuts(
            CutMode::Fail,
            &mut || base.clone(),
            &mut |device: Arc<dyn BlockTarget>| {
                let mut s = Session::open(device)?;
                put(&mut s, data.clone())?;
                s.close()
            },
            &mut |after, image| {
                let target = mem(image.to_vec());
                let src: Arc<dyn BlockSource> = Arc::new(MemSource::new(image.to_vec()));
                let sb = crate::superblock(&*src).map_err(|e| e.to_string())?;
                let vol = Volume::new(src, sb);
                let replayed = match crate::journal::replay(&vol).map_err(|e| e.to_string())? {
                    Some(o) => {
                        let mut buf = vec![0u8; usize::try_from(bs).unwrap()];
                        o.read_at(block * bs, &mut buf).map_err(|e| e.to_string())?;
                        buf
                    }
                    None => read(image, block),
                };
                recover_only(&target).map_err(|e| e.to_string())?;
                let recovered = read(&target.snapshot(), block);
                if replayed != recovered {
                    return Err(format!("after {after}: replay and recovery differ"));
                }
                if recovered != data && recovered != read(&base, block) {
                    return Err("a block that is neither old nor new".into());
                }
                Ok(())
            },
        )
        .expect("uncut run");
        assert!(cuts.is_clean(), "{name}: {cuts}");
    }
}

#[test]
fn too_large_a_transaction_is_refused_before_anything_is_written() {
    let base = cleaned("j3");
    let target = mem(base.clone());
    let mut s = open(&target);
    s.limit_journal_for_test(12);
    let err = many_files(60)(&mut s).expect_err("too big");
    assert!(is_too_big(&err), "{err}");
    s.close().unwrap();
    assert_eq!(target.snapshot(), base, "nothing was written");
}

#[test]
fn a_long_write_is_split_into_transactions_that_fit() {
    let base = cleaned("j3");
    let target = mem(base);
    let mut s = open(&target);
    make_file(ROOT, "f", 0, 1)(&mut s).unwrap();
    let sequence = |t: &Arc<MemTarget>| journal_of(&t.snapshot()).sequence();
    let before = sequence(&target);
    // A journal that takes only a few blocks per commit.
    s.limit_journal_for_test(10);
    let n = inode_of(&mut s, ROOT, "f").unwrap();
    let data = pattern(600 << 10, 3);
    s.write_stream(
        n,
        0,
        data.len() as u64,
        &mut |at, buf| {
            let at = usize::try_from(at).unwrap();
            buf.copy_from_slice(&data[at..at + buf.len()]);
            Ok(())
        },
        now(),
    )
    .unwrap();
    s.close().unwrap();
    let rows = tree(&target.snapshot()).unwrap();
    assert_eq!(rows["/f"], format!("f {} {:016x}", data.len(), fnv(&data)));
    assert!(problems(&target).is_empty());
    // One transaction would not have done: the journal's counter says so.
    assert!(sequence(&target).wrapping_sub(before) >= 2);
}

#[test]
fn a_session_that_failed_leaves_the_flag_for_the_next_open() {
    let base = cleaned("v2");
    let inner = mem(base);
    let device = Arc::new(atlas_fs_core::testkit::CutDevice::new(
        dynamic(&inner),
        3,
        CutMode::Fail,
    ));
    let mut s = Session::open(device).unwrap();
    assert!(make_file(ROOT, "f", 100, 1)(&mut s).is_err());
    // Writing on after a failure is refused, and so is closing it clean.
    assert!(make_file(ROOT, "g", 100, 1)(&mut s).is_err());
    s.close().unwrap();
    let sb = crate::superblock(&MemSource::new(inner.snapshot())).unwrap();
    assert!(sb.has_incompat(crate::sb::incompat::RECOVER));
    // The next open recovers and the volume is whole.
    open(&inner).close().unwrap();
    assert!(problems(&inner).is_empty());
}

// ---- volumes with no journal ----

const PLAIN: [&str; 4] = ["p2", "p4", "p8", "q1"];

fn state_of(image: &[u8]) -> u16 {
    maybe_state(image).expect("sb")
}

fn maybe_state(image: &[u8]) -> Option<u16> {
    crate::superblock(&MemSource::new(image.to_vec()))
        .ok()
        .map(|sb| sb.state)
}

#[test]
fn a_volume_without_a_journal_is_flagged_while_it_is_written() {
    for name in PLAIN {
        for op in operations() {
            let target = mem(prepared(&fixture(name), &op));
            assert_eq!(state_of(&target.snapshot()) & 1, 1, "{name} starts clean");
            let mut s = open(&target);
            assert!(s.capacity().is_none());
            for step in &op.steps {
                step(&mut s).expect("step");
            }
            // Mid-session the flag is down; after the close it is up again.
            assert_eq!(state_of(&target.snapshot()) & 1, 0, "{name} {}", op.name);
            s.close().unwrap();
            assert_eq!(state_of(&target.snapshot()) & 1, 1, "{name} {}", op.name);
            let found = problems(&target);
            assert!(found.is_empty(), "{name} / {}: {found:?}", op.name);
            assert!(tree(&target.snapshot()).is_ok());
        }
    }
}

#[test]
fn a_cut_without_a_journal_leaves_a_volume_that_reads_and_is_refused_until_it_is_checked() {
    for name in PLAIN {
        for op in operations() {
            let image = prepared(&fixture(name), &op);
            // What the volume held before any operation: no operation of the
            // list touches these files.
            let before = tree(&fixture(name)).expect("fixture tree");
            for mode in MODES {
                let report = run_crash_cuts(
                    mode,
                    &mut || image.clone(),
                    &mut |device: Arc<dyn BlockTarget>| {
                        let mut s = Session::open(device)?;
                        for step in &op.steps {
                            step(&mut s)?;
                        }
                        s.close()
                    },
                    &mut |after, cut| {
                        keep(&format!("plain-{name}-{}-{mode:?}", op.name), after, cut);
                        // It still reads, whatever it now holds (the reader
                        // never panics: a half-made file is a smaller tree
                        // or an error, not a crash).
                        let _ = tree(cut);
                        // Nothing that was there before is lost or changed
                        // (a half-made folder may not read; the rest does):
                        // metadata blocks are written whole (a tear of one
                        // is a hardware fault no ordering covers).
                        if mode != CutMode::TearSector {
                            let rows = tree_lossy(cut);
                            for (path, row) in &before {
                                if rows.get(path) != Some(row) {
                                    return Err(format!("{path} was lost or changed"));
                                }
                            }
                        }
                        let target = mem(cut.to_vec());
                        // A torn superblock is refused whatever it says.
                        let Some(state) = maybe_state(cut) else {
                            return Session::open(dynamic(&target))
                                .map(|_| ())
                                .err()
                                .map(|_| ())
                                .ok_or_else(|| "a torn superblock was opened".to_owned());
                        };
                        let dirty = state & 1 == 0;
                        match Session::open(dynamic(&target)) {
                            Ok(_) if dirty => Err("a volume left dirty was opened".into()),
                            Err(_) if !dirty => Err("a clean volume was refused".into()),
                            _ => Ok(()),
                        }
                    },
                )
                .expect("uncut run");
                assert!(
                    report.is_clean(),
                    "{name} / {} / {mode:?}: {report}",
                    op.name
                );
            }
        }
    }
}

// ---- images for the outside checkers ----

/// With `ATLAS_EXT_CUT_DIR` set, keeps every distinct image a cut left (and
/// every finished one), zstd-packed, for `e2fsck` and the kernel to judge:
/// `tools` in `X:\disk-atlas-testing\y4-e\e4`.
fn keep(tag: &str, after: u64, image: &[u8]) {
    let Ok(dir) = std::env::var("ATLAS_EXT_CUT_DIR") else {
        return;
    };
    let slug: String = tag
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    let path =
        std::path::Path::new(&dir).join(format!("{slug}-{after}-{:016x}.img.zst", fnv(image)));
    if !path.exists() {
        let packed = zstd::encode_all(image, 3).expect("pack");
        std::fs::write(path, packed).expect("keep");
    }
}

// ---- hostile journals ----

fn put_be32(image: &mut [u8], at: usize, value: u32) {
    image[at..at + 4].copy_from_slice(&value.to_be_bytes());
}

fn block_len_of(image: &[u8]) -> usize {
    usize::try_from(
        crate::superblock(&MemSource::new(image.to_vec()))
            .expect("sb")
            .block_size,
    )
    .unwrap()
}

#[test]
fn a_damaged_journal_superblock_is_refused_and_nothing_is_written() {
    let base = cleaned("j1");
    let bs = block_len_of(&base);
    let jsb = usize::try_from(journal_of(&base).disk_block(0)).unwrap() * bs;
    assert_eq!(
        &base[jsb + 4..jsb + 8],
        &4u32.to_be_bytes(),
        "a v2 journal superblock"
    );
    let cases: [(usize, u32, &str); 14] = [
        (0x00, 0, "no magic"),
        (0x04, 1, "a descriptor block where the superblock is"),
        (0x04, 0x99, "an unknown block type"),
        (0x0C, 4096, "another block size"),
        (0x10, u32::MAX, "a length past the journal file"),
        (0x10, 0, "no length"),
        (0x14, 0, "the log starting at block 0"),
        (0x14, 0x10_0000, "the log starting past its end"),
        (0x20, 5, "an error recorded"),
        (0x24, 1, "the old commit checksum"),
        (0x28, 0x20, "fast commits"),
        (0x28, 0x100, "a feature nobody knows"),
        (0x40, 2, "a journal of several volumes"),
        (
            0x1C,
            5,
            "a log that holds changes without the volume's flag",
        ),
    ];
    for (at, value, what) in cases {
        let mut image = base.clone();
        put_be32(&mut image, jsb + at, value);
        let target = mem(image.clone());
        assert!(
            Session::open(dynamic(&target)).is_err(),
            "{what}: the volume was opened"
        );
        assert_eq!(target.snapshot(), image, "{what}: something was written");
    }
}

#[test]
fn a_journal_that_is_not_a_plain_file_is_refused() {
    // The journal inode names a block map with a hole, and an empty file.
    let base = cleaned("j1");
    let sb = crate::superblock(&MemSource::new(base.clone())).expect("sb");
    let bs = block_len_of(&base);
    let src: Arc<dyn BlockSource> = Arc::new(MemSource::new(base.clone()));
    let vol = Volume::new(src, sb.clone());
    let table = vol.group(0).expect("group 0").inode_table;
    let at = usize::try_from(table).unwrap() * bs
        + usize::try_from(sb.journal_inode - 1).unwrap() * usize::try_from(sb.inode_size).unwrap();
    assert!(at + 128 <= base.len(), "the inode's place on the volume");
    // i_size_lo (offset 4) zero: an empty journal; the first block pointer
    // (offset 40) zero in an ext3 block map: a hole at the start.
    for (field, what) in [(4usize, "no size"), (40usize, "a hole at the start")] {
        let mut image = base.clone();
        image[at + field..at + field + 4].copy_from_slice(&0u32.to_le_bytes());
        let target = mem(image.clone());
        // The inode checksum is not kept right: the volume may refuse it
        // sooner, which is as good.
        assert!(
            Session::open(dynamic(&target)).is_err(),
            "{what}: the volume was opened"
        );
        assert_eq!(target.snapshot(), image, "{what}: something was written");
    }
}

#[test]
fn a_log_that_names_blocks_it_must_not_is_refused_before_anything_is_written() {
    for name in ["dirty3"] {
        let raw = fixture(name);
        let bs = block_len_of(&raw);
        let journal = journal_of(&raw);
        let descriptor =
            usize::try_from(journal.disk_block(journal.first_log_block())).unwrap() * bs;
        assert_eq!(
            &raw[descriptor..descriptor + 4],
            &MAGIC,
            "{name}: a descriptor"
        );
        assert_eq!(&raw[descriptor + 4..descriptor + 8], &1u32.to_be_bytes());
        let own = u32::try_from(journal.disk_block(0)).unwrap();
        let blocks = u32::try_from(
            crate::superblock(&MemSource::new(raw.clone()))
                .unwrap()
                .blocks,
        )
        .unwrap();
        for (home, what) in [
            (u32::MAX, "a block far past the volume"),
            (blocks, "the first block past the volume"),
            (own, "the journal's own superblock"),
            (own + 1, "the journal's own log"),
        ] {
            let mut image = raw.clone();
            put_be32(&mut image, descriptor + 12, home);
            let target = mem(image.clone());
            assert!(recover_only(&target).is_err(), "{name}: {what}");
            assert_eq!(
                target.snapshot(),
                image,
                "{name}: {what}: something was written"
            );
            assert!(
                Session::open(dynamic(&target)).is_err(),
                "{name}: {what}: opened"
            );
        }
    }
}

#[test]
fn a_journal_is_never_taken_for_a_volume_it_does_not_belong_to() {
    // The superblock says "recover" and the volume has no journal.
    let base = cleaned("p4");
    let mut image = base.clone();
    let at = 1024 + 0x60;
    let now = u32::from_le_bytes(image[at..at + 4].try_into().unwrap()) | 0x4;
    image[at..at + 4].copy_from_slice(&now.to_le_bytes());
    let target = mem(image.clone());
    assert!(recover_only(&target).is_err());
    assert_eq!(target.snapshot(), image);
}

#[test]
fn a_folder_that_splits_its_blocks_fits_a_small_journal_one_file_at_a_time() {
    for name in ["j3", "j1"] {
        let base = cleaned(name);
        let target = mem(base);
        let mut s = open(&target);
        // Room for 24 blocks of the log in one transaction: the folder's
        // conversion to a hashed one and every leaf split must fit.
        s.limit_journal_for_test(24);
        let folder = {
            let mut made = 0;
            s.run(|ctx, _| {
                made = with(ctx, ROOT, |d, ctx| {
                    d.make_folder(ctx, b"grown", &new_folder(9), now())
                })?;
                Ok(())
            })
            .unwrap();
            made
        };
        let mut refused = 0;
        for i in 0..260 {
            let file = format!("a-fairly-long-file-name-{i:05}");
            let one = s.run(|ctx, _| {
                with(ctx, folder, |d, ctx| add_file(ctx, d, file.as_bytes())).map(|_| ())
            });
            match one {
                Ok(()) => {}
                Err(e) if is_too_big(&e) => refused += 1,
                Err(e) => panic!("{name}: {e}"),
            }
        }
        assert_eq!(
            refused, 0,
            "{name}: a split did not fit 24 blocks of the log"
        );
        s.close().unwrap();
        assert!(problems(&target).is_empty(), "{name}");
        let rows = tree(&target.snapshot()).unwrap();
        let listed = rows.keys().filter(|k| k.starts_with("/grown/")).count();
        assert_eq!(listed, 260, "{name}");
    }
}

/// What can be read of `image`, a half-made file or folder left out.
fn tree_lossy(image: &[u8]) -> Tree {
    let mut rows = Tree::new();
    if let Ok(fs) = crate::mount(Arc::new(MemSource::new(image.to_vec()))) {
        let _ = walk_with(&fs, fs.root(), "", &mut rows, true);
    }
    rows
}

#[test]
fn a_files_data_is_flushed_before_the_commit_block() {
    // Ordered mode: the bytes a transaction's metadata names are on the
    // medium before the commit block that makes the metadata count.
    for name in JOURNALED {
        let base = cleaned(name);
        let inner = mem(base);
        let recorder = Arc::new(Recorder {
            inner: Arc::clone(&inner),
            events: Mutex::new(Vec::new()),
        });
        let mut s = Session::open(Arc::clone(&recorder) as Arc<dyn BlockTarget>).unwrap();
        create_file(ROOT, "f")(&mut s).unwrap();
        let data = pattern(5000, 9);
        let n = inode_of(&mut s, ROOT, "f").unwrap();
        let mark = recorder.events.lock().unwrap().len();
        s.run(|ctx, target| {
            let mut file = File::open(ctx, WInode::load(ctx.vol, ctx.txn, n)?)?;
            file.write_at(ctx, target, 0, &data, now())?;
            file.finish(ctx).map(|_| ())
        })
        .unwrap();
        let events: Vec<Event> = recorder.events.lock().unwrap()[mark..].to_vec();
        s.close().unwrap();
        let journal = journal_of(&inner.snapshot());
        let bs = u64::try_from(block_len_of(&inner.snapshot())).unwrap();
        let in_log = |at: u64| journal.holds(at / bs);
        // The commit block: the write to a log block whose type is 2.
        let commit = events
            .iter()
            .position(|e| {
                matches!(e, Event::Write { at, data }
                    if in_log(*at) && data.get(..4) == Some(&MAGIC[..])
                        && data.get(4..8) == Some(&2u32.to_be_bytes()[..]))
            })
            .expect("a commit block");
        // The write that carries the file's bytes: before the log is begun
        // and not into it.
        let carried = events[..commit]
            .iter()
            .position(|e| {
                matches!(e, Event::Write { at, data: d }
                    if !in_log(*at) && d.len() >= 1024 && d.windows(64).any(|w| data.windows(64).next() == Some(w)))
            })
            .expect("the file's data is written before the commit block");
        assert!(
            events[carried..commit].contains(&Event::Flush),
            "{name}: no flush between the data and the commit block"
        );
    }
}

#[test]
fn the_big_remove_of_the_cut_tests_goes_through_the_orphan_list() {
    use std::sync::atomic::Ordering;
    for name in JOURNALED {
        let base = cleaned(name);
        let op = operations()
            .into_iter()
            .find(|o| o.name == "ops: remove a big file through the list")
            .expect("op");
        let image = prepared(&base, &op);
        let before = ops::LISTED_REMOVALS.load(Ordering::Relaxed);
        let target = mem(image);
        run_steps(&target, &op.steps);
        assert!(
            ops::LISTED_REMOVALS.load(Ordering::Relaxed) > before,
            "{name}: the removal fit one transaction after all"
        );
        assert!(problems(&target).is_empty(), "{name}");
        assert!(
            !tree(&target.snapshot()).unwrap().contains_key("/f"),
            "{name}"
        );
    }
}
