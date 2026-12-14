// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The volume check behind `FileSystemWrite::check`: the allocation
//! structures (`verify.rs`), every folder's shape, the names each inode has
//! against its link count, and that no two files own the same block. It never
//! writes: the transaction it runs in stays empty.

use std::collections::{BTreeMap, HashMap, HashSet};

use atlas_fs_core::error::Result;
use atlas_fs_core::fs::{CheckReport, ProblemKind};

use super::dir::{FT_DIR, Folder};
use super::file::File;
use super::inode::WInode;
use super::ops::ROOT;
use super::session::Session;
use crate::sb::incompat;

/// Inodes a check follows at most.
const MAX_INODES: u64 = 1 << 26;
/// Link counts a folder keeps before it says 1 for "too many to count".
const DIR_NLINK_OFF: u16 = 1;

pub(crate) fn check(s: &mut Session) -> Result<CheckReport> {
    let mut report = CheckReport::default();
    let alloc_problems = s.alloc.check_allocation(&s.vol)?;
    for p in alloc_problems {
        report.add(ProblemKind::Damage, p);
    }
    for p in s.run(|ctx, _| super::quota::verify(ctx))? {
        report.add(ProblemKind::Damage, p);
    }
    let found = s.run(|ctx, _| {
        // The root has no entry in any folder: it counts as named once, so that its link
        // count is judged like every other folder's.
        let mut names: HashMap<u32, u32> = HashMap::from([(ROOT, 1)]);
        let mut subfolders: HashMap<u32, u32> = HashMap::new();
        let mut seen: HashSet<u32> = HashSet::new();
        let mut todo = vec![ROOT];
        let mut owned: BTreeMap<u64, (u64, u32)> = BTreeMap::new();
        // How many inodes name each block of attributes.
        let mut attr_owners: BTreeMap<u64, u32> = BTreeMap::new();
        let mut problems: Vec<String> = Vec::new();
        let mut checked = 0u64;
        while let Some(number) = todo.pop() {
            if !seen.insert(number) {
                continue;
            }
            checked = checked.saturating_add(1);
            if checked > MAX_INODES {
                problems.push("more inodes than this check follows".into());
                break;
            }
            let mut dir = match Folder::open(ctx, number) {
                Ok(d) => d,
                Err(e) => {
                    problems.push(format!("folder {number}: {e}"));
                    continue;
                }
            };
            if let Err(e) = dir.check(ctx) {
                problems.push(format!("folder {number}: {e}"));
                continue;
            }
            if dir.inode().acl_block() != 0 {
                let n = attr_owners.entry(dir.inode().acl_block()).or_insert(0);
                *n = n.saturating_add(1);
            }
            let entries = match dir.entries(ctx) {
                Ok(e) => e,
                Err(e) => {
                    problems.push(format!("folder {number}: {e}"));
                    continue;
                }
            };
            for (name, t) in entries {
                let shown = String::from_utf8_lossy(&name).into_owned();
                if t.inode == 0 || t.inode > ctx.vol.sb.inodes {
                    problems.push(format!(
                        "folder {number}: \"{shown}\" names inode {}",
                        t.inode
                    ));
                    continue;
                }
                let n = names.entry(t.inode).or_insert(0);
                *n = n.saturating_add(1);
                let ino = match WInode::load(ctx.vol, ctx.txn, t.inode) {
                    Ok(i) => i,
                    Err(e) => {
                        problems.push(format!("\"{shown}\" (inode {}): {e}", t.inode));
                        continue;
                    }
                };
                let mode = ino.mode() & 0xF000;
                if ino.links() == 0 {
                    problems.push(format!("\"{shown}\" (inode {}) has no links", t.inode));
                }
                if mode == 0x4000 {
                    let c = subfolders.entry(number).or_insert(0);
                    *c = c.saturating_add(1);
                    todo.push(t.inode);
                } else if seen.insert(t.inode) {
                    checked = checked.saturating_add(1);
                    if ino.acl_block() != 0 {
                        let n = attr_owners.entry(ino.acl_block()).or_insert(0);
                        *n = n.saturating_add(1);
                    }
                    if mode == 0x8000
                        && let Ok(file) = File::open(ctx, ino)
                        && let Ok(runs) = file.runs(
                            ctx,
                            0,
                            file.size().div_ceil(ctx.vol.block_len()).saturating_add(1),
                        )
                    {
                        for r in runs {
                            let end = r.pblk.saturating_add(r.len);
                            // The nearest stretch that starts at or before this one's end.
                            if let Some((_, &(other_end, other))) = owned.range(..end).next_back()
                                && other_end > r.pblk
                                && other != t.inode
                            {
                                problems.push(format!(
                                    "inodes {other} and {} own the same block {}",
                                    t.inode, r.pblk
                                ));
                            }
                            owned.insert(r.pblk, (end, t.inode));
                        }
                    }
                }
            }
        }
        // Links against names.
        for (&number, &count) in &names {
            let Ok(ino) = WInode::load(ctx.vol, ctx.txn, number) else {
                continue;
            };
            let links = u32::from(ino.links());
            let folder = ino.mode() & 0xF000 == 0x4000;
            if folder {
                let want = subfolders
                    .get(&number)
                    .copied()
                    .unwrap_or(0)
                    .saturating_add(2);
                let counted = ino.links() == DIR_NLINK_OFF
                    && ctx.vol.sb.has_ro(crate::sb::ro_compat::DIR_NLINK);
                if !counted && links != want {
                    problems.push(format!("folder {number}: {links} links, {want} counted"));
                }
                if count != 1 {
                    problems.push(format!("folder {number} has {count} names"));
                }
            } else if links != count {
                problems.push(format!("inode {number}: {links} links, {count} names"));
            }
        }
        problems.extend(super::xattr::judge_blocks(ctx, &attr_owners));
        let _ = (FT_DIR, incompat::EXTENTS);
        Ok((problems, checked))
    })?;
    report.checked = found.1;
    for p in found.0 {
        report.add(ProblemKind::Damage, p);
    }
    Ok(report)
}
