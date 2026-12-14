// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Folders: the entry list of each block (linear and inline), checksum
//! tails, and the htree index for lookups.

use atlas_fs_core::error::Result;

use crate::Volume;
use crate::bytes::{bad_sum, invalid, le16, le32, limit, other, slice, to_usize, u8_at};
use crate::crc::crc32c;
use crate::hash;
use crate::inode::{Inode, flags};
use crate::sb::incompat;
use crate::xattr;
use atlas_casefold::fold;

/// The `file_type` of the fake entry that holds a leaf block's checksum.
const TAIL_TYPE: u8 = 0xDE;

/// One live entry.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Entry<'a> {
    pub inode: u32,
    pub name: &'a [u8],
    /// The type byte, 0 where the volume keeps none.
    pub file_type: u8,
}

/// The entry at `*at` of `area`, moving `*at` past it; unused entries are skipped.
pub(crate) fn next_entry<'a>(
    vol: &Volume,
    area: &'a [u8],
    at: &mut usize,
) -> Result<Option<Entry<'a>>> {
    while *at < area.len() {
        let inode = le32(area, *at)?;
        let mut rec = usize::from(le16(area, at.saturating_add(4))?);
        // 64 KiB blocks cannot say 65536 in 16 bits.
        if area.len() >= 65_536 && (rec == 0 || rec == 65_535) {
            rec = 65_536;
        }
        let (name_len, file_type) = if vol.sb.has_incompat(incompat::FILETYPE) {
            (
                usize::from(u8_at(area, at.saturating_add(6))?),
                u8_at(area, at.saturating_add(7))?,
            )
        } else {
            (usize::from(le16(area, at.saturating_add(6))?), 0)
        };
        let end = at.saturating_add(rec);
        if rec < 8 || rec % 4 != 0 || end > area.len() {
            return Err(invalid("directory rec_len", rec as u64));
        }
        let start = *at;
        *at = end;
        if inode == 0 || name_len == 0 {
            continue;
        }
        if name_len > 255 || name_len.saturating_add(8) > rec {
            return Err(invalid("directory name_len", name_len as u64));
        }
        if inode > vol.sb.inodes {
            return Err(invalid("directory entry inode", u64::from(inode)));
        }
        let name = slice(area, start.saturating_add(8), name_len)?;
        return Ok(Some(Entry {
            inode,
            name,
            file_type,
        }));
    }
    Ok(None)
}

/// An htree block that holds index entries rather than names.
fn is_index_block(vol: &Volume, dir: &Inode, number: u64, block: &[u8]) -> Result<bool> {
    if !dir.is(flags::INDEX) {
        return Ok(false);
    }
    let whole = usize::from(le16(block, 4)?);
    Ok(number == 0
        || (le32(block, 0)? == 0
            && u8_at(block, 6)? == 0
            && (whole == to_usize(u64::from(vol.sb.block_size))?
                || (block.len() >= 65_536 && (whole == 0 || whole == 65_535)))))
}

/// Checks the checksum of an htree index block whose limit and count are at `at`.
fn check_index(dir: &Inode, block: &[u8], at: usize) -> Result<()> {
    let max = usize::from(le16(block, at)?);
    let count = usize::from(le16(block, at.saturating_add(2))?);
    let tail = at.saturating_add(max.saturating_mul(8));
    if count > max {
        return Err(invalid("htree count", count as u64));
    }
    let used = at.saturating_add(count.saturating_mul(8));
    let c = crc32c(dir.seed, slice(block, 0, used)?);
    let c = crc32c(c, slice(block, tail, 4)?);
    let c = crc32c(c, &[0; 4]);
    if c != le32(block, tail.saturating_add(4))? {
        return Err(bad_sum("ext directory index", u64::from(dir.number)));
    }
    Ok(())
}

/// Reads block `number` of the folder and checks it. `None` for a hole.
pub(crate) fn block(
    vol: &Volume,
    dir: &Inode,
    number: u64,
) -> Result<Option<std::sync::Arc<[u8]>>> {
    let Some(disk) = crate::map::map(vol, dir, number)?.disk else {
        return Ok(None);
    };
    let data = vol.block(disk)?;
    if vol.sb.metadata_csum() {
        if is_index_block(vol, dir, number, &data)? {
            check_index(dir, &data, if number == 0 { 0x20 } else { 8 })?;
        } else {
            let at = data.len().saturating_sub(12);
            let tail = le32(&data, at)? == 0
                && le16(&data, at.saturating_add(4))? == 12
                && u8_at(&data, at.saturating_add(6))? == 0
                && u8_at(&data, at.saturating_add(7))? == TAIL_TYPE;
            if !tail || crc32c(dir.seed, slice(&data, 0, at)?) != le32(&data, at.saturating_add(8))?
            {
                return Err(bad_sum("ext directory block", u64::from(dir.number)));
            }
        }
    }
    Ok(Some(data))
}

/// Blocks the folder spans.
pub(crate) fn blocks(vol: &Volume, dir: &Inode) -> Result<u64> {
    let count = dir.size.div_ceil(u64::from(vol.sb.block_size));
    // A folder cannot be larger than the volume.
    if count > vol.sb.blocks {
        return Err(invalid("directory size", dir.size));
    }
    Ok(count)
}

/// The entry areas of a folder kept inside its inode, and the parent it records.
pub(crate) fn inline_areas(vol: &Volume, dir: &Inode) -> Result<(u32, Vec<Vec<u8>>)> {
    let parent = le32(&dir.block, 0)?;
    let mut areas = vec![slice(&dir.block, 4, 56)?.to_vec()];
    for attr in xattr::list(vol, dir)? {
        if attr.is_inline_data() {
            let rest = xattr::read(vol, &attr.value)?;
            if !rest.is_empty() {
                areas.push(rest);
            }
        }
    }
    Ok((parent, areas))
}

/// Calls `visit` for every entry but `.` and `..` until it returns true.
fn linear(vol: &Volume, dir: &Inode, mut visit: impl FnMut(Entry<'_>) -> bool) -> Result<()> {
    let mut walk = |area: &[u8]| -> Result<bool> {
        let mut at = 0;
        while let Some(e) = next_entry(vol, area, &mut at)? {
            if e.name != b"." && e.name != b".." && visit(e) {
                return Ok(true);
            }
        }
        Ok(false)
    };
    if dir.is(flags::INLINE_DATA) {
        for area in inline_areas(vol, dir)?.1 {
            if walk(&area)? {
                break;
            }
        }
        return Ok(());
    }
    for number in 0..blocks(vol, dir)? {
        if let Some(data) = block(vol, dir, number)?
            && walk(&data)?
        {
            break;
        }
    }
    Ok(())
}

/// How a name is looked for: byte for byte, or folded in a casefold folder.
struct Wanted<'a> {
    name: &'a [u8],
    folded: Option<Vec<u8>>,
}

impl Wanted<'_> {
    fn matches(&self, other: &[u8]) -> bool {
        other == self.name || self.folded.as_ref().is_some_and(|f| *f == fold(other))
    }
}

/// One index block on the way down: its `(hash, block)` pairs and the one taken.
struct Level {
    entries: Vec<(u32, u32)>,
    taken: usize,
}

fn index_entries(data: &[u8], at: usize) -> Result<Vec<(u32, u32)>> {
    let max = usize::from(le16(data, at)?);
    let count = usize::from(le16(data, at.saturating_add(2))?);
    if count == 0 || count > max || at.saturating_add(max.saturating_mul(8)) > data.len() {
        return Err(invalid("htree count", count as u64));
    }
    // The first slot holds the limit and count in place of its hash, which is 0.
    let mut out = vec![(0, le32(data, at.saturating_add(4))?)];
    for i in 1..count {
        let slot = at.saturating_add(i.saturating_mul(8));
        out.push((le32(data, slot)?, le32(data, slot.saturating_add(4))?));
    }
    Ok(out)
}

fn level(entries: Vec<(u32, u32)>, wanted: u32) -> Level {
    let taken = entries
        .partition_point(|&(h, _)| (h & !1) <= wanted)
        .saturating_sub(1);
    // Names with an equal hash may start in the block before a continuation.
    let mut taken = taken;
    while taken > 0 && entries.get(taken).is_some_and(|&(h, _)| h == (wanted | 1)) {
        taken = taken.saturating_sub(1);
    }
    Level { entries, taken }
}

fn required(vol: &Volume, dir: &Inode, number: u32) -> Result<std::sync::Arc<[u8]>> {
    block(vol, dir, u64::from(number))?.ok_or_else(|| other("hole in a folder index"))
}

/// Looks `wanted` up through the index. `Ok(None)` also when the folder's
/// hash is one this reader does not compute.
fn indexed(vol: &Volume, dir: &Inode, wanted: &Wanted<'_>) -> Result<Option<Option<u32>>> {
    let root = required(vol, dir, 0)?;
    let mut version = u8_at(&root, 0x1C)?;
    if version <= hash::TEA && vol.sb.unsigned_hash {
        version = version.saturating_add(hash::UNSIGNED);
    }
    let info = usize::from(u8_at(&root, 0x1D)?);
    let depth = u8_at(&root, 0x1E)?;
    let max_depth = if vol.sb.has_incompat(incompat::LARGEDIR) {
        2
    } else {
        1
    };
    if info != 8 || depth > max_depth {
        return Err(invalid("htree root", u64::from(depth)));
    }
    let key = wanted.folded.as_deref().unwrap_or(wanted.name);
    let Some((major, _)) = hash::hash(version, vol.sb.hash_seed, key) else {
        return Ok(None);
    };
    let mut path = vec![level(index_entries(&root, 0x20)?, major)];
    for _ in 0..depth {
        let top = path.last().ok_or_else(|| other("empty htree path"))?;
        let next = top.entries.get(top.taken).map_or(0, |e| e.1);
        let data = required(vol, dir, next)?;
        path.push(level(index_entries(&data, 8)?, major));
    }
    let mut steps = blocks(vol, dir)?;
    loop {
        let top = path.last().ok_or_else(|| other("empty htree path"))?;
        let leaf = top.entries.get(top.taken).map_or(0, |e| e.1);
        let data = required(vol, dir, leaf)?;
        let mut at = 0;
        while let Some(e) = next_entry(vol, &data, &mut at)? {
            if wanted.matches(e.name) {
                return Ok(Some(Some(e.inode)));
            }
        }
        // Go to the next leaf only while it continues the same hash.
        steps = steps
            .checked_sub(1)
            .ok_or_else(|| limit("htree leaves", dir.size))?;
        let mut up = path.len();
        loop {
            let Some(i) = up.checked_sub(1) else {
                return Ok(Some(None));
            };
            up = i;
            let Some(l) = path.get_mut(i) else {
                return Ok(Some(None));
            };
            if let Some(&(h, _)) = l.entries.get(l.taken.saturating_add(1)) {
                l.taken = l.taken.saturating_add(1);
                // The lowest bit of a boundary says the hash runs on.
                if h > (major | 1) {
                    return Ok(Some(None));
                }
                break;
            }
        }
        for i in up.saturating_add(1)..path.len() {
            let above = path
                .get(i.saturating_sub(1))
                .ok_or_else(|| other("htree path"))?;
            let next = above.entries.get(above.taken).map_or(0, |e| e.1);
            let data = required(vol, dir, next)?;
            let entries = index_entries(&data, 8)?;
            if let Some(slot) = path.get_mut(i) {
                *slot = Level { entries, taken: 0 };
            }
        }
    }
}

/// The inode `name` names in the folder `dir`.
pub(crate) fn find(vol: &Volume, dir: &Inode, name: &[u8]) -> Result<Option<u32>> {
    let wanted = Wanted {
        name,
        folded: dir.is(flags::CASEFOLD).then(|| fold(name)),
    };
    if dir.is(flags::INDEX)
        && !dir.is(flags::INLINE_DATA)
        && !dir.is(flags::ENCRYPT)
        && let Some(found) = indexed(vol, dir, &wanted)?
    {
        return Ok(found);
    }
    let mut found = None;
    linear(vol, dir, |e| {
        let hit = wanted.matches(e.name);
        if hit {
            found = Some(e.inode);
        }
        hit
    })?;
    Ok(found)
}

/// The inode whose listed name reads as `shown` (a name that is not UTF-8
/// cannot be asked for by its bytes).
pub(crate) fn find_lossy(vol: &Volume, dir: &Inode, shown: &str) -> Result<Option<u32>> {
    let mut found = None;
    linear(vol, dir, |e| {
        let hit = String::from_utf8_lossy(e.name) == shown;
        if hit {
            found = Some(e.inode);
        }
        hit
    })?;
    Ok(found)
}
