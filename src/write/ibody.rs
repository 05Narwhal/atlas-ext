// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The attribute area at the end of an inode: a magic word, entries growing
//! up from it and their values packed down from the end. Inline file data
//! keeps what does not fit in `i_block` here, as `system.data`.

use atlas_fs_core::error::Result;

use crate::bytes::{invalid, le16, le32, other, slice, to_usize, u8_at};

const MAGIC: u32 = 0xEA02_0000;
/// The attribute namespace and name of inline data.
pub(crate) const SYSTEM: u8 = 7;
pub(crate) const DATA: &[u8] = b"data";
/// Longest value read from an inode.
const MAX_VALUE: usize = 1 << 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    pub index: u8,
    pub name: Vec<u8>,
    pub value: Vec<u8>,
    /// The inode holding the value, or 0.
    pub inum: u32,
    /// The value size when the value is in another inode.
    pub size: u32,
    pub hash: u32,
}

impl Entry {
    pub fn is_data(&self) -> bool {
        self.index == SYSTEM && self.name == DATA
    }
}

pub(crate) fn pad(n: usize) -> usize {
    n.saturating_add(3) & !3
}

pub(crate) fn entry_len(e: &Entry) -> usize {
    pad(16usize.saturating_add(e.name.len()))
}

/// The entries in `area`; none when it has no magic.
pub(crate) fn parse(area: &[u8]) -> Result<Vec<Entry>> {
    if area.len() < 8 || le32(area, 0)? != MAGIC {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut at = 4usize;
    while at.saturating_add(4) <= area.len() && le32(area, at)? != 0 {
        let name_len = usize::from(u8_at(area, at)?);
        let index = u8_at(area, at.saturating_add(1))?;
        let offs = usize::from(le16(area, at.saturating_add(2))?);
        let inum = le32(area, at.saturating_add(4))?;
        let size = le32(area, at.saturating_add(8))?;
        let hash = le32(area, at.saturating_add(12))?;
        let name = slice(area, at.saturating_add(16), name_len)?.to_vec();
        let value = if inum == 0 {
            let len = to_usize(u64::from(size))?;
            if len > MAX_VALUE {
                return Err(invalid("attribute size", u64::from(size)));
            }
            slice(area, offs.saturating_add(4), len)?.to_vec()
        } else {
            Vec::new()
        };
        let e = Entry {
            index,
            name,
            value,
            inum,
            size,
            hash,
        };
        at = at.saturating_add(entry_len(&e));
        out.push(e);
        if out.len() > 4096 {
            return Err(invalid("attribute count", 4096));
        }
    }
    Ok(out)
}

/// Bytes the entries need in an area.
pub(crate) fn needed(entries: &[Entry]) -> usize {
    if entries.is_empty() {
        return 0;
    }
    let mut n = 8usize;
    for e in entries {
        n = n.saturating_add(entry_len(e));
        if e.inum == 0 {
            n = n.saturating_add(pad(e.value.len()));
        }
    }
    n
}

/// Lays the entries out in `area`, or says they do not fit (`false`).
pub(crate) fn serialize(area: &mut [u8], entries: &[Entry]) -> Result<bool> {
    if needed(entries) > area.len() {
        return Ok(false);
    }
    area.fill(0);
    if entries.is_empty() {
        return Ok(true);
    }
    let put = |area: &mut [u8], at: usize, bytes: &[u8]| -> Result<()> {
        area.get_mut(at..at.saturating_add(bytes.len()))
            .ok_or_else(|| other("attribute area"))?
            .copy_from_slice(bytes);
        Ok(())
    };
    put(area, 0, &MAGIC.to_le_bytes())?;
    let mut at = 4usize;
    let mut top = area.len();
    for e in entries {
        let offs = if e.inum == 0 && !e.value.is_empty() {
            top = top.saturating_sub(pad(e.value.len()));
            put(area, top, &e.value)?;
            top.saturating_sub(4)
        } else {
            0
        };
        let size = if e.inum == 0 {
            u32::try_from(e.value.len()).map_err(|_| other("attribute size"))?
        } else {
            e.size
        };
        put(
            area,
            at,
            &[
                u8::try_from(e.name.len()).map_err(|_| other("attribute name"))?,
                e.index,
            ],
        )?;
        put(
            area,
            at.saturating_add(2),
            &u16::try_from(offs)
                .map_err(|_| other("attribute"))?
                .to_le_bytes(),
        )?;
        put(area, at.saturating_add(4), &e.inum.to_le_bytes())?;
        put(area, at.saturating_add(8), &size.to_le_bytes())?;
        put(area, at.saturating_add(12), &e.hash.to_le_bytes())?;
        put(area, at.saturating_add(16), &e.name)?;
        at = at.saturating_add(entry_len(e));
    }
    Ok(true)
}
