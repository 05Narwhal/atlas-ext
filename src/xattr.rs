// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Extended attributes: in the inode, in one shared block, and in value inodes.

use atlas_fs_core::error::Result;

use crate::Volume;
use crate::bytes::{bad_sum, invalid, le16, le32, limit, slice, to_usize, u8_at};
use crate::crc::crc32c;
use crate::inode::{Inode, flags};

const MAGIC: u32 = 0xEA02_0000;
/// Largest value read (Linux allows 64 KiB).
const MAX_VALUE: u64 = 1 << 16;

/// Where one attribute's value is.
#[derive(Debug)]
pub(crate) enum Value {
    Here(Vec<u8>),
    Inode { number: u32, len: u64 },
}

impl Value {
    pub fn len(&self) -> u64 {
        match self {
            Self::Here(v) => v.len() as u64,
            Self::Inode { len, .. } => *len,
        }
    }
}

#[derive(Debug)]
pub(crate) struct Xattr {
    pub index: u8,
    pub name: Vec<u8>,
    pub value: Value,
}

impl Xattr {
    /// The inline-data attribute, which belongs to the format.
    pub fn is_inline_data(&self) -> bool {
        self.index == 7 && self.name == b"data"
    }

    /// The name as Linux shows it; `None` for a namespace this reader hides.
    pub fn full_name(&self) -> Option<String> {
        let prefix = match self.index {
            0 => "",
            1 => "user.",
            2 => "system.posix_acl_access",
            3 => "system.posix_acl_default",
            4 => "trusted.",
            6 => "security.",
            7 => "system.",
            8 => "system.richacl",
            _ => return None,
        };
        Some(format!("{prefix}{}", String::from_utf8_lossy(&self.name)))
    }
}

/// Parses the entries starting at `from`; value offsets count from `base`.
fn entries(area: &[u8], from: usize, base: usize, out: &mut Vec<Xattr>) -> Result<()> {
    let mut at = from;
    while at.saturating_add(4) <= area.len() && le32(area, at)? != 0 {
        let name_len = usize::from(u8_at(area, at)?);
        let index = u8_at(area, at.saturating_add(1))?;
        let offset = usize::from(le16(area, at.saturating_add(2))?);
        let inode = le32(area, at.saturating_add(4))?;
        let len = u64::from(le32(area, at.saturating_add(8))?);
        let name = slice(area, at.saturating_add(16), name_len)?.to_vec();
        if len > MAX_VALUE {
            return Err(limit("extended attribute value", MAX_VALUE));
        }
        let value = if inode != 0 {
            Value::Inode { number: inode, len }
        } else if len == 0 {
            Value::Here(Vec::new())
        } else {
            let start = base.saturating_add(offset);
            Value::Here(slice(area, start, to_usize(len)?)?.to_vec())
        };
        out.push(Xattr { index, name, value });
        at = at.saturating_add(name_len.saturating_add(19) & !3);
    }
    Ok(())
}

/// Every attribute of `inode`, in-inode ones first.
pub(crate) fn list(vol: &Volume, inode: &Inode) -> Result<Vec<Xattr>> {
    let mut out = Vec::new();
    if inode.tail.len() >= 8 && le32(&inode.tail, 0)? == MAGIC {
        entries(&inode.tail, 4, 4, &mut out)?;
    }
    if inode.xattr_block != 0 {
        if inode.xattr_block >= vol.sb.blocks {
            return Err(invalid("i_file_acl", inode.xattr_block));
        }
        let block = vol.block(inode.xattr_block)?;
        if le32(&block, 0)? != MAGIC || le32(&block, 8)? != 1 {
            return Err(invalid(
                "extended attribute block header",
                inode.xattr_block,
            ));
        }
        if vol.sb.metadata_csum() {
            let c = crc32c(vol.sb.csum_seed, &inode.xattr_block.to_le_bytes());
            let c = crc32c(c, slice(&block, 0, 16)?);
            let c = crc32c(c, &[0; 4]);
            if crc32c(c, block.get(20..).unwrap_or_default()) != le32(&block, 16)? {
                return Err(bad_sum("ext attribute block", inode.xattr_block));
            }
        }
        entries(&block, 32, 0, &mut out)?;
    }
    Ok(out)
}

/// The bytes of `value`.
pub(crate) fn read(vol: &Volume, value: &Value) -> Result<Vec<u8>> {
    match value {
        Value::Here(v) => Ok(v.clone()),
        Value::Inode { number, len } => {
            let inode = vol.inode(*number)?;
            if !inode.is(flags::EA_INODE) || inode.is(flags::INLINE_DATA) || inode.size < *len {
                return Err(invalid("e_value_inum", u64::from(*number)));
            }
            let mut out = vec![0u8; to_usize(*len)?];
            vol.read_blocks(&inode, 0, &mut out)?;
            Ok(out)
        }
    }
}
