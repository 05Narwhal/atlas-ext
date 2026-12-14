// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The superblock, the feature bits and the block group descriptors.

use atlas_fs_core::error::{CorruptKind, Error, Location, Result};

use crate::bytes::{bad_sum, corrupt, invalid, le16, le32, overflow, slice, take, u8_at, wide};
use crate::crc::{crc16, crc32c};

pub(crate) const SB_OFFSET: u64 = 1024;
pub(crate) const SB_LEN: usize = 1024;
const MAGIC: u16 = 0xEF53;

pub(crate) mod compat {
    pub const DIR_INDEX: u32 = 0x20;
    pub const HAS_JOURNAL: u32 = 0x4;
    pub const SPARSE_SUPER2: u32 = 0x200;
    pub const ORPHAN_FILE: u32 = 0x1000;
}

pub(crate) mod incompat {
    pub const FILETYPE: u32 = 0x2;
    pub const RECOVER: u32 = 0x4;
    pub const JOURNAL_DEV: u32 = 0x8;
    pub const META_BG: u32 = 0x10;
    pub const EXTENTS: u32 = 0x40;
    pub const BIT64: u32 = 0x80;
    pub const MMP: u32 = 0x100;
    pub const FLEX_BG: u32 = 0x200;
    pub const EA_INODE: u32 = 0x400;
    pub const CSUM_SEED: u32 = 0x2000;
    pub const LARGEDIR: u32 = 0x4000;
    pub const INLINE_DATA: u32 = 0x8000;
    pub const ENCRYPT: u32 = 0x1_0000;
    pub const CASEFOLD: u32 = 0x2_0000;
    /// Everything this reader understands. Anything else (compression, a
    /// journal device, `dirdata`, bits from the future) is refused.
    pub const SUPPORTED: u32 = FILETYPE
        | RECOVER
        | META_BG
        | EXTENTS
        | BIT64
        | MMP
        | FLEX_BG
        | EA_INODE
        | CSUM_SEED
        | LARGEDIR
        | INLINE_DATA
        | ENCRYPT
        | CASEFOLD;
}

pub(crate) mod ro_compat {
    pub const SPARSE_SUPER: u32 = 0x1;
    pub const LARGE_FILE: u32 = 0x2;
    pub const BTREE_DIR: u32 = 0x4;
    pub const HUGE_FILE: u32 = 0x8;
    pub const GDT_CSUM: u32 = 0x10;
    pub const DIR_NLINK: u32 = 0x20;
    pub const EXTRA_ISIZE: u32 = 0x40;
    pub const QUOTA: u32 = 0x100;
    pub const BIGALLOC: u32 = 0x200;
    pub const METADATA_CSUM: u32 = 0x400;
    pub const READONLY: u32 = 0x1000;
    pub const PROJECT: u32 = 0x2000;
    pub const VERITY: u32 = 0x8000;
    pub const ORPHAN_PRESENT: u32 = 0x1_0000;
    /// The bits whose meaning is known here; a writer refuses any other.
    pub const KNOWN: u32 = SPARSE_SUPER
        | LARGE_FILE
        | BTREE_DIR
        | HUGE_FILE
        | GDT_CSUM
        | DIR_NLINK
        | EXTRA_ISIZE
        | QUOTA
        | BIGALLOC
        | METADATA_CSUM
        | READONLY
        | PROJECT
        | VERITY
        | ORPHAN_PRESENT;
}

/// The parts of the superblock the reader uses, checked.
#[derive(Debug, Clone)]
pub(crate) struct Superblock {
    pub block_size: u32,
    pub blocks: u64,
    pub first_data_block: u64,
    pub blocks_per_group: u32,
    pub clusters_per_group: u32,
    /// Blocks per allocation cluster (1 without `bigalloc`).
    pub cluster_ratio: u64,
    pub inodes: u32,
    pub inodes_per_group: u32,
    pub inode_size: u32,
    pub desc_size: u32,
    pub groups: u64,
    pub free_blocks: u64,
    pub compat: u32,
    pub incompat: u32,
    pub ro_compat: u32,
    pub uuid: [u8; 16],
    pub label: [u8; 16],
    pub journal_inode: u32,
    pub last_orphan: u32,
    pub orphan_file_inode: u32,
    /// The user, group and project quota files (`s_usr_quota_inum`,
    /// `s_grp_quota_inum`, `s_prj_quota_inum`); 0 for none.
    pub quota_inodes: [u32; 3],
    /// The multi-mount protection block and its update interval in seconds.
    pub mmp_block: u64,
    pub mmp_interval: u16,
    pub first_meta_bg: u32,
    pub backup_groups: [u32; 2],
    pub hash_seed: [u32; 4],
    pub unsigned_hash: bool,
    /// The hash new htree folders use.
    pub def_hash_version: u8,
    /// Casefold folders refuse names that are not valid UTF-8.
    pub encoding_strict: bool,
    /// The seed every metadata checksum starts from.
    pub csum_seed: u32,
    pub free_inodes: u32,
    /// Blocks kept back from ordinary files.
    pub reserved_blocks: u64,
    /// The first inode number ordinary files may use.
    pub first_inode: u32,
    /// Blocks reserved after each descriptor table so it can grow.
    pub reserved_gdt: u16,
    /// `s_state`: bit 0 cleanly unmounted, bit 1 errors found.
    pub state: u16,
    /// Groups per flex group, as a power of two.
    pub log_groups_per_flex: u8,
}

impl Superblock {
    pub fn has_compat(&self, bit: u32) -> bool {
        self.compat & bit != 0
    }

    pub fn has_incompat(&self, bit: u32) -> bool {
        self.incompat & bit != 0
    }

    pub fn has_ro(&self, bit: u32) -> bool {
        self.ro_compat & bit != 0
    }

    pub fn metadata_csum(&self) -> bool {
        self.has_ro(ro_compat::METADATA_CSUM)
    }

    pub fn parse(raw: &[u8]) -> Result<Self> {
        let raw = slice(raw, 0, SB_LEN)?;
        let magic = le16(raw, 0x38)?;
        if magic != MAGIC {
            return Err(corrupt(
                "ext superblock",
                Location::Byte(SB_OFFSET),
                CorruptKind::BadSignature {
                    expected: u64::from(MAGIC),
                    found: u64::from(magic),
                },
            ));
        }
        let revision = le32(raw, 0x4C)?;
        let (compat, incompat, ro) = if revision == 0 {
            (0, 0, 0)
        } else {
            (le32(raw, 0x5C)?, le32(raw, 0x60)?, le32(raw, 0x64)?)
        };
        if incompat & incompat::JOURNAL_DEV != 0 {
            return Err(Error::Unsupported("an external ext journal device".into()));
        }
        let unknown = incompat & !incompat::SUPPORTED;
        if unknown != 0 {
            return Err(Error::Unsupported(
                format!("ext features this reader does not know (incompat {unknown:#x})").into(),
            ));
        }
        if ro & ro_compat::METADATA_CSUM != 0 {
            let kind = u8_at(raw, 0x175)?;
            if kind != 1 {
                return Err(invalid("s_checksum_type", u64::from(kind)));
            }
            if crc32c(!0, slice(raw, 0, 0x3FC)?) != le32(raw, 0x3FC)? {
                return Err(bad_sum("ext superblock", 0));
            }
        }
        let log_block = le32(raw, 0x18)?;
        if log_block > 6 {
            return Err(invalid("s_log_block_size", u64::from(log_block)));
        }
        let block_size = 1024u32 << log_block;
        let bit64 = incompat & incompat::BIT64 != 0;
        let hi = |at| if bit64 { le32(raw, at) } else { Ok(0) };
        let blocks = wide(le32(raw, 0x4)?, hi(0x150)?);
        let free_blocks = wide(le32(raw, 0xC)?, hi(0x158)?);
        let first_data_block = u64::from(le32(raw, 0x14)?);
        let blocks_per_group = le32(raw, 0x20)?;
        let clusters_per_group = le32(raw, 0x24)?;
        let inodes = le32(raw, 0x0)?;
        let inodes_per_group = le32(raw, 0x28)?;
        let bits_per_block = block_size.saturating_mul(8);
        if clusters_per_group == 0 || clusters_per_group > bits_per_block {
            return Err(invalid(
                "s_clusters_per_group",
                u64::from(clusters_per_group),
            ));
        }
        let cluster_ratio = if ro & ro_compat::BIGALLOC != 0 {
            let log_cluster = le32(raw, 0x1C)?;
            let shift = log_cluster
                .checked_sub(log_block)
                .filter(|&s| s <= 16)
                .ok_or_else(|| invalid("s_log_cluster_size", u64::from(log_cluster)))?;
            1u64 << shift
        } else {
            1
        };
        if blocks_per_group == 0
            || u64::from(clusters_per_group).checked_mul(cluster_ratio)
                != Some(u64::from(blocks_per_group))
        {
            return Err(invalid("s_blocks_per_group", u64::from(blocks_per_group)));
        }
        if inodes_per_group == 0 || inodes_per_group > bits_per_block {
            return Err(invalid("s_inodes_per_group", u64::from(inodes_per_group)));
        }
        if blocks <= first_data_block
            || first_data_block != u64::from(block_size == 1024 && cluster_ratio == 1)
            || blocks.checked_mul(u64::from(block_size)).is_none()
        {
            return Err(invalid("s_blocks_count", blocks));
        }
        let inode_size = if revision == 0 {
            128
        } else {
            u32::from(le16(raw, 0x58)?)
        };
        if !(128..=block_size).contains(&inode_size) || !inode_size.is_power_of_two() {
            return Err(invalid("s_inode_size", u64::from(inode_size)));
        }
        let desc_size = if bit64 {
            u32::from(le16(raw, 0xFE)?)
        } else {
            32
        };
        if !(32..=1024).contains(&desc_size)
            || !desc_size.is_power_of_two()
            || (bit64 && desc_size < 64)
        {
            return Err(invalid("s_desc_size", u64::from(desc_size)));
        }
        let data = blocks
            .checked_sub(first_data_block)
            .ok_or_else(|| overflow("s_first_data_block"))?;
        let groups = data.div_ceil(u64::from(blocks_per_group));
        if groups > u64::from(u32::MAX)
            || groups.checked_mul(u64::from(inodes_per_group)) != Some(u64::from(inodes))
        {
            return Err(invalid("s_inodes_count", u64::from(inodes)));
        }
        // Names in casefold folders are compared by the Unicode 12.1 rules, the
        // only encoding ext4 defines.
        if incompat & incompat::CASEFOLD != 0 && le16(raw, 0x27C)? != 1 {
            return Err(invalid("s_encoding", u64::from(le16(raw, 0x27C)?)));
        }
        let uuid: [u8; 16] = take(raw, 0x68)?;
        let csum_seed = if incompat & incompat::CSUM_SEED != 0 {
            le32(raw, 0x270)?
        } else {
            crc32c(!0, &uuid)
        };
        let mut hash_seed = [0u32; 4];
        for (i, word) in hash_seed.iter_mut().enumerate() {
            *word = le32(raw, 0xECusize.saturating_add(i.saturating_mul(4)))?;
        }
        let first_inode = if revision == 0 { 11 } else { le32(raw, 0x54)? };
        if first_inode < 11 || first_inode > inodes {
            return Err(invalid("s_first_ino", u64::from(first_inode)));
        }
        Ok(Self {
            free_inodes: le32(raw, 0x10)?,
            reserved_blocks: wide(le32(raw, 0x8)?, hi(0x154)?),
            first_inode,
            reserved_gdt: le16(raw, 0xCE)?,
            state: le16(raw, 0x3A)?,
            log_groups_per_flex: if incompat & incompat::FLEX_BG != 0 {
                u8_at(raw, 0x174)?
            } else {
                0
            },
            block_size,
            blocks,
            first_data_block,
            blocks_per_group,
            clusters_per_group,
            cluster_ratio,
            inodes,
            inodes_per_group,
            inode_size,
            desc_size,
            groups,
            free_blocks,
            compat,
            incompat,
            ro_compat: ro,
            uuid,
            label: take(raw, 0x78)?,
            journal_inode: le32(raw, 0xE0)?,
            last_orphan: le32(raw, 0xE8)?,
            orphan_file_inode: le32(raw, 0x280)?,
            quota_inodes: [le32(raw, 0x240)?, le32(raw, 0x244)?, le32(raw, 0x26C)?],
            mmp_block: u64::from(le32(raw, 0x168)?) | (u64::from(le32(raw, 0x16C)?) << 32),
            mmp_interval: le16(raw, 0x166)?,
            first_meta_bg: le32(raw, 0x104)?,
            backup_groups: [le32(raw, 0x24C)?, le32(raw, 0x250)?],
            hash_seed,
            unsigned_hash: le32(raw, 0x160)? & 0x2 != 0,
            def_hash_version: crate::bytes::u8_at(raw, 0xFC)?,
            encoding_strict: incompat & incompat::CASEFOLD != 0 && le16(raw, 0x27E)? & 1 != 0,
            csum_seed,
        })
    }

    pub fn group_first_block(&self, group: u64) -> Result<u64> {
        group
            .checked_mul(u64::from(self.blocks_per_group))
            .and_then(|b| b.checked_add(self.first_data_block))
            .ok_or_else(|| overflow("group number"))
    }

    /// Whether `group` starts with a copy of the superblock.
    pub fn has_super(&self, group: u64) -> bool {
        if group == 0 {
            return true;
        }
        if self.has_compat(compat::SPARSE_SUPER2) {
            return self.backup_groups.iter().any(|&g| u64::from(g) == group);
        }
        if !self.has_ro(ro_compat::SPARSE_SUPER) || group == 1 {
            return true;
        }
        [3u64, 5, 7].iter().any(|&base| {
            let mut p = base;
            while p < group {
                p = p.saturating_mul(base);
            }
            p == group
        })
    }

    /// The block holding the superblock (it starts at byte 1024).
    pub fn superblock_block(&self) -> u64 {
        u64::from(self.block_size == 1024)
    }

    /// Blocks of the first group before the superblock's: one when 1 KiB
    /// blocks are counted from block 0, which only `bigalloc` does.
    pub fn boot_blocks(&self) -> u64 {
        self.superblock_block()
            .saturating_sub(self.first_data_block)
    }

    /// The block holding the descriptor of `group`, and its offset in it.
    pub fn descriptor_at(&self, group: u64) -> Result<(u64, usize)> {
        if group >= self.groups {
            return Err(invalid("group number", group));
        }
        let per = u64::from(
            self.block_size
                .checked_div(self.desc_size)
                .unwrap_or(0)
                .max(1),
        );
        let index = group.checked_div(per).unwrap_or(0);
        let block =
            if self.has_incompat(incompat::META_BG) && index >= u64::from(self.first_meta_bg) {
                let first = index
                    .checked_mul(per)
                    .ok_or_else(|| overflow("group number"))?;
                let after = u64::from(self.has_super(first));
                self.group_first_block(first)?
                    .saturating_add(after)
                    .saturating_add(if first == 0 { self.boot_blocks() } else { 0 })
            } else {
                self.superblock_block()
                    .saturating_add(1)
                    .saturating_add(index)
            };
        let slot = group.checked_rem(per).unwrap_or(0);
        let offset = slot.saturating_mul(u64::from(self.desc_size));
        Ok((
            block,
            usize::try_from(offset).map_err(|_| overflow("group"))?,
        ))
    }
}

/// One block group descriptor.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Group {
    pub block_bitmap: u64,
    pub inode_bitmap: u64,
    pub inode_table: u64,
    pub flags: u16,
    pub block_bitmap_csum: u32,
}

pub(crate) const BLOCK_UNINIT: u16 = 0x2;

impl Group {
    /// The checksum a descriptor holding `raw` should carry; `None` when the
    /// volume keeps none.
    pub fn checksum(sb: &Superblock, number: u32, raw: &[u8]) -> Result<Option<u16>> {
        let raw = slice(raw, 0, usize::try_from(sb.desc_size).unwrap_or(32))?;
        let rest = raw.get(0x20..).unwrap_or_default();
        Ok(if sb.metadata_csum() {
            let c = crc32c(sb.csum_seed, &number.to_le_bytes());
            let c = crc32c(c, slice(raw, 0, 0x1E)?);
            let c = crc32c(c, &[0, 0]);
            let [lo, hi, _, _] = crc32c(c, rest).to_le_bytes();
            Some(u16::from_le_bytes([lo, hi]))
        } else if sb.has_ro(ro_compat::GDT_CSUM) {
            let c = crc16(!0, &sb.uuid);
            let c = crc16(c, &number.to_le_bytes());
            let c = crc16(c, slice(raw, 0, 0x1E)?);
            Some(crc16(c, rest))
        } else {
            None
        })
    }

    /// Parses `raw` (`desc_size` bytes) and checks its checksum and addresses.
    pub fn parse(sb: &Superblock, number: u64, raw: &[u8]) -> Result<Self> {
        let raw = slice(raw, 0, usize::try_from(sb.desc_size).unwrap_or(32))?;
        let number32 = u32::try_from(number).map_err(|_| overflow("group number"))?;
        if let Some(sum) = Self::checksum(sb, number32, raw)?
            && sum != le16(raw, 0x1E)?
        {
            return Err(bad_sum("ext group descriptor", number));
        }
        let big = sb.desc_size >= 64;
        let hi = |at| if big { le32(raw, at) } else { Ok(0) };
        let hi16 = |at| if big { le16(raw, at) } else { Ok(0) };
        let group = Self {
            block_bitmap: wide(le32(raw, 0)?, hi(0x20)?),
            inode_bitmap: wide(le32(raw, 4)?, hi(0x24)?),
            inode_table: wide(le32(raw, 8)?, hi(0x28)?),
            flags: le16(raw, 0x12)?,
            block_bitmap_csum: u32::from(le16(raw, 0x18)?) | (u32::from(hi16(0x38)?) << 16),
        };
        for block in [group.block_bitmap, group.inode_bitmap, group.inode_table] {
            if block <= sb.first_data_block || block >= sb.blocks {
                return Err(invalid("group descriptor block address", block));
            }
        }
        Ok(group)
    }
}
