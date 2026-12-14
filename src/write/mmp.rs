// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Multi-mount protection. The superblock names one block (`s_mmp_block`)
//! whose sequence number says who may write the volume: a clean value when
//! nobody does, a number a writer picked while it does. A writer that opens
//! the volume checks the number, waits twice the update interval plus a
//! second to see whether a live writer changes it, takes the volume with a
//! number of its own, waits again to see that nobody else took it at the same
//! time, keeps the block fresh while it writes and puts the clean value back
//! when it closes. The layout and the checksum (`crc32c` of the volume's seed
//! over the first 1020 bytes, kept in the last four of 1024) were measured on
//! `mke2fs` 1.47.4 images and on a block the Linux kernel wrote.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::io::block::BlockTarget;

use crate::bytes::{invalid, le32, other};
use crate::crc::crc32c;
use crate::sb::Superblock;

const MAGIC: u32 = 0x004D_4D50;
const CLEAN: u32 = 0xFF4D_4D50;
const FSCK: u32 = 0xE24D_4D50;
/// The largest sequence a live writer uses.
const LAST_SEQ: u32 = 0xE24D_4D4F;
const LEN: usize = 1024;
/// The shortest interval another writer waits by.
const MIN_CHECK: u64 = 5;
const SUM_AT: usize = 0x3FC;
/// Longest update interval a writer waits out.
pub(crate) const MAX_INTERVAL: u16 = 30;

fn put_le32(raw: &mut [u8], at: usize, v: u32) -> Result<()> {
    raw.get_mut(at..at.saturating_add(4))
        .ok_or_else(|| other("mmp block"))?
        .copy_from_slice(&v.to_le_bytes());
    Ok(())
}

/// Waits as the protocol says. A fuzz run (`--cfg fuzzing`) does not: a
/// mutated image would hold the target for seconds.
fn pause(d: Duration) {
    #[cfg(not(fuzzing))]
    std::thread::sleep(d);
    #[cfg(fuzzing)]
    let _ = d;
}

fn unsupported(why: &str) -> Error {
    Error::Unsupported(why.to_owned().into())
}

fn secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Why `sb` may not be written because of its multi-mount protection, if so.
pub(crate) fn refusal(sb: &Superblock) -> Option<&'static str> {
    if sb.mmp_block < sb.first_data_block || sb.mmp_block >= sb.blocks {
        Some("its multi-mount protection block is not on the volume")
    } else if sb.mmp_interval > MAX_INTERVAL {
        Some("its multi-mount protection interval is longer than 30 seconds: write it on Linux")
    } else {
        None
    }
}

/// The 1024 bytes of the block as they are on the volume, judged: magic and
/// checksum. Returns them with the sequence.
fn read(target: &dyn BlockTarget, sb: &Superblock) -> Result<([u8; LEN], u32)> {
    let mut raw = [0u8; LEN];
    let at = sb
        .mmp_block
        .checked_mul(u64::from(sb.block_size))
        .ok_or_else(|| invalid("s_mmp_block", sb.mmp_block))?;
    target.read_at(at, &mut raw)?;
    if le32(&raw, 0)? != MAGIC {
        return Err(invalid("multi-mount protection block", sb.mmp_block));
    }
    if sb.metadata_csum()
        && le32(&raw, SUM_AT)? != crc32c(sb.csum_seed, raw.get(..SUM_AT).unwrap_or_default())
    {
        return Err(crate::bytes::bad_sum(
            "multi-mount protection block",
            sb.mmp_block,
        ));
    }
    let seq = le32(&raw, 4)?;
    Ok((raw, seq))
}

/// What the preflight asks: the block is there and sound, and nobody is
/// checking the volume. A volume in use is not refused here: opening it
/// waits and decides.
pub(crate) fn preflight(
    source: &dyn atlas_fs_core::io::block::BlockSource,
    sb: &Superblock,
) -> Result<()> {
    let mut raw = [0u8; LEN];
    let at = sb
        .mmp_block
        .checked_mul(u64::from(sb.block_size))
        .ok_or_else(|| invalid("s_mmp_block", sb.mmp_block))?;
    source.read_at(at, &mut raw)?;
    if le32(&raw, 0)? != MAGIC {
        return Err(invalid("multi-mount protection block", sb.mmp_block));
    }
    if sb.metadata_csum()
        && le32(&raw, SUM_AT)? != crc32c(sb.csum_seed, raw.get(..SUM_AT).unwrap_or_default())
    {
        return Err(crate::bytes::bad_sum(
            "multi-mount protection block",
            sb.mmp_block,
        ));
    }
    if le32(&raw, 4)? == FSCK {
        return Err(unsupported(
            "it is being checked by fsck (multi-mount protection)",
        ));
    }
    Ok(())
}

fn put(raw: &mut [u8; LEN], seq: u32, sb: &Superblock) -> Result<()> {
    put_le32(raw, 4, seq)?;
    raw.get_mut(8..16)
        .ok_or_else(|| other("mmp block"))?
        .copy_from_slice(&secs().to_le_bytes());
    if sb.metadata_csum() {
        let sum = crc32c(sb.csum_seed, raw.get(..SUM_AT).unwrap_or_default());
        put_le32(raw, SUM_AT, sum)?;
    }
    Ok(())
}

fn name_of(raw: &[u8]) -> String {
    let field = raw.get(0x10..0x50).unwrap_or_default();
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(field.get(..end).unwrap_or_default()).into_owned()
}

fn fill(raw: &mut [u8; LEN], from: &str, device: &str) {
    for (range, text) in [(0x10..0x50usize, from), (0x50..0x70usize, device)] {
        if let Some(field) = raw.get_mut(range) {
            field.fill(0);
            let n = text.len().min(field.len().saturating_sub(1));
            if let (Some(dst), Some(src)) = (field.get_mut(..n), text.as_bytes().get(..n)) {
                dst.copy_from_slice(src);
            }
        }
    }
}

/// A writer's hold on the volume.
pub(crate) struct Mmp {
    sb: Superblock,
    target: Arc<dyn BlockTarget>,
    interval: Duration,
    seq: u32,
    last: Instant,
}

impl Mmp {
    /// Takes the volume, or says why not. Writes the block (and waits as the
    /// protocol says); nothing else of the volume is touched.
    pub(crate) fn take(target: &Arc<dyn BlockTarget>, sb: &Superblock) -> Result<Self> {
        if let Some(why) = refusal(sb) {
            return Err(unsupported(why));
        }
        let interval = u64::from(sb.mmp_interval.max(1));
        let (mut raw, seq) = read(&**target, sb)?;
        // Others wait by the interval the block names, never less than the
        // kernel's minimum of five seconds.
        let named = u64::from(crate::bytes::le16(&raw, 0x70)?);
        let check = named.max(interval).max(MIN_CHECK);
        if check > u64::from(MAX_INTERVAL) {
            return Err(unsupported(
                "its multi-mount protection interval is longer than 30 seconds: write it on Linux",
            ));
        }
        let wait = Duration::from_secs(check.saturating_mul(2).saturating_add(1));
        if seq == FSCK {
            return Err(unsupported(
                "it is being checked by fsck (multi-mount protection)",
            ));
        }
        if seq != CLEAN {
            // Somebody has it, or did and died: see whether the number moves.
            pause(wait);
            let (again, now) = read(&**target, sb)?;
            if now != seq {
                return Err(Error::ReadOnly {
                    reason: format!(
                        "it is in use by {} (multi-mount protection)",
                        name_of(&again)
                    )
                    .into(),
                });
            }
        }
        let mine = Self::pick(seq);
        let host = std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| "disk-atlas".into());
        fill(&mut raw, &host, "disk-atlas");
        let interval_bytes = u16::try_from(check).unwrap_or(5).to_le_bytes();
        raw.get_mut(0x70..0x72)
            .ok_or_else(|| other("mmp block"))?
            .copy_from_slice(&interval_bytes);
        put(&mut raw, mine, sb)?;
        let at = sb.mmp_block.saturating_mul(u64::from(sb.block_size));
        target.write_at(at, &raw)?;
        target.flush()?;
        // Another writer may have taken it in the same moment: look again.
        pause(wait);
        let (again, now) = read(&**target, sb)?;
        if now != mine {
            return Err(Error::ReadOnly {
                reason: format!(
                    "it was taken by {} at the same time (multi-mount protection)",
                    name_of(&again)
                )
                .into(),
            });
        }
        Ok(Self {
            sb: sb.clone(),
            target: Arc::clone(target),
            interval: Duration::from_secs(interval),
            seq: mine,
            last: Instant::now(),
        })
    }

    /// A number that is not the old one and is not a reserved value.
    fn pick(old: u32) -> u32 {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(1, |d| d.subsec_nanos());
        let mixed = nanos.rotate_left(13) ^ std::process::id().wrapping_mul(0x9E37_79B1) ^ old;
        let n = mixed.checked_rem(LAST_SEQ).unwrap_or(0).saturating_add(1);
        if n == old {
            n.checked_rem(LAST_SEQ).unwrap_or(0).saturating_add(1)
        } else {
            n
        }
    }

    /// Keeps the block fresh: once per interval the number moves on and the
    /// time is renewed. Fails when somebody else has written the block.
    pub(crate) fn tick(&mut self) -> Result<()> {
        if self.last.elapsed() < self.interval {
            return Ok(());
        }
        let (mut raw, seq) = read(&*self.target, &self.sb)?;
        if seq != self.seq {
            return Err(Error::ReadOnly {
                reason: format!(
                    "the volume was taken by {} while it was being written (multi-mount protection)",
                    name_of(&raw)
                )
                .into(),
            });
        }
        let next = if self.seq >= LAST_SEQ - 1 {
            1
        } else {
            self.seq.saturating_add(1)
        };
        put(&mut raw, next, &self.sb)?;
        let at = self
            .sb
            .mmp_block
            .saturating_mul(u64::from(self.sb.block_size));
        self.target.write_at(at, &raw)?;
        self.seq = next;
        self.last = Instant::now();
        Ok(())
    }

    /// Gives the volume back.
    pub(crate) fn release(self) -> Result<()> {
        let (mut raw, seq) = read(&*self.target, &self.sb)?;
        if seq != self.seq {
            return Ok(());
        }
        put(&mut raw, CLEAN, &self.sb)?;
        let at = self
            .sb
            .mmp_block
            .saturating_mul(u64::from(self.sb.block_size));
        self.target.write_at(at, &raw)?;
        self.target.flush()
    }
}
