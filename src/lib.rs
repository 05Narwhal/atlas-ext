// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! ext2, ext3 and ext4, read-only.
//!
//! Block groups with and without `flex_bg`, `meta_bg` and `64bit`; extent
//! trees and ext2/3 block maps; linear, htree (every hash) and casefold
//! folders; inline data; extended attributes in the inode, in blocks and in
//! value inodes; fast and slow symbolic links. With `metadata_csum` or
//! `gdt_csum` the structures read are checked, and a mismatch is an error. A
//! volume that needs recovery is read through an in-memory replay of its
//! journal; nothing is ever written.
//!
//! A node id is the inode number. Not supported: encrypted files (an error),
//! external journals (the volume is read without them), fast commits (the
//! state of the last full commit is shown) and volumes with incompatible
//! features this crate does not know, which do not mount.
//!
//! ```no_run
//! use std::path::Path;
//! use std::sync::Arc;
//!
//! use atlas_fs_core::fs::{DirBatch, DirProgress, FileSystem};
//! use atlas_fs_core::io::file::FileSource;
//!
//! # fn main() -> Result<(), atlas_fs_core::error::Error> {
//! let source = Arc::new(FileSource::open(Path::new("volume.img"))?);
//! let volume = atlas_ext::mount(source)?;
//! println!("{}", volume.info().name);
//!
//! let mut stream = volume.read_dir(volume.root())?;
//! let mut batch = DirBatch::new();
//! while stream.next_batch(&mut batch, 256)? == DirProgress::More {}
//! for entry in batch.iter() {
//!     println!("{}", entry.name);
//! }
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]
#![warn(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unimplemented,
    clippy::unreachable,
    clippy::unwrap_used
)]
#![cfg_attr(
    any(test, feature = "test-util"),
    allow(
        clippy::arithmetic_side_effects,
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )
)]

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};

use atlas_fs_core::error::{CorruptKind, Error, Location, Result};
use atlas_fs_core::fs::{
    AllocationMap, DirBatch, DirEntry, DirProgress, DirStream, EntryFlags, Extent, FileSystem,
    JournalState, MAX_ALLOCATION_BUCKETS, Metadata, NodeId, NodeKind, Owner, Stream,
    VolumeIdentity, VolumeInfo, XattrInfo,
};
use atlas_fs_core::io::block::{BlockSource, MemSource, check_range};

mod bytes;
mod crc;
mod dir;
mod hash;
mod inode;
mod journal;
mod map;
mod mount_write;
mod orphan_file;
mod sb;
#[doc(hidden)]
#[cfg(any(test, feature = "test-util"))]
pub mod write;
#[cfg(not(any(test, feature = "test-util")))]
mod write;
mod xattr;

pub use mount_write::{ExtWrite, WriteOptions, mount_writable, write_check};

#[cfg(any(test, feature = "test-util"))]
#[doc(hidden)]
pub mod fuzz_seeds;
#[cfg(any(test, feature = "test-util"))]
#[doc(hidden)]
#[allow(dead_code, missing_docs)]
pub mod test_image;
#[cfg(test)]
mod tests;

use bytes::{bad_sum, corrupt, invalid, le32, limit, other, overflow, to_usize};
use inode::{Inode, flags};
use sb::{BLOCK_UNINIT, Group, SB_LEN, SB_OFFSET, Superblock, compat, incompat, ro_compat};

const ROOT: u32 = 2;
/// Metadata blocks kept in memory.
const CACHE_BLOCKS: usize = 4096;
/// Symbolic links remembered with the folder they were found in.
const MAX_PARENTS: usize = 65_536;
/// Largest symbolic link target read.
const MAX_LINK: u64 = 65_536;
/// Path components and links followed when a link's target is resolved.
const MAX_COMPONENTS: u32 = 256;
const MAX_HOPS: u32 = 8;
/// Folder blocks one `next_batch` call reads before it hands control back.
const DIR_BLOCKS_PER_CALL: u32 = 64;
/// Most runs `extents` reports.
const MAX_RUNS: usize = 1 << 20;
/// Most orphan inodes followed.
const MAX_ORPHANS: usize = 1 << 16;

/// The volume's structures as the other modules read them.
pub(crate) struct Volume {
    pub source: Arc<dyn BlockSource>,
    pub sb: Superblock,
    cache: Mutex<HashMap<u64, Arc<[u8]>>>,
}

impl Volume {
    fn new(source: Arc<dyn BlockSource>, sb: Superblock) -> Self {
        Self {
            source,
            sb,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// Bytes in a block.
    pub fn block_len(&self) -> u64 {
        u64::from(self.sb.block_size)
    }

    /// Metadata block `number`, cached.
    pub fn block(&self, number: u64) -> Result<Arc<[u8]>> {
        if number >= self.sb.blocks {
            return Err(invalid("block number", number));
        }
        let lock = || self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(hit) = lock().get(&number) {
            return Ok(Arc::clone(hit));
        }
        let mut data = vec![0u8; to_usize(u64::from(self.sb.block_size))?];
        let at = number.saturating_mul(u64::from(self.sb.block_size));
        self.source.read_at(at, &mut data)?;
        let data: Arc<[u8]> = data.into();
        let mut cache = lock();
        if cache.len() >= CACHE_BLOCKS {
            cache.clear();
        }
        cache.insert(number, Arc::clone(&data));
        Ok(data)
    }

    /// Puts the new contents of a block that was just written into the cache.
    fn keep(&self, number: u64, data: Arc<[u8]>) {
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        if cache.len() >= CACHE_BLOCKS {
            cache.clear();
        }
        cache.insert(number, data);
    }

    /// Forgets the cached blocks `from..from + count`.
    fn drop_range(&self, from: u64, count: u64) {
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        let to = from.saturating_add(count);
        if usize::try_from(count).unwrap_or(usize::MAX) > cache.len() {
            cache.retain(|&k, _| k < from || k >= to);
        } else {
            for n in from..to {
                cache.remove(&n);
            }
        }
    }

    /// Forgets a cached block whose contents are no longer known.
    fn drop_cached(&self, number: u64) {
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        cache.remove(&number);
    }

    pub fn group(&self, number: u64) -> Result<Group> {
        let (block, offset) = self.sb.descriptor_at(number)?;
        let data = self.block(block)?;
        let raw = bytes::slice(&data, offset, to_usize(u64::from(self.sb.desc_size))?)?;
        Group::parse(&self.sb, number, raw)
    }

    /// The block and offset where inode `number` is stored.
    fn inode_at(&self, number: u32) -> Result<(Arc<[u8]>, usize)> {
        let index = number
            .checked_sub(1)
            .filter(|&i| i < self.sb.inodes)
            .ok_or_else(|| invalid("inode number", u64::from(number)))?;
        let per = self.sb.inodes_per_group;
        let group = self.group(u64::from(index.checked_div(per).unwrap_or(0)))?;
        let slot = u64::from(index.checked_rem(per).unwrap_or(0));
        let byte = slot.saturating_mul(u64::from(self.sb.inode_size));
        let size = self.block_len();
        let block = byte.checked_div(size).unwrap_or(0);
        let data = self.block(group.inode_table.saturating_add(block))?;
        Ok((data, to_usize(byte.checked_rem(size).unwrap_or(0))?))
    }

    /// Inode `number`, whatever it holds.
    pub fn inode(&self, number: u32) -> Result<Inode> {
        let (data, offset) = self.inode_at(number)?;
        let raw = bytes::slice(&data, offset, to_usize(u64::from(self.sb.inode_size))?)?;
        Inode::parse(&self.sb, number, raw)
    }

    /// The inode of a node: one in use.
    fn node(&self, node: NodeId) -> Result<Inode> {
        let missing = Error::NotFound { node: node.0 };
        let Some(number) = u32::try_from(node.0)
            .ok()
            .filter(|&n| n != 0 && n <= self.sb.inodes)
        else {
            return Err(missing);
        };
        let inode = self.inode(number)?;
        if inode.mode == 0 || inode.links == 0 {
            return Err(missing);
        }
        Ok(inode)
    }

    /// Reads the content of `inode` at `offset` into `out`, which must lie
    /// within the file. Runs of blocks are read in one piece.
    pub fn read_blocks(&self, inode: &Inode, offset: u64, out: &mut [u8]) -> Result<()> {
        let size = self.block_len();
        let mut done = 0usize;
        while done < out.len() {
            let pos = offset.saturating_add(done as u64);
            let run = map::map(self, inode, pos.checked_div(size).unwrap_or(0))?;
            let within = pos.checked_rem(size).unwrap_or(0);
            let left = out.len().saturating_sub(done);
            let take = run
                .len
                .saturating_mul(size)
                .saturating_sub(within)
                .min(left as u64);
            let take = to_usize(take)?.max(1);
            let dst = out
                .get_mut(done..done.saturating_add(take))
                .ok_or_else(|| other("file read range"))?;
            match run.disk {
                Some(disk) => self
                    .source
                    .read_at(disk.saturating_mul(size).saturating_add(within), dst)?,
                None => dst.fill(0),
            }
            done = done.saturating_add(take);
        }
        Ok(())
    }

    /// The content of a file kept in its inode: `i_block`, then `system.data`.
    fn inline_data(&self, inode: &Inode) -> Result<Vec<u8>> {
        let mut data = inode.block.to_vec();
        for attr in xattr::list(self, inode)? {
            if attr.is_inline_data() {
                data.extend_from_slice(&xattr::read(self, &attr.value)?);
            }
        }
        if inode.size > data.len() as u64 {
            return Err(invalid("size of an inline file", inode.size));
        }
        data.truncate(to_usize(inode.size)?);
        Ok(data)
    }

    /// The stored target of a symbolic link.
    fn link(&self, inode: &Inode) -> Result<Vec<u8>> {
        if inode.is(flags::ENCRYPT) {
            return Err(encrypted());
        }
        if inode.size > MAX_LINK {
            return Err(limit("symbolic link target", MAX_LINK));
        }
        if inode.is_fast_link(&self.sb) {
            return Ok(bytes::slice(&inode.block, 0, to_usize(inode.size)?)?.to_vec());
        }
        if inode.is(flags::INLINE_DATA) {
            return self.inline_data(inode);
        }
        let mut out = vec![0u8; to_usize(inode.size)?];
        self.read_blocks(inode, 0, &mut out)?;
        Ok(out)
    }

    /// The parent a folder records in its `..` entry.
    fn parent(&self, dir: &Inode) -> Result<u32> {
        if dir.is(flags::INLINE_DATA) {
            return le32(&dir.block, 0);
        }
        let data =
            dir::block(self, dir, 0)?.ok_or_else(|| other("folder without a first block"))?;
        let mut at = 0;
        while let Some(e) = dir::next_entry(self, &data, &mut at)? {
            if e.name == b".." {
                return Ok(e.inode);
            }
        }
        Err(other("folder without a parent entry"))
    }

    /// Follows the link `inode` found in `folder` and says whether it ends at a folder.
    fn leads_to_folder(&self, folder: u32, inode: &Inode) -> bool {
        self.resolve(folder, inode, &mut 0, &mut 0)
            .ok()
            .flatten()
            .is_some_and(|(_, target)| target.is_dir())
    }

    fn resolve(
        &self,
        folder: u32,
        link: &Inode,
        hops: &mut u32,
        steps: &mut u32,
    ) -> Result<Option<(u32, Inode)>> {
        *hops = hops.saturating_add(1);
        if *hops > MAX_HOPS {
            return Ok(None);
        }
        let target = self.link(link)?;
        let mut at = if target.first() == Some(&b'/') {
            ROOT
        } else {
            folder
        };
        let mut inode = self.inode(at)?;
        for part in target.split(|&b| b == b'/').filter(|p| !p.is_empty()) {
            *steps = steps.saturating_add(1);
            if *steps > MAX_COMPONENTS || !inode.is_dir() {
                return Ok(None);
            }
            let next = match part {
                b"." => continue,
                b".." => self.parent(&inode)?,
                name => match dir::find(self, &inode, name)? {
                    Some(n) => n,
                    None => return Ok(None),
                },
            };
            let found = self.inode(next)?;
            if found.kind() == NodeKind::Symlink {
                match self.resolve(at, &found, hops, steps)? {
                    Some((n, i)) => (at, inode) = (n, i),
                    None => return Ok(None),
                }
            } else {
                (at, inode) = (next, found);
            }
        }
        Ok(Some((at, inode)))
    }
}

fn encrypted() -> Error {
    Error::Unsupported("an encrypted ext4 file or folder".into())
}

/// What every handle, folder stream and open file shares.
struct Inner {
    vol: Volume,
    /// Where symbolic links were found, so a link to a folder can be followed
    /// from the folder it sits in.
    parents: Mutex<HashMap<u32, u32>>,
}

impl Inner {
    fn remember(&self, link: u32, folder: u32) {
        let mut parents = self.parents.lock().unwrap_or_else(PoisonError::into_inner);
        if parents.len() >= MAX_PARENTS {
            parents.clear();
        }
        parents.insert(link, folder);
    }

    fn folder_of(&self, link: u32) -> u32 {
        let parents = self.parents.lock().unwrap_or_else(PoisonError::into_inner);
        parents.get(&link).copied().unwrap_or(ROOT)
    }

    fn link_flags(&self, folder: u32, inode: &Inode) -> EntryFlags {
        if inode.kind() == NodeKind::Symlink && self.vol.leads_to_folder(folder, inode) {
            EntryFlags::EMPTY.with(EntryFlags::LINKS_TO_DIRECTORY)
        } else {
            EntryFlags::EMPTY
        }
    }

    /// A node as a folder, following links to folders.
    fn folder(&self, node: NodeId) -> Result<Inode> {
        let mut inode = self.vol.node(node)?;
        if inode.kind() == NodeKind::Symlink
            && let Some((_, target)) =
                self.vol
                    .resolve(self.folder_of(inode.number), &inode, &mut 0, &mut 0)?
        {
            inode = target;
        }
        if !inode.is_dir() {
            return Err(Error::NotADirectory { node: node.0 });
        }
        if inode.is(flags::ENCRYPT) {
            return Err(encrypted());
        }
        Ok(inode)
    }
}

/// A mounted ext2, ext3 or ext4 volume.
pub struct Ext {
    inner: Arc<Inner>,
    info: VolumeInfo,
    identity: VolumeIdentity,
    replayed: usize,
}

const fn assert_send_sync<T: Send + Sync>() {}
const _: () = assert_send_sync::<Ext>();

fn superblock(source: &dyn BlockSource) -> Result<Superblock> {
    let mut raw = [0u8; SB_LEN];
    source.read_at(SB_OFFSET, &mut raw)?;
    Superblock::parse(&raw)
}

/// Mounts the volume in `source`, replaying its journal in memory if it needs it.
pub fn mount(source: Arc<dyn BlockSource>) -> Result<Ext> {
    let sb = superblock(&*source)?;
    let need = sb.blocks.saturating_mul(u64::from(sb.block_size));
    if need > source.len() {
        return Err(corrupt(
            "ext superblock",
            Location::Byte(SB_OFFSET),
            CorruptKind::Truncated {
                needed: need,
                available: source.len(),
            },
        ));
    }
    // s_mtime and s_wtime change whenever the volume is mounted or written.
    let mut stamps = [0u8; 8];
    source.read_at(SB_OFFSET.saturating_add(0x2C), &mut stamps)?;
    let mut vol = Volume::new(source, sb);
    let mut journal = vol
        .sb
        .has_compat(compat::HAS_JOURNAL)
        .then_some(JournalState::Clean);
    let mut replayed = 0;
    if vol.sb.has_incompat(incompat::RECOVER) {
        match recover(&vol) {
            Ok(Some((recovered, state, blocks))) => {
                (vol, journal, replayed) = (recovered, Some(state), blocks);
            }
            Ok(None) => {}
            // A read that fails is not the journal's fault.
            Err(e @ Error::Io { .. }) => return Err(e),
            Err(e) => {
                journal = Some(JournalState::NotReplayed {
                    reason: e.to_string(),
                });
            }
        }
    }
    let root = vol.inode(ROOT)?;
    if !root.is_dir() {
        return Err(invalid("root inode mode", u64::from(root.mode)));
    }
    let label: Vec<u8> = vol
        .sb
        .label
        .iter()
        .copied()
        .take_while(|&b| b != 0)
        .collect();
    let label = String::from_utf8_lossy(&label).into_owned();
    let mut info = VolumeInfo::new(if label.is_empty() {
        "ext volume".to_owned()
    } else {
        label
    });
    info.format = Some("ext");
    info.total_bytes = Some(need);
    info.free_bytes = vol
        .sb
        .free_blocks
        .min(vol.sb.blocks)
        .checked_mul(u64::from(vol.sb.block_size));
    info.journal = journal;
    let mut change = [0u8; 16];
    for (slot, byte) in change
        .iter_mut()
        .zip(stamps.into_iter().chain(vol.sb.free_blocks.to_le_bytes()))
    {
        *slot = byte;
    }
    let identity = VolumeIdentity {
        id: vol.sb.uuid,
        change,
    };
    Ok(Ext {
        inner: Arc::new(Inner {
            vol,
            parents: Mutex::new(HashMap::new()),
        }),
        info,
        identity,
        replayed,
    })
}

/// The volume with its journal laid over it; `None` when the journal is empty.
fn recover(vol: &Volume) -> Result<Option<(Volume, JournalState, usize)>> {
    if vol.sb.journal_inode == 0 {
        return Err(Error::Unsupported("an external journal".into()));
    }
    let Some(overlay) = journal::replay(vol)? else {
        return Ok(None);
    };
    let replayed = overlay.replayed();
    let state = JournalState::Replayed {
        transactions: overlay.transactions,
        stopped_early: overlay.stopped_early,
    };
    let overlay: Arc<dyn BlockSource> = Arc::new(overlay);
    // The superblock itself may be among the replayed blocks.
    let sb = superblock(&*overlay)?;
    if sb.block_size != vol.sb.block_size || sb.blocks > vol.sb.blocks {
        return Err(invalid("replayed superblock", sb.blocks));
    }
    Ok(Some((Volume::new(overlay, sb), state, replayed)))
}

impl Ext {
    /// The read-only-compatible feature bits this crate does not know. A
    /// volume with any of them reads normally and must not be written.
    pub fn unknown_write_features(&self) -> u32 {
        self.inner.vol.sb.ro_compat & !ro_compat::KNOWN
    }

    /// Blocks the in-memory journal replay laid over the volume.
    pub fn replayed_blocks(&self) -> usize {
        self.replayed
    }

    /// Whether the list of the superblock holds only what a writer can finish:
    /// no loop, user-range regular files without links.
    pub(crate) fn orphan_list_finishable(&self) -> Result<()> {
        let vol = &self.inner.vol;
        let mut seen = std::collections::HashSet::new();
        let mut next = vol.sb.last_orphan;
        while next != 0 {
            if seen.len() >= MAX_ORPHANS || !seen.insert(next) {
                return Err(limit("orphan list", MAX_ORPHANS as u64));
            }
            if next < vol.sb.first_inode || next > vol.sb.inodes {
                return Err(invalid("orphan inode number", u64::from(next)));
            }
            let inode = vol.inode(next)?;
            if inode.links != 0 || inode.mode & 0xF000 != 0x8000 {
                return Err(Error::Unsupported(
                    "an unfinished truncation or folder on the orphan list: check the volume"
                        .into(),
                ));
            }
            let (data, offset) = vol.inode_at(next)?;
            next = le32(&data, offset.saturating_add(0x14))?;
        }
        // The orphan file, when the volume says it is in use.
        for slot in orphan_file::slots(vol, &|b| vol.block(b))? {
            if seen.contains(&slot.inode) {
                return Err(invalid("orphan inode listed twice", u64::from(slot.inode)));
            }
            let inode = vol.inode(slot.inode)?;
            if inode.links != 0 || inode.mode & 0xF000 != 0x8000 {
                return Err(Error::Unsupported(
                    "an unfinished truncation or folder in the orphan file: check the volume"
                        .into(),
                ));
            }
        }
        Ok(())
    }

    /// Inodes on the orphan list of the superblock and in the orphan file:
    /// unlinked or half-truncated files a clean mount would finish.
    pub fn orphans(&self) -> Result<Vec<u64>> {
        let vol = &self.inner.vol;
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut next = vol.sb.last_orphan;
        while next != 0 {
            if out.len() >= MAX_ORPHANS || !seen.insert(next) {
                return Err(limit("orphan list", MAX_ORPHANS as u64));
            }
            out.push(u64::from(next));
            // The deletion time field holds the next orphan.
            let (data, offset) = vol.inode_at(next)?;
            vol.inode(next)?;
            next = le32(&data, offset.saturating_add(0x14))?;
        }
        if vol.sb.has_compat(compat::ORPHAN_FILE) && vol.sb.has_ro(ro_compat::ORPHAN_PRESENT) {
            let file = vol.inode(vol.sb.orphan_file_inode)?;
            let size = u64::from(vol.sb.block_size.max(1));
            for number in 0..file.size.min(1 << 24).checked_div(size).unwrap_or(0) {
                let mut data = vec![0u8; to_usize(size)?];
                vol.read_blocks(&file, number.saturating_mul(size), &mut data)?;
                // Each block ends with a magic and a checksum.
                let slots = data.len().saturating_sub(8);
                let listed = data
                    .get(..slots)
                    .unwrap_or_default()
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|&c| u32::from_le_bytes(c))
                    .filter(|&n| n != 0)
                    .map(u64::from);
                out.extend(listed.take(MAX_ORPHANS.saturating_sub(out.len())));
            }
        }
        Ok(out)
    }
}

/// One entry copied out of a folder block, waiting for its batch.
struct Raw {
    inode: u32,
    name: Vec<u8>,
    file_type: u8,
}

struct ExtDir {
    inner: Arc<Inner>,
    dir: Inode,
    /// The next folder block, or the next inline area.
    next: u64,
    count: u64,
    inline: Vec<Vec<u8>>,
    queue: VecDeque<Raw>,
}

impl ExtDir {
    fn load(&mut self) -> Result<()> {
        let vol = &self.inner.vol;
        let data: Arc<[u8]> = if self.dir.is(flags::INLINE_DATA) {
            match self.inline.get(to_usize(self.next)?) {
                Some(area) => area.as_slice().into(),
                None => return Ok(()),
            }
        } else {
            match dir::block(vol, &self.dir, self.next)? {
                Some(data) => data,
                None => return Ok(()),
            }
        };
        let mut at = 0;
        while let Some(e) = dir::next_entry(vol, &data, &mut at)? {
            if e.name != b"." && e.name != b".." {
                self.queue.push_back(Raw {
                    inode: e.inode,
                    name: e.name.to_vec(),
                    file_type: e.file_type,
                });
            }
        }
        Ok(())
    }

    fn finished(&self) -> bool {
        self.queue.is_empty() && self.next >= self.count
    }
}

fn kind_of_byte(t: u8) -> NodeKind {
    match t {
        1 => NodeKind::File,
        2 => NodeKind::Directory,
        7 => NodeKind::Symlink,
        _ => NodeKind::Other,
    }
}

impl DirStream for ExtDir {
    fn next_batch(&mut self, out: &mut DirBatch, max: usize) -> Result<DirProgress> {
        let mut pushed = 0usize;
        let mut budget = DIR_BLOCKS_PER_CALL;
        while pushed < max {
            let Some(raw) = self.queue.pop_front() else {
                if self.next >= self.count || budget == 0 {
                    break;
                }
                budget = budget.saturating_sub(1);
                let loaded = self.load();
                self.next = self.next.saturating_add(1);
                if let Err(e) = loaded {
                    self.next = self.count;
                    self.queue.clear();
                    return Err(e);
                }
                continue;
            };
            let name = String::from_utf8_lossy(&raw.name);
            // A damaged inode leaves its entry listed without size and date.
            let inode = self.inner.vol.inode(raw.inode).ok().filter(|i| i.mode != 0);
            let kind = inode
                .as_ref()
                .map_or_else(|| kind_of_byte(raw.file_type), Inode::kind);
            let mut entry_flags = EntryFlags::EMPTY;
            if let Some(i) = inode.as_ref().filter(|_| kind == NodeKind::Symlink) {
                self.inner.remember(i.number, self.dir.number);
                entry_flags = self.inner.link_flags(self.dir.number, i);
            }
            out.push(DirEntry {
                node: NodeId(u64::from(raw.inode)),
                name: &name,
                kind,
                size: inode
                    .as_ref()
                    .filter(|_| kind != NodeKind::Directory)
                    .map(|i| i.size),
                resource_size: None,
                modified: inode.as_ref().map(|i| i.mtime),
                flags: entry_flags,
            });
            pushed = pushed.saturating_add(1);
        }
        Ok(if self.finished() {
            DirProgress::Done
        } else {
            DirProgress::More
        })
    }
}

/// The content of one file.
struct ExtFile {
    inner: Arc<Inner>,
    inode: Inode,
}

impl BlockSource for ExtFile {
    fn len(&self) -> u64 {
        self.inode.size
    }

    fn sector_size(&self) -> u32 {
        512
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        check_range(offset, buf.len(), self.len())?;
        self.inner.vol.read_blocks(&self.inode, offset, buf)
    }
}

impl FileSystem for Ext {
    fn info(&self) -> VolumeInfo {
        self.info.clone()
    }

    fn root(&self) -> NodeId {
        NodeId(u64::from(ROOT))
    }

    fn metadata(&self, node: NodeId) -> Result<Metadata> {
        let vol = &self.inner.vol;
        let inode = vol.node(node)?;
        let kind = inode.kind();
        let folder = self.inner.folder_of(inode.number);
        let link_target = if kind == NodeKind::Symlink {
            vol.link(&inode)
                .ok()
                .map(|b| String::from_utf8_lossy(&b).into_owned())
        } else {
            None
        };
        let attributes = xattr::list(vol, &inode).ok().map(|list| {
            let shown = list
                .iter()
                .filter(|a| !a.is_inline_data() && a.full_name().is_some());
            u32::try_from(shown.count()).unwrap_or(u32::MAX)
        });
        Ok(Metadata {
            node,
            kind,
            size: (kind != NodeKind::Directory).then_some(inode.size),
            resource_size: None,
            created: inode.crtime,
            modified: Some(inode.mtime),
            accessed: Some(inode.atime),
            flags: self.inner.link_flags(folder, &inode),
            link_target,
            finder_codes: None,
            owner: Some(Owner {
                user: inode.uid,
                group: inode.gid,
                mode: inode.mode,
            }),
            attributes,
            finder_info: None,
        })
    }

    fn lookup(&self, dir: NodeId, name: &str) -> Result<Option<NodeId>> {
        let folder = self.inner.folder(dir)?;
        if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\0']) {
            return Ok(None);
        }
        let vol = &self.inner.vol;
        let mut found = if name.len() > 255 {
            None
        } else {
            dir::find(vol, &folder, name.as_bytes())?
        };
        if found.is_none() && name.contains(char::REPLACEMENT_CHARACTER) {
            found = dir::find_lossy(vol, &folder, name)?;
        }
        if let Some(n) = found {
            self.inner.remember(n, folder.number);
        }
        Ok(found.map(|n| NodeId(u64::from(n))))
    }

    fn read_dir(&self, dir: NodeId) -> Result<Box<dyn DirStream>> {
        let folder = self.inner.folder(dir)?;
        let vol = &self.inner.vol;
        let (inline, count) = if folder.is(flags::INLINE_DATA) {
            let areas = dir::inline_areas(vol, &folder)?.1;
            let count = areas.len() as u64;
            (areas, count)
        } else {
            (Vec::new(), dir::blocks(vol, &folder)?)
        };
        Ok(Box::new(ExtDir {
            inner: Arc::clone(&self.inner),
            dir: folder,
            next: 0,
            count,
            inline,
            queue: VecDeque::new(),
        }))
    }

    fn extents(&self, node: NodeId, stream: Stream) -> Result<Vec<Extent>> {
        let vol = &self.inner.vol;
        let inode = vol.node(node)?;
        if inode.is_dir() {
            return Err(Error::IsADirectory { node: node.0 });
        }
        if !matches!(stream, Stream::Data) {
            return Err(Error::NoSuchStream { node: node.0 });
        }
        if inode.is(flags::INLINE_DATA)
            || inode.is_fast_link(&vol.sb)
            || !matches!(inode.kind(), NodeKind::File | NodeKind::Symlink)
        {
            return Ok(Vec::new());
        }
        let size = u64::from(vol.sb.block_size.max(1));
        let blocks = inode.size.div_ceil(size).min(1 << 32);
        let mut out: Vec<Extent> = Vec::new();
        let mut at = 0u64;
        let mut steps = 0usize;
        while at < blocks {
            steps = steps.saturating_add(1);
            if steps > MAX_RUNS {
                return Err(limit("file extents", MAX_RUNS as u64));
            }
            let run = map::map(vol, &inode, at)?;
            let len = run.len.min(blocks.saturating_sub(at));
            if let Some(disk) = run.disk {
                let offset = disk.saturating_mul(size);
                let len = len.saturating_mul(size);
                match out.last_mut() {
                    Some(last) if last.offset.saturating_add(last.len) == offset => {
                        last.len = last.len.saturating_add(len);
                    }
                    _ => out.push(Extent { offset, len }),
                }
            }
            at = at.saturating_add(len.max(1));
        }
        Ok(out)
    }

    fn allocation_map(&self, buckets: usize) -> Result<AllocationMap> {
        let vol = &self.inner.vol;
        let sb = &vol.sb;
        let size = u64::from(sb.block_size);
        let ratio = sb.cluster_ratio.max(1);
        let clusters = sb
            .blocks
            .saturating_sub(sb.first_data_block)
            .div_ceil(ratio);
        let buckets =
            to_usize((buckets.clamp(1, MAX_ALLOCATION_BUCKETS) as u64).min(clusters))?.max(1);
        let width = clusters.div_ceil(buckets as u64).max(1);
        let mut used = vec![0u64; buckets];
        let per = u64::from(sb.clusters_per_group);
        for g in 0..sb.groups {
            let group = vol.group(g)?;
            let base = g.saturating_mul(per);
            let count = per.min(clusters.saturating_sub(base));
            // An uninitialised bitmap: the group holds no file data yet.
            if group.flags & BLOCK_UNINIT != 0 {
                continue;
            }
            let bitmap = vol.block(group.block_bitmap)?;
            if sb.metadata_csum() {
                let mut c =
                    crc::crc32c(sb.csum_seed, bytes::slice(&bitmap, 0, to_usize(per / 8)?)?);
                if sb.desc_size < 64 {
                    c &= 0xFFFF;
                }
                if c != group.block_bitmap_csum {
                    return Err(bad_sum("ext block bitmap", g));
                }
            }
            for (i, &byte) in bitmap.iter().enumerate().take(to_usize(count.div_ceil(8))?) {
                if byte == 0 {
                    continue;
                }
                for bit in 0..8u32 {
                    let n = (i as u64).saturating_mul(8).saturating_add(u64::from(bit));
                    if n < count && byte & 1u8.wrapping_shl(bit) != 0 {
                        let at = base.saturating_add(n).checked_div(width).unwrap_or(0);
                        let slot = to_usize(at)?;
                        if let Some(u) = used.get_mut(slot) {
                            *u = u.saturating_add(1);
                        }
                    }
                }
            }
        }
        let density = used
            .iter()
            .map(|&u| {
                let scaled = u.saturating_mul(255).div_ceil(width);
                u8::try_from(scaled.min(255)).unwrap_or(255)
            })
            .collect();
        let len = clusters
            .checked_mul(ratio.saturating_mul(size))
            .ok_or_else(|| overflow("allocation size"))?;
        Ok(AllocationMap::new(
            sb.first_data_block.saturating_mul(size),
            len,
            density,
        ))
    }

    fn open(&self, node: NodeId, stream: Stream) -> Result<Arc<dyn BlockSource>> {
        let vol = &self.inner.vol;
        let inode = vol.node(node)?;
        if inode.is_dir() {
            return Err(Error::IsADirectory { node: node.0 });
        }
        if !matches!(stream, Stream::Data) {
            return Err(Error::NoSuchStream { node: node.0 });
        }
        match inode.kind() {
            NodeKind::Symlink => Ok(Arc::new(MemSource::new(vol.link(&inode)?))),
            NodeKind::File if inode.is(flags::ENCRYPT) => Err(encrypted()),
            NodeKind::File if inode.is(flags::INLINE_DATA) => {
                Ok(Arc::new(MemSource::new(vol.inline_data(&inode)?)))
            }
            NodeKind::File => Ok(Arc::new(ExtFile {
                inner: Arc::clone(&self.inner),
                inode,
            })),
            _ => Err(Error::NoSuchStream { node: node.0 }),
        }
    }

    fn xattrs(&self, node: NodeId) -> Result<Vec<XattrInfo>> {
        let vol = &self.inner.vol;
        let inode = vol.node(node)?;
        Ok(xattr::list(vol, &inode)?
            .iter()
            .filter(|a| !a.is_inline_data())
            .filter_map(|a| {
                Some(XattrInfo {
                    name: a.full_name()?,
                    size: a.value.len(),
                })
            })
            .collect())
    }

    /// POSIX ACLs come as the volume stores them, which is more compact than
    /// the form Linux hands to programs.
    fn read_xattr(&self, node: NodeId, name: &str, max: usize) -> Result<Option<Vec<u8>>> {
        let vol = &self.inner.vol;
        let inode = vol.node(node)?;
        let Some(found) = xattr::list(vol, &inode)?
            .into_iter()
            .find(|a| !a.is_inline_data() && a.full_name().as_deref() == Some(name))
        else {
            return Ok(None);
        };
        if found.value.len() > max as u64 {
            return Err(Error::Unsupported("extended attribute that large".into()));
        }
        Ok(Some(xattr::read(vol, &found.value)?))
    }

    fn identity(&self) -> Option<VolumeIdentity> {
        Some(self.identity)
    }
}
