// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! An ext volume mounted for writing: the reader's calls and the operations of
//! [`FileSystemWrite`] on one volume.
//!
//! The reader is replaced, not patched, after every change: its superblock,
//! free counts, identity and block cache are those of the moment it was
//! mounted. Writing marks it stale and the next read mounts it again.

use std::collections::HashMap;
use std::io::Read;
use std::ops::ControlFlow;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;

use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::fs::{
    AllocationMap, Allowed, CheckReport, DirBatch, DirProgress, DirStream, Extent, FileSystem,
    FileSystemWrite, LinkKind, Metadata, NewFile, NewTimes, NodeId, NodeKind, Owner, SetTimes,
    Stream, Timestamp, UnixMeta, VolumeIdentity, VolumeInfo, WriteSupport, XattrInfo,
};
use atlas_fs_core::io::block::{BlockSource, BlockTarget};

use crate::write::dir::Folder;
use crate::write::inode::WInode;
use crate::write::ops::{self, Change, Dates, Meta, ROOT, valid_name};
use crate::write::session::Session;
use crate::{Ext, mount};

/// What the volume's owner is when the caller names none.
const DEFAULT_FILE: u16 = 0o644;
const DEFAULT_DIR: u16 = 0o755;
/// Names remembered with the folder they were shown in.
const MAX_NAMES: usize = 1 << 20;

/// What a writable mount takes.
#[derive(Debug, Clone, Copy, Default)]
pub struct WriteOptions {}

struct State {
    /// `None` once the volume is closed.
    session: Option<Session>,
    reader: Arc<Ext>,
    /// A change was made since the reader was mounted.
    stale: bool,
}

/// Where each node was last seen: its folder and the name it showed.
type Names = HashMap<u64, (u32, String)>;

/// An ext volume mounted for writing.
pub struct ExtWrite {
    state: Arc<Mutex<State>>,
    info: Mutex<VolumeInfo>,
    names: Arc<Mutex<Names>>,
    target: Arc<dyn BlockTarget>,
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<ExtWrite>();
};

fn held<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn now() -> Timestamp {
    Timestamp::from_system_time(SystemTime::now())
}

/// Whether the volume in `source` may be written, by reading only: `Ok` when
/// [`mount_writable`] would open it (a journal that holds changes is applied
/// by the mount, so it is no reason here). The error says why not.
pub fn write_check(source: Arc<dyn BlockSource>) -> Result<()> {
    let sb = crate::superblock(&*source)?;
    let recovering = sb.has_incompat(crate::sb::incompat::RECOVER)
        && sb.has_compat(crate::sb::compat::HAS_JOURNAL)
        && sb.journal_inode != 0;
    if let Some(reason) = crate::write::refusal_with(&sb, recovering) {
        return Err(Error::Unsupported(reason.into()));
    }
    if sb.has_incompat(crate::sb::incompat::MMP) {
        crate::write::mmp::preflight(&*source, &sb)?;
    }
    // The list of unfinished deletions is finished by the mount: it must be
    // something that can be finished (a journal still to replay may change
    // it, so then the mount judges it).
    if !recovering && (sb.last_orphan != 0 || sb.has_ro(crate::sb::ro_compat::ORPHAN_PRESENT)) {
        crate::mount(Arc::clone(&source))?.orphan_list_finishable()?;
    }
    // The quota files are judged whole by the mount: so here.
    if !recovering {
        crate::write::quota::preflight(source)?;
    }
    Ok(())
}

/// Mounts the volume in `target` for writing. A journal that holds committed
/// transactions is replayed first, which is a write.
pub fn mount_writable(target: Arc<dyn BlockTarget>, _options: WriteOptions) -> Result<ExtWrite> {
    let session = Session::open(Arc::clone(&target))?;
    let source: Arc<dyn BlockSource> = Arc::clone(&target) as Arc<dyn BlockSource>;
    let reader = Arc::new(mount(source)?);
    let info = reader.info();
    Ok(ExtWrite {
        state: Arc::new(Mutex::new(State {
            session: Some(session),
            reader,
            stale: false,
        })),
        info: Mutex::new(info),
        names: Arc::new(Mutex::new(HashMap::new())),
        target,
    })
}

fn closed() -> Error {
    Error::ReadOnly {
        reason: "the volume was closed".into(),
    }
}

fn note(names: &Mutex<Names>, node: u64, dir: u32, name: &str) {
    let mut map = held(names);
    if map.len() >= MAX_NAMES && !map.contains_key(&node) {
        map.clear();
    }
    map.insert(node, (dir, name.to_owned()));
}

impl ExtWrite {
    /// The reader as of now: mounted again if a change was made since.
    fn reader_in(&self, st: &mut State) -> Result<Arc<Ext>> {
        if st.stale {
            let source: Arc<dyn BlockSource> = Arc::clone(&self.target) as Arc<dyn BlockSource>;
            let fresh = Arc::new(mount(source)?);
            *held(&self.info) = fresh.info();
            st.reader = fresh;
            st.stale = false;
        }
        Ok(Arc::clone(&st.reader))
    }

    /// Runs a read of the reader with the volume held still.
    fn read<T>(&self, f: impl FnOnce(&Ext) -> Result<T>) -> Result<T> {
        let mut st = held(&self.state);
        let reader = self.reader_in(&mut st)?;
        f(&reader)
    }

    /// Runs one change on the session; the reader is stale afterwards.
    fn change<T>(&self, f: impl FnOnce(&mut Session) -> Result<T>) -> Result<T> {
        let mut st = held(&self.state);
        st.stale = true;
        let session = st.session.as_mut().ok_or_else(closed)?;
        f(session)
    }

    /// The folder and the name that name `node`: where it was last shown, or
    /// for a folder what its `..` says.
    fn locate(&self, s: &mut Session, node: NodeId) -> Result<(u32, Vec<u8>)> {
        let number = u32::try_from(node.0).map_err(|_| Error::NotFound { node: node.0 })?;
        if number == ROOT {
            return Err(Error::InvalidName {
                reason: "the top folder cannot be changed".into(),
            });
        }
        let seen = held(&self.names).get(&node.0).cloned();
        s.run(|ctx, _| {
            if let Some((dir, name)) = seen {
                let folder = Folder::open(ctx, dir)?;
                if folder
                    .find(ctx, name.as_bytes())?
                    .is_some_and(|t| t.inode == number)
                {
                    return Ok((dir, name.into_bytes()));
                }
            }
            let ino = WInode::load(ctx.vol, ctx.txn, number)?;
            if ino.mode() & 0xF000 == 0x4000 {
                let parent = Folder::open(ctx, number)?.parent(ctx)?;
                let folder = Folder::open(ctx, parent)?;
                if let Some((name, _)) = folder
                    .entries(ctx)?
                    .into_iter()
                    .find(|(_, t)| t.inode == number)
                {
                    return Ok((parent, name));
                }
            }
            Err(Error::NotFound { node: node.0 })
        })
    }

    fn dir_number(parent: NodeId) -> Result<u32> {
        u32::try_from(parent.0).map_err(|_| Error::NotFound { node: parent.0 })
    }

    fn dates(times: &NewTimes) -> Dates {
        Dates {
            created: times.created,
            modified: times.modified,
        }
    }

    fn meta_of(unix: Option<UnixMeta>, owner: Option<Owner>, default_mode: u16) -> Meta {
        match (unix, owner) {
            (Some(u), _) => Meta {
                mode: u16::try_from(u.mode & UnixMeta::PERMISSIONS).unwrap_or(default_mode),
                uid: u.uid,
                gid: u.gid,
            },
            (None, Some(o)) => Meta {
                mode: o.mode & 0o7777,
                uid: o.user,
                gid: o.group,
            },
            (None, None) => Meta {
                mode: default_mode,
                uid: 0,
                gid: 0,
            },
        }
    }

    fn new_dir(&self, parent: NodeId, name: &str, times: &NewTimes, meta: Meta) -> Result<NodeId> {
        let bytes = valid_name(name)?;
        let dir = Self::dir_number(parent)?;
        let at = now();
        let made = self.change(|s| ops::make_dir(s, dir, bytes, &Self::dates(times), meta, at))?;
        note(&self.names, u64::from(made), dir, name);
        Ok(NodeId(u64::from(made)))
    }

    #[allow(clippy::too_many_arguments)]
    fn new_file(
        &self,
        parent: NodeId,
        name: &str,
        data: &mut dyn Read,
        len: u64,
        times: &NewTimes,
        meta: Meta,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<NodeId> {
        let bytes = valid_name(name)?;
        let dir = Self::dir_number(parent)?;
        let at = now();
        let dates = Self::dates(times);
        let made =
            self.change(|s| ops::make_file(s, dir, bytes, len, data, &dates, meta, progress, at))?;
        note(&self.names, u64::from(made), dir, name);
        Ok(NodeId(u64::from(made)))
    }

    fn touch(&self, node: NodeId, what: &Change) -> Result<()> {
        let number = Self::dir_number(node)?;
        let at = now();
        self.change(|s| ops::change(s, number, what, at))
    }
}

struct Listing {
    inner: Box<dyn DirStream>,
    dir: u32,
    state: Arc<Mutex<State>>,
    names: Arc<Mutex<Names>>,
}

impl DirStream for Listing {
    fn next_batch(&mut self, out: &mut DirBatch, max: usize) -> Result<DirProgress> {
        let from = out.len();
        let progress = {
            // Not while a commit is writing the folder's blocks.
            let _state = held(&self.state);
            self.inner.next_batch(out, max)?
        };
        for e in out.iter().skip(from) {
            note(&self.names, e.node.0, self.dir, e.name);
        }
        Ok(progress)
    }
}

impl FileSystem for ExtWrite {
    fn info(&self) -> VolumeInfo {
        held(&self.info).clone()
    }

    fn root(&self) -> NodeId {
        NodeId(u64::from(ROOT))
    }

    fn metadata(&self, node: NodeId) -> Result<Metadata> {
        self.read(|r| r.metadata(node))
    }

    fn lookup(&self, dir: NodeId, name: &str) -> Result<Option<NodeId>> {
        let found = self.read(|r| r.lookup(dir, name))?;
        if let (Some(n), Ok(d)) = (found, u32::try_from(dir.0)) {
            note(&self.names, n.0, d, name);
        }
        Ok(found)
    }

    fn read_dir(&self, dir: NodeId) -> Result<Box<dyn DirStream>> {
        let (inner, kind) = self.read(|r| Ok((r.read_dir(dir)?, r.metadata(dir)?.kind)))?;
        // A link to a folder lists another node's entries: remember none.
        let Ok(number) = u32::try_from(dir.0) else {
            return Ok(inner);
        };
        if kind != NodeKind::Directory {
            return Ok(inner);
        }
        Ok(Box::new(Listing {
            inner,
            dir: number,
            state: Arc::clone(&self.state),
            names: Arc::clone(&self.names),
        }))
    }

    fn extents(&self, node: NodeId, stream: Stream) -> Result<Vec<Extent>> {
        self.read(|r| r.extents(node, stream))
    }

    fn allocation_map(&self, buckets: usize) -> Result<AllocationMap> {
        self.read(|r| r.allocation_map(buckets))
    }

    fn open(&self, node: NodeId, stream: Stream) -> Result<Arc<dyn BlockSource>> {
        self.read(|r| r.open(node, stream))
    }

    fn xattrs(&self, node: NodeId) -> Result<Vec<XattrInfo>> {
        self.read(|r| r.xattrs(node))
    }

    fn read_xattr(&self, node: NodeId, name: &str, max: usize) -> Result<Option<Vec<u8>>> {
        self.read(|r| r.read_xattr(node, name, max))
    }

    fn identity(&self) -> Option<VolumeIdentity> {
        self.read(|r| Ok(r.identity())).ok().flatten()
    }

    fn writer(&self) -> Option<&dyn FileSystemWrite> {
        Some(self)
    }
}

impl FileSystemWrite for ExtWrite {
    fn write_support(&self, node: NodeId) -> WriteSupport {
        if held(&self.state).session.is_none() {
            return WriteSupport::none("the volume was closed");
        }
        let mut support = WriteSupport::all();
        support.unix = Allowed::Yes;
        support.links = Allowed::Yes;
        support.streams = Allowed::Yes;
        if node.0 == u64::from(ROOT) {
            let no = Allowed::No("the top folder cannot be changed".into());
            support.rename = no.clone();
            support.remove = no;
        }
        support
    }

    fn create_dir(&self, parent: NodeId, name: &str, times: &NewTimes) -> Result<NodeId> {
        self.new_dir(parent, name, times, Self::meta_of(None, None, DEFAULT_DIR))
    }

    fn create_dir_as(
        &self,
        parent: NodeId,
        name: &str,
        times: &NewTimes,
        owner: Owner,
    ) -> Result<NodeId> {
        let meta = Self::meta_of(None, Some(owner), DEFAULT_DIR);
        self.new_dir(parent, name, times, meta)
    }

    fn create_file(
        &self,
        parent: NodeId,
        name: &str,
        data: &mut dyn Read,
        len: u64,
        times: &NewTimes,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<NodeId> {
        let meta = Self::meta_of(None, None, DEFAULT_FILE);
        self.new_file(parent, name, data, len, times, meta, progress)
    }

    fn create_file_with(
        &self,
        parent: NodeId,
        name: &str,
        data: &mut dyn Read,
        spec: &NewFile,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<NodeId> {
        if !spec.holes.is_empty() {
            return Err(Error::unsupported("sparse files"));
        }
        if spec.compress == Some(true) {
            return Err(Error::unsupported("compressed files"));
        }
        let meta = Self::meta_of(spec.unix, None, DEFAULT_FILE);
        self.new_file(parent, name, data, spec.len, &spec.times, meta, progress)
    }

    fn overwrite(
        &self,
        node: NodeId,
        data: &mut dyn Read,
        len: u64,
        times: &NewTimes,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<()> {
        let number = Self::dir_number(node)?;
        let at = now();
        let dates = Dates {
            created: None,
            modified: times.modified,
        };
        self.change(|s| ops::replace_data(s, number, len, data, &dates, progress, at))
    }

    fn rename(&self, node: NodeId, new_parent: NodeId, new_name: &str) -> Result<()> {
        let to_name = valid_name(new_name)?;
        let to = Self::dir_number(new_parent)?;
        let at = now();
        self.change(|s| {
            let (from, from_name) = self.locate(s, node)?;
            ops::rename(s, from, &from_name, to, to_name, at)
        })?;
        note(&self.names, node.0, to, new_name);
        Ok(())
    }

    fn remove(&self, node: NodeId) -> Result<()> {
        let at = now();
        self.change(|s| {
            let (dir, name) = self.locate(s, node)?;
            ops::unlink(s, dir, &name, at)
        })?;
        held(&self.names).remove(&node.0);
        Ok(())
    }

    fn link(&self, node: NodeId, new_parent: NodeId, name: &str) -> Result<()> {
        let bytes = valid_name(name)?;
        let number = Self::dir_number(node)?;
        let to = Self::dir_number(new_parent)?;
        let at = now();
        self.change(|s| ops::link(s, number, to, bytes, at))
    }

    fn remove_name(&self, parent: NodeId, name: &str) -> Result<()> {
        let bytes = valid_name(name)?;
        let dir = Self::dir_number(parent)?;
        let at = now();
        self.change(|s| ops::unlink(s, dir, bytes, at))?;
        // No node is shown under this name any more.
        held(&self.names).retain(|_, (d, n)| !(*d == dir && n == name));
        Ok(())
    }

    fn create_link(
        &self,
        parent: NodeId,
        name: &str,
        target: &str,
        kind: LinkKind,
        times: &NewTimes,
    ) -> Result<NodeId> {
        if !matches!(kind, LinkKind::Symlink { .. }) {
            return Err(Error::unsupported("junctions"));
        }
        let bytes = valid_name(name)?;
        let dir = Self::dir_number(parent)?;
        let at = now();
        let meta = Self::meta_of(None, None, 0o777);
        let made = self.change(|s| {
            ops::make_symlink(
                s,
                dir,
                bytes,
                target.as_bytes(),
                &Self::dates(times),
                meta,
                at,
            )
        })?;
        note(&self.names, u64::from(made), dir, name);
        Ok(NodeId(u64::from(made)))
    }

    fn check_name(&self, parent: NodeId, name: &str) -> Result<()> {
        let bytes = valid_name(name)?;
        let dir = Self::dir_number(parent)?;
        let mut st = held(&self.state);
        let session = st.session.as_mut().ok_or_else(closed)?;
        session.run(|ctx, _| {
            let folder = Folder::open(ctx, dir)?;
            folder.check_vacant(ctx, bytes)
        })
    }

    fn write_xattr(
        &self,
        node: NodeId,
        name: &str,
        data: &mut dyn Read,
        len: u64,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<()> {
        let number = Self::dir_number(node)?;
        // The name and the size are judged before a byte is read: a value
        // that fits no block, or a name that is not kept, reads nothing.
        crate::write::xattr::split(name)?;
        let room = self.target.len().min(1 << 20);
        let most = u64::try_from(crate::write::xattr::MAX_VALUE).unwrap_or(0);
        if len > most || len > room {
            return Err(Error::NoSpace {
                needed: len,
                free: most.min(room),
                what: "attribute block full",
            });
        }
        let mut value = vec![0u8; crate::bytes::to_usize(len)?];
        data.read_exact(&mut value).map_err(|e| {
            Error::io(
                atlas_fs_core::error::IoContext::Read {
                    offset: 0,
                    len: value.len() as u64,
                },
                e,
            )
        })?;
        if progress(len).is_break() {
            return Err(Error::Cancelled);
        }
        let at = now();
        self.change(|s| crate::write::xattr::set(s, number, name, &value, at))
    }

    fn remove_xattr(&self, node: NodeId, name: &str) -> Result<()> {
        let number = Self::dir_number(node)?;
        let at = now();
        self.change(|s| crate::write::xattr::remove(s, number, name, at))
    }

    fn set_times(&self, node: NodeId, times: &SetTimes) -> Result<()> {
        let dates = Dates {
            created: times.created,
            modified: times.modified,
        };
        self.touch(node, &Change::Times(dates, times.accessed, times.changed))
    }

    fn set_mode(&self, node: NodeId, mode: u32) -> Result<()> {
        let bits = u16::try_from(mode & UnixMeta::PERMISSIONS).unwrap_or(0);
        self.touch(node, &Change::Mode(bits))
    }

    fn set_owner(&self, node: NodeId, uid: u32, gid: u32) -> Result<()> {
        self.touch(node, &Change::Owner(uid, gid))
    }

    fn check(&self) -> Result<CheckReport> {
        let mut st = held(&self.state);
        let session = st.session.as_mut().ok_or_else(closed)?;
        crate::write::check::check(session)
    }

    fn close(&self) -> Result<()> {
        let mut st = held(&self.state);
        st.stale = true;
        match st.session.take() {
            Some(s) => s.close(),
            None => Ok(()),
        }
    }
}
