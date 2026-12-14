// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Negative controls for our own check: a volume damaged in one known way
//! makes it say so, and the same volume undamaged is clean.

use std::io::Cursor;
use std::ops::ControlFlow;
use std::sync::Arc;

use atlas_fs_core::fs::Timestamp;
use atlas_fs_core::io::block::{BlockTarget, MemTarget};

use super::inode::WInode;
use super::ops;
use super::session::Session;
use crate::test_image::{fixture, pattern};

fn two_files() -> (Session, u32, u32) {
    let target = Arc::new(MemTarget::new(fixture("j1")));
    let mut s = Session::open(target as Arc<dyn BlockTarget>).expect("open");
    let now = Timestamp::from_unix(1_800_000_000, 0);
    let meta = ops::Meta {
        mode: 0o644,
        uid: 0,
        gid: 0,
    };
    let mut make = |name: &[u8], seed: u8| {
        let data = pattern(20_000, seed);
        ops::make_file(
            &mut s,
            ops::ROOT,
            name,
            data.len() as u64,
            &mut Cursor::new(data),
            &ops::Dates::default(),
            meta,
            &mut |_| ControlFlow::Continue(()),
            now,
        )
        .expect("make")
    };
    let a = make(b"a", 1);
    let b = make(b"b", 2);
    (s, a, b)
}

fn messages(s: &mut Session) -> Vec<String> {
    super::check::check(s)
        .expect("check")
        .problems
        .into_iter()
        .map(|p| p.message)
        .collect()
}

fn edit(s: &mut Session, number: u32, f: impl FnOnce(&mut WInode)) {
    s.run(|ctx, _| {
        let mut ino = WInode::load(ctx.vol, ctx.txn, number)?;
        f(&mut ino);
        ino.store(ctx.vol, ctx.txn)
    })
    .expect("damage");
}

#[test]
fn two_files_naming_one_block_are_found() {
    let (mut s, a, b) = two_files();
    assert!(messages(&mut s).is_empty());
    let from = s
        .run(|ctx, _| Ok(WInode::load(ctx.vol, ctx.txn, a)?.block().to_vec()))
        .expect("read");
    edit(&mut s, b, |ino| {
        ino.block_mut().expect("block").copy_from_slice(&from);
    });
    let found = messages(&mut s);
    assert!(
        found.iter().any(|m| m.contains("own the same block")),
        "{found:?}"
    );
}

#[test]
fn a_link_count_that_is_not_the_names_is_found() {
    let (mut s, a, _b) = two_files();
    edit(&mut s, a, |ino| ino.set_links(3).expect("links"));
    let found = messages(&mut s);
    assert!(
        found.iter().any(|m| m.contains("3 links, 1 names")),
        "{found:?}"
    );
}

#[test]
fn a_folder_with_the_wrong_link_count_is_found() {
    let (mut s, _a, _b) = two_files();
    edit(&mut s, ops::ROOT, |ino| ino.set_links(9).expect("links"));
    let found = messages(&mut s);
    assert!(
        found.iter().any(|m| m.contains("folder 2: 9 links")),
        "{found:?}"
    );
}
