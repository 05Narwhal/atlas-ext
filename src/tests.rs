// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

use super::test_image::{BLOCK, FIRST_TABLE, INODE_SIZE, Item, LABEL, MTIME, build};
use super::*;
use atlas_fs_core::error::Error;
use atlas_fs_core::fs::{DirBatch, JournalState, Timestamp};

fn mounted(items: &[Item]) -> Ext {
    mount(Arc::new(MemSource::new(build(items)))).expect("mount")
}

fn list(fs: &Ext, dir: NodeId) -> Vec<(String, NodeId, NodeKind, Option<u64>)> {
    let mut stream = fs.read_dir(dir).unwrap();
    let mut batch = DirBatch::default();
    let mut out = Vec::new();
    loop {
        batch.clear();
        let progress = stream.next_batch(&mut batch, 2).unwrap();
        out.extend(
            batch
                .iter()
                .map(|e| (e.name.to_owned(), e.node, e.kind, e.size)),
        );
        if progress == DirProgress::Done {
            return out;
        }
    }
}

fn read_all(source: &dyn BlockSource) -> Vec<u8> {
    let mut buf = vec![0u8; usize::try_from(source.len()).unwrap()];
    source.read_at(0, &mut buf).unwrap();
    buf
}

fn bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

fn tree() -> Vec<Item> {
    vec![
        Item::File("readme.txt", b"hello ext".to_vec()),
        Item::File("big.bin", bytes(20_000, 3)),
        Item::Dir(
            "Docs",
            vec![
                Item::File("Report.txt", bytes(3000, 9)),
                Item::File("empty", Vec::new()),
            ],
        ),
        Item::Link("short", "Docs/Report.txt"),
        Item::Link("dirlink", "Docs"),
    ]
}

#[test]
fn volume_info_and_identity() {
    let fs = mounted(&tree());
    let info = fs.info();
    assert_eq!(info.name.as_bytes(), LABEL);
    assert_eq!(info.format, Some("ext"));
    assert_eq!(fs.identity().unwrap().id, super::test_image::UUID);
}

#[test]
fn lists_root_and_subfolder_in_small_batches() {
    let fs = mounted(&tree());
    let mut root = list(&fs, fs.root());
    root.sort_by(|a, b| a.0.cmp(&b.0));
    let names: Vec<_> = root.iter().map(|r| r.0.as_str()).collect();
    assert_eq!(names, ["Docs", "big.bin", "dirlink", "readme.txt", "short"]);
    let find = |n: &str| root.iter().find(|r| r.0 == n).unwrap();
    assert_eq!(find("Docs").2, NodeKind::Directory);
    assert_eq!(find("big.bin").3, Some(20_000));
    assert_eq!(find("short").2, NodeKind::Symlink);
    let docs = list(&fs, find("Docs").1);
    assert_eq!(docs.len(), 2);
}

#[test]
fn reads_direct_and_indirect_files_exactly() {
    let fs = mounted(&tree());
    let big = fs.lookup(fs.root(), "big.bin").unwrap().unwrap();
    let source = fs.open(big, Stream::Data).unwrap();
    assert_eq!(read_all(&*source), bytes(20_000, 3));
    // A read that starts mid-block and crosses the direct/indirect boundary.
    let mut part = vec![0u8; 2500];
    source.read_at(11 * BLOCK as u64 + 100, &mut part).unwrap();
    assert_eq!(part, bytes(20_000, 3)[11 * BLOCK + 100..11 * BLOCK + 2600]);
    assert!(source.read_at(19_999, &mut [0u8; 2]).is_err());
    let docs = fs.lookup(fs.root(), "Docs").unwrap().unwrap();
    let empty = fs.lookup(docs, "empty").unwrap().unwrap();
    assert_eq!(fs.open(empty, Stream::Data).unwrap().len(), 0);
}

/// A sparse file: one block of data, then holes as far as the size says, across
/// the single and double indirect ranges. A zero pointer is a hole, not block 0
/// of the volume (found on a real mke2fs image; ext4-view 1.0.0 failed it).
#[test]
fn holes_under_indirect_blocks_read_as_zeros() {
    let mut image = build(&[Item::File("sparse", vec![7u8; BLOCK])]);
    // The first inode the builder hands out is 11. Raise its size to 300,000
    // bytes (293 blocks, past 12 direct + 256 indirect) with no blocks behind it.
    let size_at = FIRST_TABLE * BLOCK + 10 * INODE_SIZE + 4;
    image[size_at..size_at + 4].copy_from_slice(&300_000u32.to_le_bytes());
    let fs = mount(Arc::new(MemSource::new(image))).expect("mount");
    let node = fs.lookup(fs.root(), "sparse").unwrap().unwrap();
    let source = fs.open(node, Stream::Data).unwrap();
    assert_eq!(source.len(), 300_000);
    let data = read_all(&*source);
    assert!(data[..BLOCK].iter().all(|&b| b == 7));
    assert!(data[BLOCK..].iter().all(|&b| b == 0));
}

#[test]
fn metadata_symlinks_and_owner() {
    let fs = mounted(&tree());
    let link = fs.lookup(fs.root(), "short").unwrap().unwrap();
    let m = fs.metadata(link).unwrap();
    assert_eq!(m.kind, NodeKind::Symlink);
    assert_eq!(m.link_target.as_deref(), Some("Docs/Report.txt"));
    assert_eq!(
        read_all(&*fs.open(link, Stream::Data).unwrap()),
        b"Docs/Report.txt"
    );
    let dirlink = fs.lookup(fs.root(), "dirlink").unwrap().unwrap();
    assert!(
        fs.metadata(dirlink)
            .unwrap()
            .flags
            .contains(EntryFlags::LINKS_TO_DIRECTORY)
    );
    let file = fs.lookup(fs.root(), "readme.txt").unwrap().unwrap();
    let m = fs.metadata(file).unwrap();
    assert_eq!(m.size, Some(9));
    assert_eq!(m.modified, Some(Timestamp::from_unix(i64::from(MTIME), 0)));
    let owner = m.owner.unwrap();
    assert_eq!((owner.user, owner.group, owner.mode), (1000, 100, 0o100644));
}

#[test]
fn lookup_and_error_cases() {
    let fs = mounted(&tree());
    assert_eq!(fs.lookup(fs.root(), "nope").unwrap(), None);
    assert_eq!(fs.lookup(fs.root(), "a/b").unwrap(), None);
    let file = fs.lookup(fs.root(), "readme.txt").unwrap().unwrap();
    assert!(matches!(
        fs.lookup(file, "x"),
        Err(Error::NotADirectory { .. })
    ));
    assert!(matches!(
        fs.read_dir(file),
        Err(Error::NotADirectory { .. })
    ));
    assert!(matches!(
        fs.open(fs.root(), Stream::Data),
        Err(Error::IsADirectory { .. })
    ));
    assert!(matches!(
        fs.open(file, Stream::Resource),
        Err(Error::NoSuchStream { .. })
    ));
    for bogus in [999u64, u64::MAX] {
        assert!(matches!(
            fs.metadata(NodeId(bogus)),
            Err(Error::NotFound { .. })
        ));
    }
}

#[test]
fn scan_reaches_every_entry() {
    let fs = mounted(&tree());
    let mut count = 0;
    fs.scan(&mut |_| {
        count += 1;
        std::ops::ControlFlow::Continue(())
    })
    .unwrap();
    assert_eq!(count, 7);
}

#[test]
fn hostile_superblocks_fail_cleanly() {
    let good = build(&tree());
    // Not ext at all, bad block size, zero group counts, inode size past the
    // block, unknown incompatible features.
    let patches: [(usize, &[u8]); 6] = [
        (1024 + 0x38, &[0, 0]),
        (1024 + 0x18, &[0xFF, 0xFF, 0xFF, 0xFF]),
        (1024 + 0x20, &[0, 0, 0, 0]),
        (1024 + 0x28, &[0, 0, 0, 0]),
        (1024 + 0x58, &[0xFF, 0xFF]),
        (1024 + 0x60, &[0xFF, 0xFF, 0xFF, 0xFF]),
    ];
    for (at, patch) in patches {
        let mut image = good.clone();
        image[at..at + patch.len()].copy_from_slice(patch);
        assert!(
            mount(Arc::new(MemSource::new(image))).is_err(),
            "patch at {at:#x}"
        );
    }
    assert!(mount(Arc::new(MemSource::new(good[..1500].to_vec()))).is_err());
    assert!(mount(Arc::new(MemSource::new(bytes(70_000, 5)))).is_err());
}

#[test]
fn damaged_metadata_never_panics() {
    let good = build(&tree());
    // Flip one byte at a time across the metadata area, then walk what mounts.
    for at in (1024..14 * BLOCK).step_by(37) {
        let mut image = good.clone();
        image[at] ^= 0xFF;
        let Ok(fs) = mount(Arc::new(MemSource::new(image))) else {
            continue;
        };
        let mut queue = vec![fs.root()];
        let mut seen = 0;
        while let Some(dir) = queue.pop() {
            seen += 1;
            if seen > 50 {
                break;
            }
            let Ok(mut stream) = fs.read_dir(dir) else {
                continue;
            };
            let mut batch = DirBatch::default();
            for _ in 0..64 {
                batch.clear();
                let progress = stream.next_batch(&mut batch, 8);
                for e in batch.iter() {
                    let _ = fs.metadata(e.node);
                    if let Ok(src) = fs.open(e.node, Stream::Data) {
                        let mut buf = vec![0u8; 4096];
                        let n = usize::try_from(src.len()).unwrap_or(0).min(buf.len());
                        let _ = src.read_at(0, &mut buf[..n]);
                    }
                    if e.is_browsable() {
                        queue.push(e.node);
                    }
                }
                if !matches!(progress, Ok(DirProgress::More)) {
                    break;
                }
            }
        }
    }
}

use crate::hash;
use crate::test_image::{FIXTURES, fixture, pattern};
use atlas_casefold::fold;

fn open_fixture(name: &str) -> Ext {
    mount(Arc::new(MemSource::new(fixture(name)))).expect(name)
}

fn at(fs: &Ext, path: &str) -> Option<NodeId> {
    path.split('/')
        .try_fold(fs.root(), |dir, name| fs.lookup(dir, name).unwrap())
}

fn content(fs: &Ext, path: &str) -> Vec<u8> {
    let node = at(fs, path).unwrap_or_else(|| panic!("{path}"));
    read_all(&*fs.open(node, Stream::Data).unwrap())
}

/// Vectors from `debugfs -R "dx_hash -h <alg> -s 8a440107-1115-4fca-bfe1-5d24248ef9ba <name>"`.
#[test]
fn name_hashes_match_debugfs() {
    let seed = [0x0701_448a, 0xca4f_1511, 0x245d_e1bf, 0xbaf9_8e24];
    let long = "0123456789abcdef0123456789abcdef0123456789";
    let names = ["a", "hello.txt", "file-00042-xx", "Grüße", long];
    let want: [(u8, [(u32, u32); 5]); 3] = [
        (
            hash::LEGACY,
            [
                (0xe74b_53e2, 0),
                (0x65a0_5776, 0),
                (0xcb3d_6142, 0),
                (0x7bba_20ce, 0),
                (0xf613_e2ec, 0),
            ],
        ),
        (
            hash::HALF_MD4,
            [
                (0x6d32_b356, 0xb4eb_9955),
                (0xf973_ee44, 0xbe48_459f),
                (0x238f_1f78, 0xfd4f_37e5),
                (0xd742_ad58, 0xabaf_4f47),
                (0x9fc4_d594, 0x4be2_834a),
            ],
        ),
        (
            hash::TEA,
            [
                (0x0791_c6c8, 0xe25c_37a8),
                (0x5f88_61b8, 0x3ac2_2535),
                (0x9744_f3e4, 0xdad4_65f3),
                (0xb1bc_81b8, 0x6b35_f713),
                (0x938a_5dae, 0x289b_cbdd),
            ],
        ),
    ];
    for (version, values) in want {
        for (name, value) in names.iter().zip(values) {
            assert_eq!(
                hash::hash(version, seed, name.as_bytes()),
                Some(value),
                "{version} {name}"
            );
        }
    }
    // `dx_hash -c -e utf8`: the name is folded first (the same as for "strasse").
    assert_eq!(
        hash::hash(hash::HALF_MD4, seed, &fold("Straße".as_bytes())),
        Some((0x68e3_eb94, 0x85dd_e1a6))
    );
}

#[test]
fn folding_matches_equivalent_spellings() {
    // `debugfs dx_hash -c -e utf8` gives "etude" with and without a soft
    // hyphen this one hash: default ignorables are removed.
    let seed = [0x0701_448a, 0xca4f_1511, 0x245d_e1bf, 0xbaf9_8e24];
    for name in ["e\u{ad}tude", "etude", "E\u{ad}TUDE"] {
        assert_eq!(
            hash::hash(hash::HALF_MD4, seed, &fold(name.as_bytes())),
            Some((0x593b_f73c, 0x89d7_2814)),
            "{name}"
        );
    }
    assert_eq!(fold("Straße".as_bytes()), fold("STRASSE".as_bytes()));
    assert_eq!(
        fold("É\u{AD}tude".as_bytes()),
        fold("e\u{301}TUDE".as_bytes())
    );
    assert_eq!(fold(b"\xff\xfeA"), b"\xff\xfeA");
}

#[test]
fn kernel_made_volume_reads_back() {
    let fs = open_fixture("clean");
    assert_eq!(content(&fs, "tiny"), b"inline!");
    assert_eq!(content(&fs, "medium"), pattern(120, 3));
    assert_eq!(content(&fs, "dir/big"), pattern(40000, 1));
    assert_eq!(content(&fs, "todir/big"), pattern(40000, 1));
    let holes = content(&fs, "dir/holes");
    assert_eq!(holes.len(), 39 * 8192 + 1024);
    assert_eq!(holes[8192..9216], pattern(1024, 1));
    assert!(holes[1024..8192].iter().all(|&b| b == 0));
    let many = at(&fs, "many").unwrap();
    assert_eq!(list(&fs, many).len(), 300);
    for i in 0..300 {
        assert!(
            fs.lookup(many, &format!("entry-{i:04}")).unwrap().is_some(),
            "{i}"
        );
    }
    assert_eq!(fs.lookup(many, "entry-0300").unwrap(), None);
    let slow = fs.metadata(at(&fs, "slow").unwrap()).unwrap();
    assert_eq!(
        slow.link_target.unwrap(),
        format!("dir/{}big", "./".repeat(40))
    );
    let tiny = at(&fs, "tiny").unwrap();
    assert_eq!(
        fs.read_xattr(tiny, "user.note", 64).unwrap().unwrap(),
        b"hello"
    );
    assert_eq!(fs.xattrs(tiny).unwrap().len(), 1);
    let big = at(&fs, "dir/big").unwrap();
    assert_eq!(
        fs.read_xattr(big, "user.long", 4096).unwrap().unwrap(),
        pattern(600, 9)
    );
    assert!(!fs.extents(big, Stream::Data).unwrap().is_empty());
}

#[test]
fn unreplayed_journals_are_laid_over_the_volume() {
    let mut magic = vec![0xc0, 0x3b, 0x39, 0x98];
    magic.extend(pattern(2044, 7));
    for name in ["dirty3", "dirty4"] {
        let fs = open_fixture(name);
        assert!(
            matches!(
                fs.info().journal,
                Some(JournalState::Replayed {
                    stopped_early: false,
                    ..
                })
            ),
            "{name}"
        );
        assert_eq!(content(&fs, "dir/kept"), pattern(3000, 5), "{name}");
        assert_eq!(content(&fs, "dir/after"), b"after", "{name}");
        assert_eq!(content(&fs, "dir/magic"), magic, "{name}");
        assert_eq!(at(&fs, "many"), None, "{name}");
    }
    assert_eq!(content(&open_fixture("v2"), "file"), vec![b'A'; 1024]);
}

/// Metadata can be wrong anywhere: errors, never panics or hangs.
#[test]
fn flipped_bytes_never_panic() {
    for name in FIXTURES {
        let good = fixture(name);
        let used: Vec<usize> = (0..good.len()).filter(|&i| good[i] != 0).collect();
        for step in 0..200usize {
            let mut bad = good.clone();
            for k in 0..4 {
                let i = used[(step * 7919 + k * 104_729) % used.len()];
                bad[i] ^= 1 << ((step + k) % 8);
            }
            if let Ok(fs) = mount(Arc::new(MemSource::new(bad))) {
                crate::fuzz_seeds::exercise(&fs);
            }
        }
    }
}

#[test]
fn a_wrong_checksum_is_an_error() {
    let tiny = at(&open_fixture("clean"), "tiny").unwrap();
    let mut bad = fixture("clean");
    // The content of an inline file is part of its inode.
    let spot = bad
        .windows(7)
        .position(|w| w == b"inline!")
        .expect("inline file");
    bad[spot] ^= 1;
    let fs = mount(Arc::new(MemSource::new(bad))).unwrap();
    assert!(matches!(fs.metadata(tiny), Err(Error::Corrupt(_))));
}
