// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Multi-mount protection through the public mount: a clean volume is taken
//! and given back, a volume in use is refused or taken over by the protocol's
//! rules, and a hostile block is refused with the bytes unchanged. The
//! protocol waits (twice the interval, never under 5 seconds, plus one), so
//! these tests take their time and run side by side.

use std::sync::Arc;
use std::time::Duration;

use atlas_fs_core::fs::FileSystem;
use atlas_fs_core::io::block::{BlockSource, BlockTarget, MemSource, MemTarget};

use crate::crc::crc32c;
use crate::test_image::fixture;
use crate::{WriteOptions, mount_writable};

const CLEAN: u32 = 0xFF4D_4D50;

fn where_is(image: &[u8]) -> (usize, crate::sb::Superblock) {
    let sb = crate::superblock(&MemSource::new(image.to_vec())).expect("sb");
    (
        usize::try_from(sb.mmp_block * u64::from(sb.block_size)).expect("at"),
        sb,
    )
}

fn sequence(image: &[u8]) -> u32 {
    let (at, _) = where_is(image);
    u32::from_le_bytes(image[at + 4..at + 8].try_into().unwrap())
}

/// The block with `seq`, the checksum made right.
fn with_seq(image: &[u8], seq: u32) -> Vec<u8> {
    let (at, sb) = where_is(image);
    let mut out = image.to_vec();
    out[at + 4..at + 8].copy_from_slice(&seq.to_le_bytes());
    let sum = crc32c(sb.csum_seed, &out[at..at + 0x3FC]);
    out[at + 0x3FC..at + 0x400].copy_from_slice(&sum.to_le_bytes());
    out
}

fn open(image: Vec<u8>) -> (Arc<MemTarget>, crate::Result<crate::ExtWrite>) {
    let target = Arc::new(MemTarget::new(image));
    let fs = mount_writable(
        Arc::clone(&target) as Arc<dyn BlockTarget>,
        WriteOptions::default(),
    );
    (target, fs)
}

#[test]
fn a_clean_volume_is_taken_and_given_back() {
    let image = fixture("mmp");
    assert_eq!(sequence(&image), CLEAN);
    let (target, fs) = open(image.clone());
    let fs = fs.expect("a clean volume opens");
    // While it is held the sequence is a number of ours, and the block is sound.
    let held = target.snapshot();
    assert_ne!(sequence(&held), CLEAN);
    assert!(sequence(&held) < CLEAN);
    let (at, sb) = where_is(&held);
    assert_eq!(
        u32::from_le_bytes(held[at + 0x3FC..at + 0x400].try_into().unwrap()),
        crc32c(sb.csum_seed, &held[at..at + 0x3FC])
    );
    let w = fs.writer().expect("writer");
    w.create_dir(fs.root(), "d", &atlas_fs_core::fs::NewTimes::default())
        .expect("write");
    w.close().expect("close");
    assert_eq!(sequence(&target.snapshot()), CLEAN, "given back at close");
    // The volume is whole.
    let again = mount_writable(
        Arc::new(MemTarget::new(target.snapshot())) as Arc<dyn BlockTarget>,
        WriteOptions::default(),
    )
    .expect("opens again");
    drop(again);
}

#[test]
fn a_volume_whose_holder_died_is_taken_over_after_the_wait() {
    let stale = with_seq(&fixture("mmp"), 0x1234_5678);
    let (target, fs) = open(stale);
    let fs = fs.expect("a sequence that does not move is stale");
    fs.writer().expect("writer").close().expect("close");
    assert_eq!(sequence(&target.snapshot()), CLEAN);
}

#[test]
fn a_volume_that_is_being_checked_is_refused_with_the_bytes_untouched() {
    let image = with_seq(&fixture("mmp"), 0xE24D_4D50);
    let (target, fs) = open(image.clone());
    assert!(fs.is_err());
    assert_eq!(target.snapshot(), image);
    let source = Arc::new(MemSource::new(image)) as Arc<dyn BlockSource>;
    assert!(crate::write_check(source).is_err());
}

#[test]
fn a_volume_a_live_writer_holds_is_refused() {
    let image = with_seq(&fixture("mmp"), 0x0000_0042);
    let (_, sb) = where_is(&image);
    let target = Arc::new(MemTarget::new(image));
    // Another system keeps the block moving while we wait.
    let other = Arc::clone(&target);
    let mover = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(2));
        let (at, sb) = where_is(&other.snapshot());
        let mut block = vec![0u8; 0x400];
        other.read_at(at as u64, &mut block).unwrap();
        block[4..8].copy_from_slice(&0x0000_0043u32.to_le_bytes());
        let sum = crc32c(sb.csum_seed, &block[..0x3FC]);
        block[0x3FC..].copy_from_slice(&sum.to_le_bytes());
        other.write_at(at as u64, &block).unwrap();
    });
    let _ = sb;
    let fs = mount_writable(
        Arc::clone(&target) as Arc<dyn BlockTarget>,
        WriteOptions::default(),
    );
    mover.join().unwrap();
    assert!(fs.is_err(), "a volume whose sequence moves is not ours");
    assert_eq!(sequence(&target.snapshot()), 0x43, "and we wrote nothing");
}

#[test]
fn a_hostile_block_is_refused_with_the_bytes_untouched() {
    let original = fixture("mmp");
    let (at, _) = where_is(&original);
    let mut bad_sum = original.clone();
    bad_sum[at + 0x3FC] ^= 1;
    let mut bad_magic = original.clone();
    bad_magic[at] ^= 1;
    let mut far = original.clone();
    // s_mmp_block past the volume (the superblock checksum made right is not
    // needed: the checksum is what is judged first, so patch it too).
    far[1024 + 0x168..1024 + 0x170].copy_from_slice(&u64::MAX.to_le_bytes());
    for (what, image) in [("checksum", bad_sum), ("magic", bad_magic), ("block", far)] {
        let (target, fs) = open(image.clone());
        assert!(fs.is_err(), "{what}");
        assert_eq!(target.snapshot(), image, "{what}: the image changed");
        let source = Arc::new(MemSource::new(image)) as Arc<dyn BlockSource>;
        assert!(crate::write_check(source).is_err(), "{what}: preflight");
    }
}

#[test]
fn the_block_is_kept_fresh_while_a_session_goes_on() {
    use crate::write::session::Session;
    let target = Arc::new(MemTarget::new(fixture("mmp")));
    let mut s = Session::open(Arc::clone(&target) as Arc<dyn BlockTarget>).expect("open");
    let first = sequence(&target.snapshot());
    // The interval of this volume is one second.
    std::thread::sleep(Duration::from_millis(1300));
    s.run(|_, _| Ok(())).expect("an operation");
    let image = target.snapshot();
    assert_eq!(sequence(&image), first + 1, "the sequence moved on");
    let (at, sb) = where_is(&image);
    assert_eq!(
        u32::from_le_bytes(image[at + 0x3FC..at + 0x400].try_into().unwrap()),
        crc32c(sb.csum_seed, &image[at..at + 0x3FC])
    );
    // Somebody else writes the block: the next tick says no, and the session is over.
    let stolen = with_seq(&image, 0x77);
    target
        .write_at(at as u64, &stolen[at..at + 0x400])
        .expect("steal");
    std::thread::sleep(Duration::from_millis(1300));
    assert!(
        s.run(|_, _| Ok(())).is_err(),
        "a stolen volume is not written on"
    );
    assert!(s.run(|_, _| Ok(())).is_err(), "and the session stays over");
    s.close().expect("close");
    assert_eq!(
        sequence(&target.snapshot()),
        0x77,
        "the thief's number is left alone"
    );
}
