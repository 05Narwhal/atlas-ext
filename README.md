# atlas-ext

Read ext2, ext3 and ext4 volumes in pure Rust, with no kernel driver, no mounting and no `unsafe`. Part of the [Disk Atlas](https://disk-atlas.julianloy.com/docs) family; it implements the `FileSystem` trait of `atlas-fs-core`.

## Quick start

```rust,no_run
use std::sync::Arc;
use atlas_fs_core::fs::FileSystem;
use atlas_fs_core::io::file::FileSource;

let source = Arc::new(FileSource::open("volume.img".as_ref())?);
let volume = atlas_ext::mount(source)?;
println!("{}", volume.info().name);
# Ok::<(), atlas_fs_core::error::Error>(())
```

## Features

| Area | Supported |
|---|---|
| Layout | 1 KiB and 4 KiB blocks, `flex_bg`, `meta_bg`, `64bit`, sparse superblocks, `bigalloc` clusters |
| File data | extent trees (depth 0 to 2 exercised), unwritten extents, ext2/3 indirect blocks, holes, inline data |
| Folders | linear, htree (legacy, half-MD4 and TEA hashes, signed and unsigned), inline, casefold |
| Metadata | nanosecond and post-2038 times, xattrs in the inode and in blocks, fast and slow symbolic links |
| Integrity | `metadata_csum` (CRC32C) and `gdt_csum` checked on read |
| Journal | a volume that needs recovery is read through an in-memory JBD2 replay (checksums v2 and v3, revokes, escaped blocks); nothing is written |
| Disk strip | file extents and the allocation map |

Read by the code but not yet exercised on a real image: block sizes other than 1 and 4 KiB, `largedir`, attribute values in their own inodes, and `mmp`.

Writing is being built: the block and inode allocator is in the crate and tested, but there is no public write API yet.

Not supported: encrypted files and folders, external journals, fast-commit replay, and volumes with incompatible features the crate does not know (they do not mount). POSIX ACLs are returned in their on-disk form.

## Safety on hostile input

Every length, offset, count and block number from the volume is validated; parsers return errors and never panic. `fuzz/` holds `cargo-fuzz` targets that mount arbitrary bytes and read everything reachable, and that open them for writing and drive the allocator.

## How it was verified

`examples/walk.rs` prints a manifest of a volume (names, kinds, sizes, content hashes, link targets, attributes, modes) and looks every name up again. It matches the Linux kernel's view on images made by `mke2fs` with the default ext4 features, 1 KiB blocks, ext2, ext3, `uninit_bg`, without `64bit`, `inline_data`, `meta_bg`, `bigalloc`, every directory hash, and an unreplayed journal; and matches the source tree on a casefold volume. Name hashes are checked against `debugfs`.

The allocator is checked with `examples/alloc_probe.rs` (feature `test-util`) on images made by `mke2fs`: default ext4 with 1 KiB and 4 KiB blocks, `meta_bg`, without `flex_bg`, without `64bit`, `uninit_bg`, `sparse_super2`, ext2, ext3, `bigalloc` with 4 KiB and 64 KiB clusters, and inode tables that were never zeroed. After writing every bitmap that was not there yet, and after thousands of allocations and frees, `e2fsck -fn` finds nothing and `dumpe2fs` shows the same free ranges; blocks taken and kept are exactly the ones missing from them.

The folder writer (`examples/dir_probe.rs`, feature `test-util`; crate-private until the operations land) is checked on images made by `mke2fs -d` and `e2fsck -fyD`: ext4 with 1 KiB and 4 KiB blocks, without `metadata_csum`, ext2, ext3, `inline_data`, without `filetype`, `bigalloc` (64 KiB and 8 KiB clusters), the `tea`, `legacy` and unsigned hash versions, `large_dir`, and a folder filled until it is full. After thousands of creates and removals (names of 1 to 240 bytes, folders made inside folders), `e2fsck -fn` finds nothing, not even its "could be optimised" hints, and a Linux kernel that mounts the result finds every name. A kernel also writes into the changed folders (creates, removes, a new subfolder) with a clean `e2fsck` afterwards. Casefold folders were checked against a kernel with `CONFIG_UNICODE` (Kali's stock kernel in QEMU): it reads our folder, finds each name in another case, refuses a second name that folds equal, and writes into it.

## Install

```toml
[dependencies]
atlas-ext = "26.1.0-a"
```

Versions follow `26.MAJOR.MINOR-STAGE`: the year, the major and minor version, and a stage letter (`a` alpha, `b` beta, `s` stable). Cargo treats a stage suffix as a pre-release, so name the version exactly as above.

## Licence

GPL-3.0-or-later. The case folding table lives in `atlas-casefold`; it is generated from the Unicode data files, Copyright (c) Unicode, Inc., under the Unicode License.

The journal writer (`src/write/journal.rs`, `session.rs`; crate-private until the operations land) writes one JBD2 transaction per commit in ordered mode (file data first, then the revoke blocks, the descriptor blocks with the copies, the journal superblock, the commit block, the checkpoint, the empty journal), with a flush between the steps, and sets `needs_recovery` for the span of a session. A journal left by a cut (or by a kernel) is applied before anything is written. It was checked on journals with no features, v3 checksums with a 64-bit journal, and 1 KiB and 4 KiB blocks: every operation (create, fill, overwrite, shrink, remove, rename, move, a folder growing an index) was cut at every write in three ways (the writes fail, are lost silently, or the first is torn by a sector), about 7 000 images kept; after journal replay by `e2fsck` every one passes `e2fsck -fn` with no message, and a Linux kernel mounted a sample read-write (which replays the log), read every file and found the volume clean. A volume without a journal has its "cleanly unmounted" flag down while it is written and is refused until checked; after a cut `e2fsck -fn` never finds a block in use that the bitmap calls free (space is marked used first when it is taken, and given back last), and `e2fsck -fy` repairs the rest. The one exposure a journal cannot cover: the 1 KiB primary superblock lies over two sectors and is rewritten in place for the recovery flag; a tear between them leaves a checksum that does not match (the kernel has the same exposure). `e2fsck` then takes the backup superblock, which exists on every volume with more than one group.

Replacing a file's data (`src/write/orphan.rs`, `ops.rs`): the new bytes are written into a nameless inode on the orphan list of the superblock (`s_last_orphan`; the Linux kernel and `e2fsck -fy` both finish that list, measured also on volumes with the `orphan_file` feature), one transaction swaps the two block maps, and the inode that now holds the old data is freed. A cancel, a failing source or a cut before the swap leaves the file as it was. Opening a volume for writing finishes whatever is on that list, and whatever a crashed kernel left in the orphan file (`src/orphan_file.rs`): each block's magic and checksum are checked (the checksum chains the volume's seed over the file's inode number, its generation and the block's number on disk, measured on `mke2fs` 1.47.4 images and accepted by `e2fsck` and the kernel on a slot set by hand), every entry must be a used inode of the user range, a regular file with no links, and none named twice; a hostile list is refused with the image untouched. The finished slot is emptied and the block's checksum rewritten in the transaction that frees the inode, and `orphan_present` goes with the last entry.

Removing a file that does not fit one transaction takes its last name out and puts it on the orphan list in one step, then cuts it down while it is listed: a cut leaves a nameless file the next open finishes, never a shorter file that still has its name. Removing an item gives back its block of external attributes (one owner fewer, the block freed with the last owner; values kept in inodes of their own are refused). Hard links (`link`, `remove_name`: files, symbolic links, devices; not folders; 65 000 names at most), symbolic links (`create_link`: below 60 bytes in the inode, otherwise one block of its own, zeroed after the target, never inline) and their removal are checked with `e2fsck -fn` and the kernel (`stat` shows one inode and the link count, `readlink` the target).

Multi-mount protection (`src/write/mmp.rs`): opening a volume with `mmp` for writing checks the block (magic, checksum), refuses a volume being checked by fsck, waits twice the interval plus a second when the sequence is not clean (a sequence that moves means a live writer: refused; one that stays is a dead writer: taken over), writes a sequence of its own and waits again to see nobody else did, keeps the block fresh once per interval while it writes, and puts the clean value back at close. Intervals above 30 seconds are refused. Measured on `mke2fs` 1.47.4 images and against a kernel mount (our open is refused while the kernel holds the volume; the kernel reads what we wrote).

Quotas (`src/write/quota.rs`): on a volume with the `quota` feature (user, group and, with `project`, project quotas) every change is charged in the quota files inside the transaction that makes it. At commit, every inode the transaction stored, took or freed is compared with how it was (in use by the inode bitmap, owner, group, project, `i_blocks`), and the differences are added to the entries of the ids concerned; a new id gets an entry in a leaf with room, or a new leaf and new tree nodes at the end of the file, which grows in the same transaction. Charged are the root folder and every inode from `s_first_ino`, except the quota files and the orphan file. An entry that falls to zero is kept (as `e2fsck` accepts); limits are not enforced (the program writes as the volume's administrator). New items in a folder that hands its project on (`PROJINHERIT`) take its project id, folders the flag too, and an item of another project is not moved or linked into it, as on Linux. Each quota file is judged whole before anything is written (magic, version, block count, every pointer inside the file, no node reached twice, every entry on its id's path, leaf counts, the list of leaves with room), and the check compares every entry with the usage worked out from the inodes. The format was measured on `mke2fs` 1.47.4 and kernel-written images; `e2fsck -fn` judges the counts but not the tree, so the tree is also checked by letting a kernel add ids to a tree this code grew.
