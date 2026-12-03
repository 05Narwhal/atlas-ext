# atlas-ext

Read ext2, ext3 and ext4 volumes in pure Rust, with no kernel driver, no mounting and no `unsafe`. Part of the [Disk Atlas](https://disk-atlas.julianloy.com/docs) family; it implements the `FileSystem` trait of `atlas-fs-core`.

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

Read by the code but not yet exercised on a real image: block sizes other than 1 and 4 KiB, `largedir`, attribute values in their own inodes, `mmp` and the orphan list.

Writing is being built: the block and inode allocator is in the crate and tested, but there is no public write API yet.

Not supported: encrypted files and folders, external journals, fast-commit replay, and volumes with incompatible features the crate does not know (they do not mount). POSIX ACLs are returned in their on-disk form.

## Safety on hostile input

Every length, offset, count and block number from the volume is validated; parsers return errors and never panic. `fuzz/` holds `cargo-fuzz` targets that mount arbitrary bytes and read everything reachable, and that open them for writing and drive the allocator.

## How it was verified

`examples/walk.rs` prints a manifest of a volume (names, kinds, sizes, content hashes, link targets, attributes, modes) and looks every name up again. It matches the Linux kernel's view on images made by `mke2fs` with the default ext4 features, 1 KiB blocks, ext2, ext3, `uninit_bg`, without `64bit`, `inline_data`, `meta_bg`, `bigalloc`, every directory hash, and an unreplayed journal; and matches the source tree on a casefold volume. Name hashes are checked against `debugfs`.

The allocator is checked with `examples/alloc_probe.rs` (feature `test-util`) on images made by `mke2fs`: default ext4 with 1 KiB and 4 KiB blocks, `meta_bg`, without `flex_bg`, without `64bit`, `uninit_bg`, `sparse_super2`, ext2, ext3, `bigalloc` with 4 KiB and 64 KiB clusters, and inode tables that were never zeroed. After writing every bitmap that was not there yet, and after thousands of allocations and frees, `e2fsck -fn` finds nothing and `dumpe2fs` shows the same free ranges; blocks taken and kept are exactly the ones missing from them.

The folder writer (`examples/dir_probe.rs`, feature `test-util`; crate-private until the operations land) is checked on images made by `mke2fs -d` and `e2fsck -fyD`: ext4 with 1 KiB and 4 KiB blocks, without `metadata_csum`, ext2, ext3, `inline_data`, without `filetype`, `bigalloc` (64 KiB and 8 KiB clusters), the `tea`, `legacy` and unsigned hash versions, `large_dir`, and a folder filled until it is full. After thousands of creates and removals (names of 1 to 240 bytes, folders made inside folders), `e2fsck -fn` finds nothing, not even its "could be optimised" hints, and a Linux kernel that mounts the result finds every name. A kernel also writes into the changed folders (creates, removes, a new subfolder) with a clean `e2fsck` afterwards. Casefold folders were checked against a kernel with `CONFIG_UNICODE` (Kali's stock kernel in QEMU): it reads our folder, finds each name in another case, refuses a second name that folds equal, and writes into it.

## Licence

GPL-3.0-or-later. The case folding table in `src/casefold_table.rs` is generated from the Unicode data files, Copyright (c) Unicode, Inc., under the Unicode License.
