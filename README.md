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
| Layout | 1 KiB and 4 KiB blocks, `flex_bg`, `meta_bg`, `64bit`, sparse superblocks |
| File data | extent trees (depth 0 to 2 exercised), unwritten extents, ext2/3 indirect blocks, holes, inline data |
| Folders | linear, htree (legacy, half-MD4 and TEA hashes, signed and unsigned), inline, casefold |
| Metadata | nanosecond and post-2038 times, xattrs in the inode and in blocks, fast and slow symbolic links |
| Integrity | `metadata_csum` (CRC32C) and `gdt_csum` checked on read |
| Journal | a volume that needs recovery is read through an in-memory JBD2 replay (checksums v2 and v3, revokes, escaped blocks); nothing is written |
| Disk strip | file extents and the allocation map |

Read by the code but not yet exercised on a real image: `bigalloc`, block sizes other than 1 and 4 KiB, `largedir`, attribute values in their own inodes, `mmp` and the orphan list.

Not supported: writing, encrypted files and folders, external journals, fast-commit replay, and volumes with incompatible features the crate does not know (they do not mount). POSIX ACLs are returned in their on-disk form.

## Safety on hostile input

Every length, offset, count and block number from the volume is validated; parsers return errors and never panic. `fuzz/` holds a `cargo-fuzz` target that mounts arbitrary bytes and reads everything reachable.

## How it was verified

`examples/walk.rs` prints a manifest of a volume (names, kinds, sizes, content hashes, link targets, attributes, modes) and looks every name up again. It matches the Linux kernel's view on images made by `mke2fs` with the default ext4 features, 1 KiB blocks, ext2, ext3, `uninit_bg`, without `64bit`, `inline_data`, `meta_bg`, every directory hash, and an unreplayed journal; and matches the source tree on a casefold volume. Name hashes are checked against `debugfs`.

## Licence

GPL-3.0-or-later. The case folding table in `src/casefold_table.rs` is generated from the Unicode data files, Copyright (c) Unicode, Inc., under the Unicode License.
