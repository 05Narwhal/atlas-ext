# Changelog

## 26.1.1-a

- Licence: MPL-2.0 (26.1.0-a was published under GPL-3.0-or-later and stays under it, and is yanked). The version moves to 26.1.1-a so the new licence is on crates.io.

## 26.1.0-a

First release: the ext2/3/4 reader of Disk Atlas as its own crate.

- The casefold name fold moved into the new `atlas-casefold` crate (shared with `atlas-f2fs`); no change in behaviour.
- Writing, first part (not yet public): the block and inode allocator, `bigalloc` clusters included.
- Fixed: 1 KiB-block `bigalloc` volumes mount.
