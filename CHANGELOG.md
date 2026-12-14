# Changelog

## 26.1.0-a

First release: the ext2/3/4 reader of Disk Atlas as its own crate.

- The casefold name fold moved into the new `atlas-casefold` crate (shared with `atlas-f2fs`); no change in behaviour.
- Writing, first part (not yet public): the block and inode allocator, `bigalloc` clusters included.
- Fixed: 1 KiB-block `bigalloc` volumes mount.
