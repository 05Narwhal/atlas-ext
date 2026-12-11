# Test images

4 MiB ext volumes with 1 KiB blocks, made with mke2fs 1.47.2 or 1.47.4 and packed as zstd-compressed runs of their non-zero sectors. Their files hold a fixed pattern (`test_image::pattern`).

- `clean`: ext4 with `inline_data`, no journal, filled by the Linux kernel: a hashed folder of 300 entries, an inline file, a file with holes, symbolic links, extended attributes.
- `dirty4`: ext4 copied while mounted (journal checksums v3, not yet replayed).
- `dirty3`: ext3 with `data=journal`, copied while mounted (no journal checksums, an escaped block, deletions).
- `v2`: one transaction written by `debugfs` (`journal_open -c -v 2`) that rewrites the only block of `/file`.
- `groups`: ext4 with sixteen small block groups, several with no bitmaps written yet, for the allocator.
- `cluster`: the same with `bigalloc` (4 KiB clusters), where the superblock is not in the first block of its group.
- `plain`: block groups without any metadata checksum, so the fuzzer can change the structures the allocator reads.
- `ind`: ext2 with 1 KiB blocks and four groups: block maps, for the file writer.
- `k4`: ext4 with 4 KiB blocks and no journal.
- `inl`: ext4 with `inline_data` and 256-byte inodes, 1 KiB blocks.
- `nft`: ext4 without the `filetype` byte in its entries.
- `cf`: ext4 with `casefold`; the empty folder `/cf` was marked by `debugfs`.
- `j3`, `j1`, `j4k`: clean volumes with a journal, for the write side (files made by `mke2fs -d`). `j3`: ext4, 1 KiB blocks, journal checksums v3, 64-bit journal. `j1`: ext3, 1 KiB blocks, journal without features. `j4k`: ext4, 4 KiB blocks, 16 MiB, journal v3 and 64-bit.
- `p2`, `p4`: the same files on volumes with no journal: ext2 and ext4 without `has_journal` (1 KiB blocks), for the write side.
- `j8`, `p8`: 24 MiB, three groups (the second holds the backup superblock), 1 KiB blocks, `metadata_csum`; `j8` has a journal (v3), `p8` has none. A torn primary superblock is recoverable on these (`e2fsck` takes the backup), unlike on the one-group images above.
- `ofc`: 16 MiB, 4 KiB blocks, `orphan_file` (32 KiB) with a journal; what a crashed kernel leaves: the file `/f` (inode 13, 20 000 bytes) is unlinked, has no links, and sits in slot 0 of the orphan file with `orphan_present` set (made with `debugfs`, the slot's checksum from the measured formula; `e2fsck` reads it as "Clearing orphaned inode 13" and a mount of the kernel finishes it). `/g` stays.
- `mmp`: 16 MiB, 4 KiB blocks, `mmp` with an update interval of 1 second and a clean sequence; `/g` is 3 000 bytes. The block's layout and checksum were measured on it and on a block the kernel wrote.
