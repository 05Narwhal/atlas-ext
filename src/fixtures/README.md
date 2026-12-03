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
