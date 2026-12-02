# Test images

4 MiB ext volumes with 1 KiB blocks, made with mke2fs 1.47.2 and packed as zstd-compressed runs of their non-zero sectors. Their files hold a fixed pattern (`test_image::pattern`).

- `clean`: ext4 with `inline_data`, no journal, filled by the Linux kernel: a hashed folder of 300 entries, an inline file, a file with holes, symbolic links, extended attributes.
- `dirty4`: ext4 copied while mounted (journal checksums v3, not yet replayed).
- `dirty3`: ext3 with `data=journal`, copied while mounted (no journal checksums, an escaped block, deletions).
- `v2`: one transaction written by `debugfs` (`journal_open -c -v 2`) that rewrites the only block of `/file`.
