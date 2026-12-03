// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Julian A. Loy.

//! Opens arbitrary bytes as an ext volume for writing and changes folders as
//! the last bytes of the input say.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    atlas_ext::write::dir_probe::fuzz_dirs(data);
});
