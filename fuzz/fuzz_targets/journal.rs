// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Julian A. Loy.

//! Opens arbitrary bytes as an ext volume for writing, recovering whatever
//! journal they hold, and writes a few files through the journal.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    atlas_ext::write::probe::fuzz_session(data);
});
