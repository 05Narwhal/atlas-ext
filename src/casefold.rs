// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Julian A. Loy.

//! Name folding for casefold folders: canonical decomposition, full case
//! folding and removal of default ignorables, then canonical ordering.

use crate::casefold_table::{CLASSES, FOLD, IGNORABLE};

fn ignorable(cp: u32) -> bool {
    IGNORABLE
        .binary_search_by(|&(lo, hi)| {
            if hi < cp {
                std::cmp::Ordering::Less
            } else if lo > cp {
                std::cmp::Ordering::Greater
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

fn class(c: char) -> u8 {
    let cp = u32::from(c);
    let after = CLASSES.partition_point(|&(lo, _, _)| lo <= cp);
    after
        .checked_sub(1)
        .and_then(|i| CLASSES.get(i))
        .filter(|&&(_, hi, _)| cp <= hi)
        .map_or(0, |&(_, _, class)| class)
}

/// Appends the jamo of a precomposed Hangul syllable; false for other code points.
fn hangul(cp: u32, out: &mut Vec<char>) -> bool {
    let Some(s) = cp.checked_sub(0xAC00).filter(|&s| s < 11_172) else {
        return false;
    };
    let tail = s % 28;
    // `s` is below 11 172: nothing here can overflow.
    #[allow(clippy::arithmetic_side_effects)]
    let parts = [
        Some(0x1100 + s / 588),
        Some(0x1161 + (s % 588) / 28),
        (tail != 0).then(|| 0x11A7 + tail),
    ];
    out.extend(parts.into_iter().flatten().filter_map(char::from_u32));
    true
}

/// The folded form of `name`. Names that are not UTF-8 are compared as they
/// are, which is what ext4 does with them outside its strict mode.
pub(crate) fn fold(name: &[u8]) -> Vec<u8> {
    let Ok(text) = std::str::from_utf8(name) else {
        return name.to_vec();
    };
    if text.is_ascii() {
        return name.to_ascii_lowercase();
    }
    let mut out: Vec<char> = Vec::with_capacity(text.len());
    for c in text.chars() {
        let cp = u32::from(c);
        if ignorable(cp) || hangul(cp, &mut out) {
            continue;
        }
        match FOLD.binary_search_by_key(&cp, |&(k, _)| k) {
            Ok(i) => out.extend(FOLD.get(i).map_or("", |&(_, s)| s).chars()),
            Err(_) => out.push(c),
        }
    }
    // Canonical ordering: combining marks between two starters, by class.
    for run in out.split_mut(|&c| class(c) == 0) {
        run.sort_by_key(|&c| class(c));
    }
    out.into_iter().collect::<String>().into_bytes()
}
