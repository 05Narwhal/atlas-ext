// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The name hashes of htree folders. Every variant is checked against
//! `debugfs`'s `dx_hash` (see the tests).

/// `s_hash_seed` when the volume has none.
const DEFAULT_SEED: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];

pub(crate) const LEGACY: u8 = 0;
pub(crate) const HALF_MD4: u8 = 1;
pub(crate) const TEA: u8 = 2;
/// Added to the three above when names hash as unsigned bytes.
pub(crate) const UNSIGNED: u8 = 3;

fn widen(byte: u8, unsigned: bool) -> u32 {
    if unsigned {
        u32::from(byte)
    } else {
        i32::from(byte.cast_signed()).cast_unsigned()
    }
}

/// Packs up to `N` words of `msg`, padding with its length.
fn pack<const N: usize>(msg: &[u8], unsigned: bool) -> [u32; N] {
    let len = u32::try_from(msg.len()).unwrap_or(u32::MAX);
    let mut pad = len | (len << 8);
    pad |= pad << 16;
    let mut out = [pad; N];
    for (word, chunk) in out.iter_mut().zip(msg.chunks(4)) {
        let mut v = pad;
        for &b in chunk {
            v = widen(b, unsigned).wrapping_add(v << 8);
        }
        *word = v;
    }
    out
}

fn half_md4(buf: &mut [u32; 4], x: [u32; 8]) {
    fn f(x: u32, y: u32, z: u32) -> u32 {
        z ^ (x & (y ^ z))
    }
    fn g(x: u32, y: u32, z: u32) -> u32 {
        (x & y).wrapping_add((x ^ y) & z)
    }
    fn h(x: u32, y: u32, z: u32) -> u32 {
        x ^ y ^ z
    }
    let [mut a, mut b, mut c, mut d] = *buf;
    let [x0, x1, x2, x3, x4, x5, x6, x7] = x;
    macro_rules! round {
        ($fun:ident, $k:expr, $a:ident $b:ident $c:ident $d:ident, $x:expr, $s:expr) => {
            $a = $a
                .wrapping_add($fun($b, $c, $d))
                .wrapping_add($x.wrapping_add($k))
                .rotate_left($s);
        };
    }
    const K2: u32 = 0x5A82_7999;
    const K3: u32 = 0x6ED9_EBA1;
    round!(f, 0, a b c d, x0, 3);
    round!(f, 0, d a b c, x1, 7);
    round!(f, 0, c d a b, x2, 11);
    round!(f, 0, b c d a, x3, 19);
    round!(f, 0, a b c d, x4, 3);
    round!(f, 0, d a b c, x5, 7);
    round!(f, 0, c d a b, x6, 11);
    round!(f, 0, b c d a, x7, 19);
    round!(g, K2, a b c d, x1, 3);
    round!(g, K2, d a b c, x3, 5);
    round!(g, K2, c d a b, x5, 9);
    round!(g, K2, b c d a, x7, 13);
    round!(g, K2, a b c d, x0, 3);
    round!(g, K2, d a b c, x2, 5);
    round!(g, K2, c d a b, x4, 9);
    round!(g, K2, b c d a, x6, 13);
    round!(h, K3, a b c d, x3, 3);
    round!(h, K3, d a b c, x7, 9);
    round!(h, K3, c d a b, x2, 11);
    round!(h, K3, b c d a, x6, 15);
    round!(h, K3, a b c d, x1, 3);
    round!(h, K3, d a b c, x5, 9);
    round!(h, K3, c d a b, x0, 11);
    round!(h, K3, b c d a, x4, 15);
    for (slot, v) in buf.iter_mut().zip([a, b, c, d]) {
        *slot = slot.wrapping_add(v);
    }
}

fn tea(buf: &mut [u32; 4], [a, b, c, d]: [u32; 4]) {
    let [mut x, mut y, ..] = *buf;
    let mut sum = 0u32;
    for _ in 0..16 {
        sum = sum.wrapping_add(0x9E37_79B9);
        x = x.wrapping_add(
            (y << 4).wrapping_add(a) ^ y.wrapping_add(sum) ^ (y >> 5).wrapping_add(b),
        );
        y = y.wrapping_add(
            (x << 4).wrapping_add(c) ^ x.wrapping_add(sum) ^ (x >> 5).wrapping_add(d),
        );
    }
    let [p, q, ..] = buf;
    *p = p.wrapping_add(x);
    *q = q.wrapping_add(y);
}

fn legacy(name: &[u8], unsigned: bool) -> u32 {
    let (mut h0, mut h1) = (0x12a3_fe2du32, 0x37ab_e8f9u32);
    for &byte in name {
        let mut h = h1.wrapping_add(h0 ^ widen(byte, unsigned).wrapping_mul(7_152_373));
        if h & 0x8000_0000 != 0 {
            h = h.wrapping_sub(0x7fff_ffff);
        }
        h1 = h0;
        h0 = h;
    }
    h0 << 1
}

/// The `(major, minor)` hash of `name`; `None` for a version this reader
/// does not compute (SipHash, used with encryption).
pub(crate) fn hash(version: u8, seed: [u32; 4], name: &[u8]) -> Option<(u32, u32)> {
    let unsigned = version >= UNSIGNED;
    let kind = if unsigned {
        version.saturating_sub(UNSIGNED)
    } else {
        version
    };
    let mut buf = if seed == [0; 4] { DEFAULT_SEED } else { seed };
    let (major, minor) = match kind {
        LEGACY => (legacy(name, unsigned), 0),
        HALF_MD4 => {
            let mut at = 0;
            while let Some(rest) = name.get(at..).filter(|r| !r.is_empty()) {
                half_md4(&mut buf, pack(rest, unsigned));
                at = at.saturating_add(32.min(rest.len()));
            }
            (buf[1], buf[2])
        }
        TEA => {
            let mut at = 0;
            while let Some(rest) = name.get(at..).filter(|r| !r.is_empty()) {
                tea(&mut buf, pack(rest, unsigned));
                at = at.saturating_add(16.min(rest.len()));
            }
            (buf[0], buf[1])
        }
        _ => return None,
    };
    let mut major = major & !1;
    // The all-ones value marks the end of a folder stream.
    if major == 0x7fff_ffff << 1 {
        major = (0x7fff_ffff - 1) << 1;
    }
    Some((major, minor))
}
