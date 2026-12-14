// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! One operation on a volume image through the writable mount, then our own
//! check. Writes to the image: use a copy.
//!
//! `fsop <image> rm <path>` | `fsop <image> ln <path> <folder> <name>` |
//! `fsop <image> lns <folder> <name> <target>` | `fsop <image> rmname <folder> <name>` |
//! `fsop <image> setx <path> <name> <value>` | `fsop <image> rmx <path> <name>`

#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::path::Path;
use std::sync::Arc;

use atlas_ext::{WriteOptions, mount_writable};
use atlas_fs_core::fs::{FileSystem, LinkKind, NewTimes, NodeId};
use atlas_fs_core::io::file::FileTarget;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let image = args.first().ok_or("fsop <image> <op> ...")?;
    let target = Arc::new(FileTarget::open(Path::new(image))?);
    let fs = mount_writable(target, WriteOptions::default())?;
    let find = |path: &str| -> Result<NodeId, Box<dyn std::error::Error>> {
        let mut node = fs.root();
        for part in path.split('/').filter(|p| !p.is_empty()) {
            node = fs.lookup(node, part)?.ok_or("no such path")?;
        }
        Ok(node)
    };
    let w = fs.writer().ok_or("no writer")?;
    let rest: Vec<&str> = args.iter().skip(1).map(String::as_str).collect();
    match rest.as_slice() {
        ["rm", path] => w.remove(find(path)?)?,
        ["ln", path, folder, name] => w.link(find(path)?, find(folder)?, name)?,
        ["setx", path, name, value] => {
            let bytes = value.as_bytes().to_vec();
            w.write_xattr(
                find(path)?,
                name,
                &mut std::io::Cursor::new(bytes.clone()),
                bytes.len() as u64,
                &mut |_| std::ops::ControlFlow::Continue(()),
            )?;
        }
        ["rmx", path, name] => w.remove_xattr(find(path)?, name)?,
        ["rmname", folder, name] => w.remove_name(find(folder)?, name)?,
        ["lns", folder, name, to] => {
            w.create_link(
                find(folder)?,
                name,
                to,
                LinkKind::Symlink { directory: false },
                &NewTimes::default(),
            )?;
        }
        _ => return Err("fsop <image> rm|ln|rmname|lns|setx|rmx ...".into()),
    }
    let report = w.check()?;
    eprintln!("check: {} problems", report.problems.len());
    for p in &report.problems {
        eprintln!("  {}", p.message);
    }
    w.close()?;
    Ok(())
}
