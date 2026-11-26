use std::{
    collections::HashSet,
    ffi::OsStr,
    fs,
    os::unix::{
        ffi::OsStrExt,
        fs::{PermissionsExt, symlink},
    },
    path::Path,
};

use super::host_mode;
use crate::cli::{IoAt, Result};
use bootimg::{
    cpio::{S_IFDIR, S_IFREG},
    ramdisk::{Kind, Ramdisk},
};

/// Writes the ramdisk's tree under `root`, which must not exist. The root's
/// own entry and special files exist only in the metadata.
pub fn extract(ramdisk: &Ramdisk, root: &Path) -> Result<()> {
    fs::create_dir(root).at(root)?;
    let mut symlinks: HashSet<&str> = HashSet::new();
    let mut directories = Vec::new();
    let mut links = Vec::new();
    for (path, node) in &ramdisk.entries {
        if path.is_empty() || matches!(node.kind, Kind::Special { .. }) {
            continue;
        }
        if path.split('/').any(|part| part == "..") {
            eprintln!("warning: skipping {path:?}, which escapes the ramdisk root");
            continue;
        }
        // Writing through a symlink could land outside the tree.
        if let Some(link) = ancestors(path).find(|a| symlinks.contains(*a)) {
            eprintln!("warning: not extracting {path:?}: its parent {link:?} is a symlink");
            continue;
        }
        let target = root.join(path);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).at(parent)?;
        }
        match &node.kind {
            Kind::Directory => {
                fs::create_dir_all(&target).at(&target)?;
                directories.push((target, node.mode));
            }
            Kind::File(data) => {
                fs::write(&target, data).at(&target)?;
                let mode = fs::Permissions::from_mode(host_mode(S_IFREG | node.mode));
                fs::set_permissions(&target, mode).at(&target)?;
            }
            Kind::Symlink(link) => {
                symlink(OsStr::from_bytes(link), &target).at(&target)?;
                symlinks.insert(path);
            }
            Kind::Hardlink(file) => links.push((root.join(file), target)),
            Kind::Special { .. } => unreachable!(),
        }
    }
    for (file, link) in links {
        fs::hard_link(&file, &link).at(&link)?;
    }
    // Directory modes last, so read-only directories don't block their contents.
    for (path, mode) in directories.into_iter().rev() {
        let mode = fs::Permissions::from_mode(host_mode(S_IFDIR | mode));
        fs::set_permissions(&path, mode).at(&path)?;
    }
    Ok(())
}

fn ancestors(path: &str) -> impl Iterator<Item = &str> {
    path.match_indices('/').map(|(index, _)| &path[..index])
}

#[cfg(test)]
mod tests {
    use super::*;
    use bootimg::cpio::{self, Entry, S_IFLNK};
    use std::os::unix::fs::MetadataExt;

    fn entry(name: &str, mode: u32, data: &[u8]) -> Entry {
        Entry {
            name: name.into(),
            mode,
            nlink: 1,
            data: data.to_vec(),
            ..Default::default()
        }
    }

    #[test]
    fn extracts_links_and_keeps_out_what_the_host_cannot_hold() {
        let link = |name: &str, data: &[u8]| Entry {
            ino: 7,
            nlink: 2,
            ..entry(name, S_IFREG | 0o644, data)
        };
        let ramdisk = Ramdisk::parse(&cpio::write(&[
            entry(".", S_IFDIR | 0o755, b""),
            entry("bin", S_IFDIR | 0o751, b""),
            entry("bin/init", S_IFREG | 0o750, b"init"),
            link("bin/a", b""),
            link("bin/b", b"shared"),
            entry("sh", S_IFLNK | 0o777, b"/system/bin/sh"),
            entry("sh/escape", S_IFREG | 0o644, b"x"),
            entry("../escape", S_IFREG | 0o644, b"x"),
            Entry {
                rdev_major: 5,
                rdev_minor: 1,
                ..entry("console", 0o020600, b"")
            },
        ]))
        .unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        extract(&ramdisk, &root).unwrap();

        let metadata = |path: &str| fs::symlink_metadata(root.join(path)).unwrap();
        assert_eq!(metadata("bin").mode() & 0o777, 0o751);
        assert_eq!(metadata("bin/init").mode() & 0o777, 0o750);
        assert_eq!(fs::read(root.join("bin/b")).unwrap(), b"shared");
        assert_eq!(metadata("bin/a").ino(), metadata("bin/b").ino());
        assert_eq!(
            fs::read_link(root.join("sh")).unwrap(),
            Path::new("/system/bin/sh")
        );
        assert!(!root.join("console").exists());
        assert!(!tmp.path().join("escape").exists());
    }
}
