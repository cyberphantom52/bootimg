use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
};

use super::{EntryMeta, Metadata, host_mode, is_special};
use crate::cli::{Error, IoAt, Result};
use bootimg::{
    cpio::{S_IFDIR, S_IFLNK, S_IFMT, S_IFREG},
    ramdisk::{Kind, Node, Ramdisk},
};

/// Every path under `root`, parents before children, in sorted order.
fn walk(root: &Path) -> Result<Vec<(String, fs::Metadata)>> {
    fn visit(root: &Path, relative: &str, out: &mut Vec<(String, fs::Metadata)>) -> Result<()> {
        let directory = if relative.is_empty() {
            root.to_path_buf()
        } else {
            root.join(relative)
        };
        let mut names: Vec<_> = fs::read_dir(&directory)
            .at(&directory)?
            .map(|entry| Ok(entry.at(&directory)?.file_name()))
            .collect::<Result<_>>()?;
        names.sort();
        for name in names {
            let name = name
                .into_string()
                .map_err(|name| Error::NonUtf8Path(directory.join(name)))?;
            let path = if relative.is_empty() {
                name
            } else {
                format!("{relative}/{name}")
            };
            let metadata = fs::symlink_metadata(root.join(&path)).at(root.join(&path))?;
            let is_dir = metadata.is_dir();
            out.push((path.clone(), metadata));
            if is_dir {
                visit(root, &path, out)?;
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    visit(root, "", &mut out)?;
    Ok(out)
}

fn host_type(path: &Path, metadata: &fs::Metadata) -> Result<u32> {
    let kind = metadata.file_type();
    Ok(if kind.is_dir() {
        S_IFDIR
    } else if kind.is_symlink() {
        S_IFLNK
    } else if kind.is_file() {
        S_IFREG
    } else {
        return Err(Error::SpecialFile(path.to_path_buf()));
    })
}

fn contents(root: &Path, path: &str, kind: u32) -> Result<Vec<u8>> {
    let full = root.join(path);
    Ok(match kind {
        S_IFREG => fs::read(&full).at(&full)?,
        S_IFLNK => fs::read_link(&full)
            .at(&full)?
            .into_os_string()
            .into_encoded_bytes(),
        _ => Vec::new(),
    })
}

/// Reads the tree at `root` back into a ramdisk, with the metadata recorded
/// for each path. A recorded entry whose host permissions differ from those it
/// was extracted with takes the host's (it was chmod'ed). Names of one host
/// file become hardlinks to the first of them.
pub fn rebuild(root: &Path, metadata: &Metadata) -> Result<Ramdisk> {
    let recorded: HashMap<&str, &EntryMeta> = metadata
        .entries
        .iter()
        .map(|meta| (meta.path.as_str(), meta))
        .collect();
    let mut entries = BTreeMap::new();
    // The root and special files have no host file.
    for meta in &metadata.entries {
        if meta.path.is_empty() {
            entries.insert(meta.path.clone(), meta.node(Kind::Directory));
        } else if is_special(meta.mode) {
            let [major, minor] = meta.rdev.unwrap_or_default();
            let kind = Kind::Special {
                kind: meta.mode & S_IFMT,
                rdev: (major, minor),
            };
            entries.insert(meta.path.clone(), meta.node(kind));
        }
    }

    let mut files: HashMap<(u64, u64), String> = HashMap::new();
    for (path, host) in walk(root)? {
        let full = root.join(&path);
        let kind = match host_type(&full, &host)? {
            S_IFDIR => Kind::Directory,
            S_IFLNK => Kind::Symlink(contents(root, &path, S_IFLNK)?),
            _ if host.nlink() > 1 => match files.get(&(host.dev(), host.ino())) {
                Some(file) => Kind::Hardlink(file.clone()),
                None => {
                    files.insert((host.dev(), host.ino()), path.clone());
                    Kind::File(contents(root, &path, S_IFREG)?)
                }
            },
            _ => Kind::File(contents(root, &path, S_IFREG)?),
        };
        let permissions = host.permissions().mode() & 0o777;
        // A host symlink's permissions are always 0777, and can't be changed.
        let unchanged = |meta: &EntryMeta| {
            matches!(kind, Kind::Symlink(_)) || permissions == host_mode(meta.mode) & 0o777
        };
        let node = match recorded.get(path.as_str()) {
            Some(meta) if meta.mode & S_IFMT == kind.type_bits() && unchanged(meta) => {
                meta.node(kind)
            }
            Some(meta) => Node {
                mode: permissions,
                ..meta.node(kind)
            },
            None => {
                let mode = match kind {
                    Kind::Symlink(_) => 0o777,
                    Kind::Directory => 0o755,
                    _ if permissions & 0o111 != 0 => 0o755,
                    _ => 0o644,
                };
                Node {
                    kind,
                    mode,
                    uid: 0,
                    gid: 0,
                    mtime: 0,
                }
            }
        };
        entries.insert(path, node);
    }
    Ok(Ramdisk {
        compression: metadata.compression,
        entries,
    })
}

/// A digest of names, types, permissions and contents, for detecting edits.
pub fn tree_digest(root: &Path) -> Result<String> {
    let mut hasher = Sha256::new();
    for (path, metadata) in walk(root)? {
        let kind = host_type(&root.join(&path), &metadata)?;
        hasher.update(path.as_bytes());
        hasher.update([0]);
        hasher.update((kind | metadata.permissions().mode() & 0o7777).to_le_bytes());
        hasher.update(Sha256::digest(contents(root, &path, kind)?));
    }
    Ok(crate::cli::hex(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::ramdisk::{EntryMeta, extract::extract};
    use bootimg::{
        compress::Compression,
        cpio::{self, Entry},
    };

    #[test]
    fn rebuilding_keeps_recorded_metadata_and_picks_up_edits() {
        let entry = |name: &str, mode: u32, uid: u32, data: &[u8]| Entry {
            name: name.into(),
            mode,
            uid,
            nlink: 1,
            data: data.to_vec(),
            ..Default::default()
        };
        let link = |name: &str, data: &[u8]| Entry {
            ino: 9,
            nlink: 2,
            ..entry(name, S_IFREG | 0o755, 0, data)
        };
        let original = Ramdisk::parse(&cpio::write(&[
            entry("system", S_IFDIR | 0o755, 0, b""),
            entry("system/bin", S_IFDIR | 0o751, 2000, b""),
            entry("init", S_IFREG | 0o4750, 0, b"init"),
            entry("dev", S_IFDIR | 0o755, 0, b""),
            Entry {
                rdev_major: 5,
                rdev_minor: 1,
                ..entry("dev/console", 0o020600, 0, b"")
            },
            link("system/bin/toybox", b"toybox"),
            link("system/bin/ls", b""),
            entry("old", S_IFREG | 0o644, 0, b"gone"),
        ]))
        .unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        extract(&original, &root).unwrap();
        let metadata = Metadata {
            compression: Compression::None,
            entries: original
                .entries
                .iter()
                .map(|(path, node)| EntryMeta::of(path, node))
                .collect(),
        };
        let before = tree_digest(&root).unwrap();
        assert_eq!(rebuild(&root, &metadata).unwrap(), original);

        fs::remove_file(root.join("old")).unwrap();
        fs::write(root.join("system/bin/tool"), "#!/bin/sh\n").unwrap();
        fs::set_permissions(
            root.join("system/bin/tool"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        fs::set_permissions(root.join("system"), fs::Permissions::from_mode(0o750)).unwrap();
        assert_ne!(tree_digest(&root).unwrap(), before);

        let edited = rebuild(&root, &metadata).unwrap().entries;
        assert!(!edited.contains_key("old"));
        assert_eq!(edited["system"].mode, 0o750, "chmod is picked up");
        assert_eq!(edited["init"].mode, 0o4750, "setuid survives");
        assert_eq!(edited["system/bin"].uid, 2000);
        let tool = &edited["system/bin/tool"];
        assert_eq!((tool.mode, tool.uid), (0o755, 0));
        assert!(matches!(
            edited["dev/console"].kind,
            Kind::Special { rdev: (5, 1), .. }
        ));
    }
}
