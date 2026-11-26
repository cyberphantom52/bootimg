//! A ramdisk as a tree: its compression and every path's node, read from and
//! written back to a (compressed) newc cpio archive.
//!
//! Reading resolves what the archive leaves to the kernel's unpacking: a later
//! entry for a path replaces an earlier one, and the names of a hardlinked file
//! become one file and links to it. Writing assigns inode numbers and puts a
//! hardlinked file's data on the first of its names.

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    Error, Result,
    compress::Compression,
    cpio::{self, S_IFDIR, S_IFLNK, S_IFMT, S_IFREG},
};

#[derive(Clone, Debug, PartialEq)]
pub struct Ramdisk {
    pub compression: Compression,
    /// Paths without a leading `/` or `./`; `""` is the root, present only if
    /// the archive has an entry for it. Sorted, so parents come before children.
    pub entries: BTreeMap<String, Node>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Node {
    pub kind: Kind,
    /// Permission bits, with setuid, setgid and sticky.
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Kind {
    Directory,
    File(Vec<u8>),
    Symlink(Vec<u8>),
    /// Another name for the file at this path. The file's node gives the
    /// metadata of all its names.
    Hardlink(String),
    /// A device node, FIFO or socket: its type bits and device number.
    Special {
        kind: u32,
        rdev: (u32, u32),
    },
}

impl Kind {
    /// The type bits of a cpio mode.
    pub fn type_bits(&self) -> u32 {
        match self {
            Self::Directory => S_IFDIR,
            Self::File(_) | Self::Hardlink(_) => S_IFREG,
            Self::Symlink(_) => S_IFLNK,
            Self::Special { kind, .. } => *kind,
        }
    }
}

impl Ramdisk {
    pub fn parse(data: &[u8]) -> Result<Self> {
        let compression = Compression::detect(data).ok_or(Error::Format(
            "a gzip, lz4, xz, lzma or uncompressed cpio ramdisk",
        ))?;
        let archive = cpio::parse(&compression.decompress(data)?)?;

        let mut latest: BTreeMap<String, cpio::Entry> = BTreeMap::new();
        for entry in archive {
            let path: Vec<&str> = entry
                .name
                .split('/')
                .filter(|part| !part.is_empty() && *part != ".")
                .collect();
            latest.insert(path.join("/"), entry);
        }

        // A hardlinked file's names share its inode; the first in path order is
        // the file, the others link to it.
        let mut files: BTreeMap<(u32, u32, u32), &str> = BTreeMap::new();
        let mut entries = BTreeMap::new();
        for (path, entry) in &latest {
            let kind = match entry.mode & S_IFMT {
                S_IFDIR => Kind::Directory,
                S_IFLNK => Kind::Symlink(entry.data.clone()),
                S_IFREG if entry.nlink > 1 => {
                    let key = (entry.ino, entry.dev_major, entry.dev_minor);
                    match files.get(&key) {
                        Some(file) => Kind::Hardlink(file.to_string()),
                        None => {
                            files.insert(key, path);
                            Kind::File(Vec::new())
                        }
                    }
                }
                S_IFREG => Kind::File(entry.data.clone()),
                kind => Kind::Special {
                    kind,
                    rdev: (entry.rdev_major, entry.rdev_minor),
                },
            };
            entries.insert(
                path.clone(),
                Node {
                    kind,
                    mode: entry.mode & 0o7777,
                    uid: entry.uid,
                    gid: entry.gid,
                    mtime: entry.mtime,
                },
            );
        }
        // The archive may carry a hardlinked file's data in any of its names.
        for entry in latest.values() {
            let key = (entry.ino, entry.dev_major, entry.dev_minor);
            if let Some(file) = files.get(&key)
                && !entry.data.is_empty()
                && entry.mode & S_IFMT == S_IFREG
                && entry.nlink > 1
            {
                entries.get_mut(*file).unwrap().kind = Kind::File(entry.data.clone());
            }
        }
        Ok(Self {
            compression,
            entries,
        })
    }

    /// The archive, compressed in its format at `level`, as
    /// [`Compression::compress`] takes it.
    pub fn build(&self, level: u32) -> Result<Vec<u8>> {
        self.compression
            .compress(&cpio::write(&self.archive()), level)
    }

    /// The archive's entries, in path order, inode numbers counting from
    /// 300000 as mkbootfs does.
    pub fn archive(&self) -> Vec<cpio::Entry> {
        let inodes: BTreeMap<&str, u32> = self
            .entries
            .keys()
            .enumerate()
            .map(|(index, path)| (path.as_str(), 300000 + index as u32))
            .collect();
        // How many names each hardlinked file has.
        let mut names: BTreeMap<&str, u32> = BTreeMap::new();
        for node in self.entries.values() {
            if let Kind::Hardlink(file) = &node.kind {
                *names.entry(file).or_insert(1) += 1;
            }
        }

        let mut written = BTreeSet::new();
        let mut archive = Vec::with_capacity(self.entries.len());
        for (path, node) in &self.entries {
            let (file, owner) = match &node.kind {
                Kind::Hardlink(file) => (file.as_str(), &self.entries[file]),
                _ => (path.as_str(), node),
            };
            let data = match &owner.kind {
                Kind::File(data) if written.insert(file) => data.clone(),
                Kind::Symlink(target) => target.clone(),
                _ => Vec::new(),
            };
            let (rdev_major, rdev_minor) = match owner.kind {
                Kind::Special { rdev, .. } => rdev,
                _ => (0, 0),
            };
            archive.push(cpio::Entry {
                name: if path.is_empty() {
                    ".".into()
                } else {
                    path.clone()
                },
                ino: inodes[file],
                mode: owner.kind.type_bits() | owner.mode,
                uid: owner.uid,
                gid: owner.gid,
                nlink: names.get(file).copied().unwrap_or(1),
                mtime: owner.mtime,
                rdev_major,
                rdev_minor,
                data,
                ..Default::default()
            });
        }
        archive
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, ino: u32, mode: u32, nlink: u32, data: &[u8]) -> cpio::Entry {
        cpio::Entry {
            name: name.into(),
            ino,
            mode,
            nlink,
            data: data.to_vec(),
            ..Default::default()
        }
    }

    #[test]
    fn hardlinks_and_replaced_paths_resolve_as_the_kernel_unpacks_them() {
        let archive = cpio::write(&[
            entry(".", 1, S_IFDIR | 0o755, 2, b""),
            entry("bin", 2, S_IFDIR | 0o751, 2, b""),
            // GNU cpio puts the data on the last name.
            entry("bin/b", 3, S_IFREG | 0o755, 2, b""),
            entry("bin/a", 3, S_IFREG | 0o755, 2, b"shared"),
            entry("./init", 4, S_IFREG | 0o750, 1, b"old"),
            entry("init", 5, S_IFREG | 0o750, 1, b"new"),
            cpio::Entry {
                rdev_major: 5,
                rdev_minor: 1,
                ..entry("dev/console", 6, 0o020600, 1, b"")
            },
        ]);
        let ramdisk = Ramdisk::parse(&Compression::Gzip.compress(&archive, 6).unwrap()).unwrap();
        let kinds: Vec<_> = ramdisk
            .entries
            .iter()
            .map(|(p, n)| (p.as_str(), &n.kind))
            .collect();
        assert_eq!(
            kinds,
            [
                ("", &Kind::Directory),
                ("bin", &Kind::Directory),
                ("bin/a", &Kind::File(b"shared".to_vec())),
                ("bin/b", &Kind::Hardlink("bin/a".into())),
                (
                    "dev/console",
                    &Kind::Special {
                        kind: 0o020000,
                        rdev: (5, 1)
                    }
                ),
                ("init", &Kind::File(b"new".to_vec())),
            ]
        );

        // Built back, the data goes on the first name and both share an inode.
        let rebuilt = Ramdisk::parse(&ramdisk.build(6).unwrap()).unwrap();
        assert_eq!(rebuilt, ramdisk);
        let entries = ramdisk.archive();
        assert_eq!(
            (entries[2].name.as_str(), &entries[2].data[..]),
            ("bin/a", &b"shared"[..])
        );
        assert_eq!((entries[2].ino, entries[2].nlink), (entries[3].ino, 2));
        assert!(entries[3].data.is_empty());
    }
}
