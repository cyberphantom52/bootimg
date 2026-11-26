//! Extracting a cpio ramdisk to a directory and rebuilding it from that directory.
//!
//! Ownership, full modes, mtimes and device nodes cannot be represented by an
//! unprivileged host tree, so they are kept in a JSON file next to it.
//! Entries present there keep their metadata on rebuild; new files get root
//! ownership and 0644/0755 modes, unless an entry for them is added to the JSON.
//! Hardlinks are hardlinks on the host too.

mod extract;
mod rebuild;

pub use rebuild::tree_digest;

use serde::{Deserialize, Serialize};
use std::path::Path;

use bootimg::{
    compress::Compression,
    cpio::{S_IFDIR, S_IFLNK, S_IFMT, S_IFREG},
    ramdisk::{Kind, Node, Ramdisk},
};

use crate::cli::Result;

#[derive(Serialize, Deserialize)]
pub struct Metadata {
    pub compression: Compression,
    pub entries: Vec<EntryMeta>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EntryMeta {
    pub path: String,
    #[serde(with = "octal")]
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub mtime: u32,
    /// Device number of character and block devices.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rdev: Option<[u32; 2]>,
}

fn is_zero(value: &u32) -> bool {
    *value == 0
}

mod octal {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(mode: &u32, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&format!("{mode:o}"))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u32, D::Error> {
        let text = String::deserialize(deserializer)?;
        u32::from_str_radix(&text, 8)
            .map_err(|_| serde::de::Error::custom(format!("invalid octal mode {text:?}")))
    }
}

fn json(value: &impl Serialize) -> String {
    serde_json::to_string(value).expect("ramdisk metadata serializes")
}

impl Metadata {
    /// Pretty JSON with one entry per line, so diffs stay readable.
    pub fn to_json(&self) -> String {
        let mut out = format!(
            "{{\n  \"compression\": {},\n  \"entries\": [\n",
            json(&self.compression)
        );
        for (index, entry) in self.entries.iter().enumerate() {
            let separator = if index + 1 == self.entries.len() {
                ""
            } else {
                ","
            };
            out += &format!("    {}{separator}\n", json(entry));
        }
        out += "  ]\n}\n";
        out
    }
}

/// Device nodes, FIFOs and sockets, which are kept only in the metadata.
fn is_special(mode: u32) -> bool {
    !matches!(mode & S_IFMT, S_IFDIR | S_IFREG | S_IFLNK)
}

/// The permissions an entry gets on the host: its own, plus owner access.
fn host_mode(mode: u32) -> u32 {
    let owner = if mode & S_IFMT == S_IFDIR {
        0o700
    } else {
        0o600
    };
    (mode & 0o777) | owner
}

impl EntryMeta {
    fn of(path: &str, node: &Node) -> Self {
        let mode = node.kind.type_bits() | node.mode;
        Self {
            path: path.to_string(),
            mode,
            uid: node.uid,
            gid: node.gid,
            mtime: node.mtime,
            rdev: match node.kind {
                Kind::Special { rdev, .. } if matches!(mode & S_IFMT, 0o020000 | 0o060000) => {
                    Some([rdev.0, rdev.1])
                }
                _ => None,
            },
        }
    }

    /// A node of `kind` with this entry's metadata.
    fn node(&self, kind: Kind) -> Node {
        Node {
            kind,
            mode: self.mode & 0o7777,
            uid: self.uid,
            gid: self.gid,
            mtime: self.mtime,
        }
    }
}

/// Unpacks a ramdisk: `bytes` must be cpio (optionally compressed).
pub fn unpack(bytes: &[u8], root: &Path) -> Result<Metadata> {
    let ramdisk = Ramdisk::parse(bytes)?;
    extract::extract(&ramdisk, root)?;
    Ok(Metadata {
        compression: ramdisk.compression,
        entries: ramdisk
            .entries
            .iter()
            .map(|(path, node)| EntryMeta::of(path, node))
            .collect(),
    })
}

pub fn pack(root: &Path, metadata: &Metadata) -> Result<Vec<u8>> {
    let ramdisk = rebuild::rebuild(root, metadata)?;
    Ok(ramdisk.build(level(ramdisk.compression))?)
}

/// The tool packs as small as each format goes: gzip and LZ4 HC at their
/// highest levels, xz and lzma at their default preset.
fn level(compression: Compression) -> u32 {
    match compression {
        Compression::None => 0,
        Compression::Gzip => 9,
        Compression::Lz4Legacy | Compression::Lz4Frame => 12,
        Compression::Xz { .. } | Compression::Lzma => 6,
    }
}
