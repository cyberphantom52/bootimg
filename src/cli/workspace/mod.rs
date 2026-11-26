//! Unpacking images into editable workspaces and packing them back.
//!
//! A workspace holds `image.json` (the image's editable metadata: headers,
//! tables, or a vbmeta image's vbmeta), `avb.json` (an AVB footer, when present),
//! one file per image component, expanded ramdisks and decompiled device trees. Unpack records a
//! hash of everything it writes; pack rebuilds only what changed and otherwise
//! reuses the original bytes, so an untouched workspace repacks to an identical
//! image.

mod device_trees;
mod pack;
mod ramdisks;
mod unpack;
mod vbmeta;

pub use pack::{PackOptions, pack};
pub use unpack::unpack;

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use crate::cli::{Error, IoAt, Result, ramdisk, sha256_hex};

const STATE_DIR: &str = ".bootimg";

/// The workspace name of a vendor_boot image's ramdisk.
pub fn vendor_ramdisk_file(header_version: u32, index: usize) -> String {
    if header_version == 3 {
        "vendor_ramdisk".into()
    } else {
        format!("vendor_ramdisk.{index}")
    }
}

/// The workspace name of a DTBO image's device tree.
fn dtbo_file(index: usize) -> String {
    format!("dtbo.{index}.dtb")
}

#[derive(Default, Serialize, Deserialize)]
struct State {
    source: String,
    /// Hash of every file and ramdisk tree as unpack wrote it.
    hashes: BTreeMap<String, String>,
}

pub struct Workspace {
    dir: PathBuf,
    state: State,
}

impl Workspace {
    fn open(dir: &Path) -> Result<Self> {
        let path = dir.join(STATE_DIR).join("state.json");
        let state = fs::read(&path).map_err(|_| Error::NotAWorkspace(dir.to_path_buf()))?;
        Ok(Self {
            dir: dir.to_path_buf(),
            state: serde_json::from_slice(&state).map_err(|source| Error::Json { path, source })?,
        })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn write(&mut self, name: &str, data: &[u8]) -> Result<()> {
        let path = self.path(name);
        fs::write(&path, data).at(&path)?;
        self.state.hashes.insert(name.into(), sha256_hex(data));
        Ok(())
    }

    fn write_json<T: Serialize>(&mut self, name: &str, value: &T) -> Result<()> {
        let mut json = serde_json::to_string_pretty(value).expect("workspace metadata serializes");
        json.push('\n');
        self.write(name, json.as_bytes())
    }

    fn read(&self, name: &str) -> Result<Vec<u8>> {
        let path = self.path(name);
        fs::read(&path).at(&path)
    }

    fn read_optional(&self, name: &str) -> Result<Option<Vec<u8>>> {
        self.exists(name).then(|| self.read(name)).transpose()
    }

    fn read_json<T: DeserializeOwned>(&self, name: &str) -> Result<T> {
        serde_json::from_slice(&self.read(name)?).map_err(|source| Error::Json {
            path: self.path(name),
            source,
        })
    }

    fn exists(&self, name: &str) -> bool {
        self.path(name).symlink_metadata().is_ok()
    }

    fn recorded(&self, name: &str) -> bool {
        self.state.hashes.contains_key(name)
    }

    /// The hash of a file, or of a ramdisk tree for names ending in `/`.
    fn current_hash(&self, name: &str) -> Result<Option<String>> {
        if !self.exists(name) {
            return Ok(None);
        }
        Ok(Some(match name.strip_suffix('/') {
            Some(tree) => ramdisk::tree_digest(&self.path(tree))?,
            None => sha256_hex(&self.read(name)?),
        }))
    }

    /// Whether a recorded file was edited, replaced or deleted.
    fn changed(&self, name: &str) -> Result<bool> {
        Ok(self.current_hash(name)?.as_ref() != self.state.hashes.get(name))
    }

    fn changed_files(&self) -> Result<Vec<String>> {
        let mut changed = Vec::new();
        for name in self.state.hashes.keys() {
            if self.changed(name)? {
                changed.push(name.clone());
            }
        }
        Ok(changed)
    }

    fn original(&self) -> Result<Vec<u8>> {
        self.read(&format!("{STATE_DIR}/original.img"))
    }

    fn save_state(&self) -> Result<()> {
        let path = self.dir.join(STATE_DIR).join("state.json");
        let state = serde_json::to_vec_pretty(&self.state).expect("workspace state serializes");
        fs::write(&path, state).at(&path)
    }
}
