//! Updating a partition's descriptor in a separate vbmeta image.

use std::{collections::BTreeMap, fs, path::Path};

use crate::cli::{Error, IoAt, Result};
use bootimg::avb::{self, Descriptor, Signer, VbMeta};

/// Re-signs the vbmeta image at `path` for the partition `descriptor`
/// describes, which is now signed with `key` (empty if unsigned): its
/// descriptor, or its chain's key, is replaced. Writes `<name>.signed` next to
/// `output`.
pub(super) fn update(
    path: &Path,
    descriptor: &Descriptor,
    key: &[u8],
    signer: &Signer,
    output: &Path,
) -> Result<()> {
    let data = fs::read(path).at(path)?;
    let vbmeta = VbMeta::parse(&data).map_err(|source| Error::VbmetaImage {
        path: path.to_path_buf(),
        source,
    })?;
    let (Descriptor::Hash { partition_name, .. } | Descriptor::Hashtree { partition_name, .. }) =
        descriptor
    else {
        unreachable!("a footer describes its image by a hash or a hashtree")
    };
    let name = path
        .file_name()
        .map_or("vbmeta.img".into(), |n| n.to_string_lossy().into_owned());
    let stem = name.trim_end_matches(".img").to_owned();
    let descriptors = BTreeMap::from([(partition_name.clone(), descriptor.clone())]);
    let keys = match key {
        [] => BTreeMap::new(),
        key => BTreeMap::from([(partition_name.clone(), key.to_vec())]),
    };
    let (_, mut image) = avb::resign(vec![(stem, vbmeta)], &descriptors, keys, signer)?
        .pop()
        .expect("one image was re-signed");
    if image.len() < data.len() {
        image.resize(data.len(), 0);
    }
    let destination = output.with_file_name(format!("{name}.signed"));
    fs::write(&destination, image).at(&destination)?;
    say!(
        "Updated {partition_name} in {} and wrote {}",
        path.display(),
        destination.display()
    );
    Ok(())
}
