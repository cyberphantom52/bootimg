//! A device's vbmeta images, re-signed for the partitions an edit changed.

use std::collections::BTreeMap;

use super::{Descriptor, Signer, VbMeta};
use crate::Result;

/// Re-signs a device's vbmeta images, by partition name (`vbmeta`,
/// `vbmeta_system`, ...). Each changed partition's descriptor in `descriptors`
/// replaces its own, and a chain to a partition takes the key in `keys` it is
/// now signed with, or the key one of these images is. libavb chains only from
/// the top-level `vbmeta`, so it is signed last. Returns each image, encoded.
pub fn resign(
    vbmetas: Vec<(String, VbMeta)>,
    descriptors: &BTreeMap<String, Descriptor>,
    mut keys: BTreeMap<String, Vec<u8>>,
    signer: &Signer,
) -> Result<Vec<(String, Vec<u8>)>> {
    let (top, chained): (Vec<_>, Vec<_>) =
        vbmetas.into_iter().partition(|(name, _)| name == "vbmeta");
    let mut signed = Vec::new();
    for (name, mut vbmeta) in chained.into_iter().chain(top) {
        for descriptor in &mut vbmeta.descriptors {
            match descriptor {
                Descriptor::Hash { partition_name, .. }
                | Descriptor::Hashtree { partition_name, .. } => {
                    if let Some(changed) = descriptors.get(partition_name.as_str()) {
                        *descriptor = changed.clone();
                    }
                }
                Descriptor::ChainPartition {
                    partition_name,
                    public_key,
                    ..
                } => {
                    if let Some(key) = keys.get(partition_name.as_str()) {
                        public_key.clone_from(key);
                    }
                }
                _ => {}
            }
        }
        let blob = signer.sign(&mut vbmeta)?;
        keys.insert(name.clone(), vbmeta.public_key);
        signed.push((name, blob));
    }
    Ok(signed)
}
