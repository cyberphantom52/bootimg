//! The AVB footer: the vbmeta appended to a partition image, describing the image
//! before it by a hash or a dm-verity hashtree, and the locator at the end of the
//! partition that finds it.

use serde::{Deserialize, Serialize};
use std::io::{Read, Seek, SeekFrom, Write};

use super::{Algorithm, Descriptor, Signer, VbMeta, hashtree, update_hash};
use crate::{
    Error, Result,
    util::{align, be64, slice},
};

pub const FOOTER_SIZE: usize = 64;
const BLOCK_SIZE: u64 = 4096;

/// The last 64 bytes of a partition with an AVB footer: where its vbmeta is, and
/// how much of the partition is the image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Locator {
    pub original_image_size: u64,
    pub vbmeta_offset: u64,
    pub vbmeta_size: u64,
}

impl Locator {
    pub fn parse(image: &[u8]) -> Option<Self> {
        let footer = image.get(image.len().checked_sub(FOOTER_SIZE)?..)?;
        (&footer[..4] == b"AVBf").then(|| Self {
            original_image_size: be64(footer, 12),
            vbmeta_offset: be64(footer, 20),
            vbmeta_size: be64(footer, 28),
        })
    }

    /// The image the footer protects, without the vbmeta blob and padding.
    pub fn payload<'a>(&self, image: &'a [u8]) -> Result<&'a [u8]> {
        slice(image, 0, self.original_image_size, "AVB footer image")
    }

    pub fn vbmeta<'a>(&self, image: &'a [u8]) -> Result<&'a [u8]> {
        slice(
            image,
            self.vbmeta_offset,
            self.vbmeta_size,
            "AVB footer vbmeta",
        )
    }

    fn encode(&self) -> [u8; FOOTER_SIZE] {
        let mut out = [0; FOOTER_SIZE];
        out[..4].copy_from_slice(b"AVBf");
        out[4..8].copy_from_slice(&1u32.to_be_bytes());
        out[12..20].copy_from_slice(&self.original_image_size.to_be_bytes());
        out[20..28].copy_from_slice(&self.vbmeta_offset.to_be_bytes());
        out[28..36].copy_from_slice(&self.vbmeta_size.to_be_bytes());
        out
    }
}

/// What an AVB footer holds: the vbmeta describing the image, by a hash or a
/// hashtree, and the size of the partition the footer ends, or 0 for one that
/// ends right after it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Footer {
    pub partition_size: u64,
    pub vbmeta: VbMeta,
}

impl Footer {
    /// Splits `image` into the image the footer protects and the footer. An
    /// image without a footer is all payload.
    pub fn split(image: &[u8]) -> Result<(&[u8], Option<Self>)> {
        let Some(locator) = Locator::parse(image) else {
            return Ok((image, None));
        };
        let footer = Self {
            partition_size: image.len() as u64,
            vbmeta: VbMeta::parse(locator.vbmeta(image)?)?,
        };
        Ok((locator.payload(image)?, Some(footer)))
    }

    /// A new footer for a dm-verity hashtree of partition `partition_name`, with
    /// `salt`, unsigned and ending right after it, as `avbtool
    /// add_hashtree_footer --do_not_generate_fec` makes one.
    pub fn hashtree(partition_name: &str, salt: &[u8]) -> Self {
        Self {
            partition_size: 0,
            vbmeta: VbMeta {
                required_libavb_version_major: 1,
                required_libavb_version_minor: 0,
                algorithm: Algorithm::NONE,
                rollback_index: 0,
                flags: 0,
                rollback_index_location: 0,
                release_string: "avbtool 1.2.0".into(),
                descriptors: vec![Descriptor::Hashtree {
                    dm_verity_version: 1,
                    image_size: 0,
                    tree_offset: 0,
                    tree_size: 0,
                    data_block_size: 0,
                    hash_block_size: 0,
                    fec_num_roots: 0,
                    fec_offset: 0,
                    fec_size: 0,
                    hash_algorithm: "sha256".into(),
                    partition_name: partition_name.into(),
                    salt: salt.to_vec(),
                    root_digest: Vec::new(),
                    flags: 0,
                }],
                public_key: Vec::new(),
                public_key_metadata: Vec::new(),
            },
        }
    }

    /// Seals the `image_size` bytes at the start of `image`: describes them in
    /// the vbmeta, by its hash or by a hashtree appended after them, signs it,
    /// and writes it and the locator, as avbtool lays them out. The padding
    /// between is only seeked over: in a new file it reads as zeros. Returns the
    /// partition's size and the descriptor, for a vbmeta image that holds this
    /// partition's.
    pub fn seal(
        &mut self,
        image: &mut (impl Read + Write + Seek),
        image_size: u64,
        signer: &Signer,
    ) -> Result<(u64, Descriptor)> {
        let descriptor = self
            .vbmeta
            .descriptors
            .iter_mut()
            .find(|descriptor| {
                matches!(
                    descriptor,
                    Descriptor::Hash { .. } | Descriptor::Hashtree { .. }
                )
            })
            .expect("a footer's vbmeta describes its image");
        let vbmeta_offset = match descriptor {
            Descriptor::Hash { .. } => {
                let mut payload = vec![0; image_size as usize];
                image.seek(SeekFrom::Start(0))?;
                image.read_exact(&mut payload)?;
                update_hash(descriptor, &payload)?;
                align(image_size, BLOCK_SIZE)
            }
            _ => image_size + hashtree::append(descriptor, image, image_size)?,
        };
        let descriptor = descriptor.clone();
        let blob = signer.sign(&mut self.vbmeta)?;
        let needed = vbmeta_offset + align(blob.len() as u64, BLOCK_SIZE) + BLOCK_SIZE;
        let partition_size = match self.partition_size {
            0 => needed,
            size if needed > size => {
                return Err(Error::PartitionFull {
                    size: image_size,
                    partition_size: size,
                });
            }
            size => size,
        };
        let locator = Locator {
            original_image_size: image_size,
            vbmeta_offset,
            vbmeta_size: blob.len() as u64,
        };
        image.seek(SeekFrom::Start(vbmeta_offset))?;
        image.write_all(&blob)?;
        image.seek(SeekFrom::Start(partition_size - FOOTER_SIZE as u64))?;
        image.write_all(&locator.encode())?;
        Ok((partition_size, descriptor))
    }
}
