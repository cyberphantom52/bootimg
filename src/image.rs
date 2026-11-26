//! A partition image of any format this crate reads, with its AVB hash footer.

use serde::{Deserialize, Serialize};
use std::io::{Read, Seek, Write};

use crate::{
    Error, Result,
    avb::{Descriptor, Footer, Signer, VbMeta},
    boot::{BootImage, VendorBoot},
    dtbo::Dtbo,
};

#[derive(Clone, Debug, PartialEq)]
pub struct Image {
    pub content: Content,
    pub footer: Option<Footer>,
}

/// What an image holds, recognized by its magic bytes. Component data isn't
/// serialized, so the serialized form is the image's editable metadata.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "format", rename_all = "snake_case")]
pub enum Content {
    Boot(BootImage),
    VendorBoot(VendorBoot),
    /// A vbmeta image, zero-padded to `size` bytes.
    Vbmeta {
        vbmeta: VbMeta,
        size: u64,
    },
    Dtbo(Dtbo),
    /// A device tree blob, possibly several concatenated.
    Dtb {
        #[serde(skip)]
        data: Vec<u8>,
    },
}

impl Image {
    /// Takes an image apart. Bytes after the last component of a boot or
    /// vendor_boot image, such as a vendor signature, are not kept.
    pub fn parse(data: &[u8]) -> Result<Self> {
        let (payload, footer) = Footer::split(data)?;
        Ok(Self {
            content: Content::parse(payload)?,
            footer,
        })
    }

    /// Builds the image into `out` from its start, followed by its footer
    /// re-signed. Returns the footer's new descriptor.
    pub fn write(
        &mut self,
        out: &mut (impl Read + Write + Seek),
        signer: &Signer,
    ) -> Result<Option<Descriptor>> {
        let payload = self.content.build(signer)?;
        out.write_all(&payload)?;
        self.footer
            .as_mut()
            .map(|footer| Ok(footer.seal(out, payload.len() as u64, signer)?.1))
            .transpose()
    }
}

impl Content {
    pub fn parse(data: &[u8]) -> Result<Self> {
        Ok(match data {
            [b'A', b'N', b'D', b'R', b'O', b'I', b'D', b'!', ..] => {
                Self::Boot(BootImage::parse(data)?)
            }
            [b'V', b'N', b'D', b'R', b'B', b'O', b'O', b'T', ..] => {
                Self::VendorBoot(VendorBoot::parse(data)?)
            }
            [b'A', b'V', b'B', b'0', ..] => Self::Vbmeta {
                vbmeta: VbMeta::parse(data)?,
                size: data.len() as u64,
            },
            [0xd7, 0xb7, 0xab, 0x1e, ..] => Self::Dtbo(Dtbo::parse(data)?),
            [0xd0, 0x0d, 0xfe, 0xed, ..] => Self::Dtb {
                data: data.to_vec(),
            },
            _ => {
                return Err(Error::Format(
                    "a boot, vendor_boot, vbmeta, dtbo or dtb image",
                ));
            }
        })
    }

    /// The image without its footer. Signed metadata in it (a vbmeta image, or
    /// a v4 boot image's GKI signature) is re-signed.
    pub fn build(&self, signer: &Signer) -> Result<Vec<u8>> {
        Ok(match self {
            Self::Boot(boot) => boot.build(signer)?,
            Self::VendorBoot(vendor) => vendor.build()?,
            Self::Vbmeta { vbmeta, size } => {
                let mut blob = signer.sign(&mut vbmeta.clone())?;
                if (blob.len() as u64) < *size {
                    blob.resize(*size as usize, 0);
                }
                blob
            }
            Self::Dtbo(dtbo) => dtbo.build()?,
            Self::Dtb { data } => data.clone(),
        })
    }

    /// The ramdisks, in the order they load.
    pub fn ramdisks(&self) -> Vec<&[u8]> {
        match self {
            Self::Boot(boot) if !boot.ramdisk.is_empty() => vec![&boot.ramdisk],
            Self::VendorBoot(vendor) => vendor.ramdisks.iter().map(|r| &r.data[..]).collect(),
            _ => Vec::new(),
        }
    }

    pub fn ramdisks_mut(&mut self) -> Vec<&mut Vec<u8>> {
        match self {
            Self::Boot(boot) if !boot.ramdisk.is_empty() => vec![&mut boot.ramdisk],
            Self::VendorBoot(vendor) => vendor.ramdisks.iter_mut().map(|r| &mut r.data).collect(),
            _ => Vec::new(),
        }
    }
}
