use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};

use super::{check_page_size, decode_os_version, encode_os_version, gki, size32};
use crate::{
    Error, Result,
    avb::Signer,
    util::{align, cstr, hex32, hex64, le32, le64, push_padded, put_cstr, slice, too_long},
};

const BOOT_MAGIC: &[u8; 8] = b"ANDROID!";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BootHeader {
    pub header_version: u32,
    pub page_size: u32,
    /// Android version, e.g. "14.0.0".
    pub os_version: String,
    /// Security patch level, "YYYY-MM".
    pub os_patch_level: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub cmdline: String,
    /// Load addresses (header v0-v2 only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addresses: Option<Addresses>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Addresses {
    #[serde(with = "hex32")]
    pub kernel: u32,
    #[serde(with = "hex32")]
    pub ramdisk: u32,
    #[serde(with = "hex32")]
    pub second: u32,
    #[serde(with = "hex32")]
    pub tags: u32,
    #[serde(with = "hex64", default, skip_serializing_if = "is_zero")]
    pub dtb: u64,
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

/// A boot image's header and components. Components a header version doesn't
/// have are empty.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BootImage {
    pub header: BootHeader,
    #[serde(skip)]
    pub kernel: Vec<u8>,
    #[serde(skip)]
    pub ramdisk: Vec<u8>,
    /// Header v0-v2.
    #[serde(skip)]
    pub second: Vec<u8>,
    /// Header v1-v2.
    #[serde(skip)]
    pub recovery_dtbo: Vec<u8>,
    /// Header v2.
    #[serde(skip)]
    pub dtb: Vec<u8>,
    /// Header v4: the GKI boot signature, regenerated on build if it holds vbmeta.
    #[serde(skip)]
    pub signature: Vec<u8>,
}

impl BootImage {
    pub fn parse(data: &[u8]) -> Result<Self> {
        let version = le32(slice(data, 0, 44, "boot header")?, 40);
        if version > 4 {
            return Err(Error::unsupported("boot header version", version));
        }
        let header_size = [1632, 1648, 1660, 1580, 1584][version as usize];
        let header = slice(data, 0, header_size, "boot header")?;
        let modern = version >= 3;
        let page_size = if modern { 4096 } else { le32(header, 36) };
        check_page_size(page_size.into())?;
        let page = u64::from(page_size);
        let raw_os_version = le32(header, if modern { 16 } else { 44 });
        let (os_version, os_patch_level) = decode_os_version(raw_os_version);

        // Components follow the header page in a fixed order, each page-aligned.
        let mut offset = page;
        let mut take = |name: &str, size: u32, at: Option<u64>| -> Result<Vec<u8>> {
            if let Some(at) = at {
                offset = at;
            }
            let bytes = slice(data, offset, u64::from(size), name)?.to_vec();
            offset += align(u64::from(size), page);
            Ok(bytes)
        };
        let kernel = take("kernel", le32(header, 8), None)?;
        let ramdisk = take("ramdisk", le32(header, if modern { 12 } else { 16 }), None)?;
        let mut image = if modern {
            Self {
                header: BootHeader {
                    header_version: version,
                    page_size,
                    os_version,
                    os_patch_level,
                    name: None,
                    cmdline: cstr(&header[44..44 + 1536]),
                    addresses: None,
                },
                kernel,
                ramdisk,
                second: Vec::new(),
                recovery_dtbo: Vec::new(),
                dtb: Vec::new(),
                signature: Vec::new(),
            }
        } else {
            Self {
                header: BootHeader {
                    header_version: version,
                    page_size,
                    os_version,
                    os_patch_level,
                    name: Some(cstr(&header[48..64])),
                    cmdline: cstr(&header[64..576]) + &cstr(&header[608..1632]),
                    addresses: Some(Addresses {
                        kernel: le32(header, 12),
                        ramdisk: le32(header, 20),
                        second: le32(header, 28),
                        tags: le32(header, 32),
                        dtb: if version >= 2 { le64(header, 1652) } else { 0 },
                    }),
                },
                kernel,
                ramdisk,
                second: take("second", le32(header, 24), None)?,
                recovery_dtbo: Vec::new(),
                dtb: Vec::new(),
                signature: Vec::new(),
            }
        };
        if version == 4 {
            image.signature = take("boot signature", le32(header, 1580), None)?;
        }
        if (1..=2).contains(&version) {
            let size = le32(header, 1632);
            let at = (size != 0).then(|| le64(header, 1636));
            image.recovery_dtbo = take("recovery_dtbo", size, at)?;
        }
        if version == 2 {
            image.dtb = take("dtb", le32(header, 1648), None)?;
        }
        Ok(image)
    }

    /// Builds the image like mkbootimg. A v4 image's GKI boot signature is
    /// regenerated for the new image and kernel.
    pub fn build(&self, signer: &Signer) -> Result<Vec<u8>> {
        let header = &self.header;
        let version = header.header_version;
        if version > 4 {
            return Err(Error::unsupported("boot header version", version));
        }
        let page = if version >= 3 {
            4096
        } else {
            header.page_size as usize
        };
        check_page_size(page as u64)?;
        let os_version = encode_os_version(&header.os_version, &header.os_patch_level)?;
        let (kernel, ramdisk) = (&self.kernel, &self.ramdisk);

        let mut out = vec![0u8; page];
        let h = &mut out;
        let put = |h: &mut Vec<u8>, at: usize, value: u32| {
            h[at..at + 4].copy_from_slice(&value.to_le_bytes())
        };
        h[..8].copy_from_slice(BOOT_MAGIC);
        put(h, 8, size32(kernel, "kernel")?);
        put(h, 40, version);
        if version >= 3 {
            put(h, 12, size32(ramdisk, "ramdisk")?);
            put(h, 16, os_version);
            put(h, 20, if version == 4 { 1584 } else { 1580 });
            put_cstr(&mut h[44..44 + 1536], &header.cmdline, "cmdline")?;
            if version == 4 {
                put(h, 1580, size32(&self.signature, "boot signature")?);
            }
            for part in [kernel, ramdisk, &self.signature] {
                push_padded(&mut out, part, page);
            }
            if version == 4 {
                gki::resign(&mut out, &self.signature, kernel, signer)?;
            }
            return Ok(out);
        }

        let addresses = header.addresses.clone().unwrap_or_default();
        let (second, recovery_dtbo, dtb) = (&self.second, &self.recovery_dtbo, &self.dtb);
        put(h, 12, addresses.kernel);
        put(h, 16, size32(ramdisk, "ramdisk")?);
        put(h, 20, addresses.ramdisk);
        put(h, 24, size32(second, "second")?);
        put(h, 28, addresses.second);
        put(h, 32, addresses.tags);
        put(h, 36, page as u32);
        put(h, 44, os_version);
        put_cstr(&mut h[48..64], header.name.as_deref().unwrap_or(""), "name")?;
        // The command line spills from the 512-byte field into extra_cmdline.
        let cmdline = header.cmdline.as_bytes();
        if cmdline.len() > 511 + 1023 {
            return Err(too_long("cmdline", cmdline.len(), 511 + 1023));
        }
        let mut split = cmdline.len().min(511);
        while !header.cmdline.is_char_boundary(split) {
            split -= 1;
        }
        let (first, extra) = header.cmdline.split_at(split);
        put_cstr(&mut h[64..576], first, "cmdline")?;
        put_cstr(&mut h[608..1632], extra, "cmdline")?;

        // The id is a SHA-1 of every component and its size, as mkbootimg computes it.
        let mut id = Sha1::new();
        let mut parts = vec![kernel, ramdisk, second];
        if version >= 1 {
            let offset = page
                + [kernel, ramdisk, second]
                    .iter()
                    .map(|c| align(c.len() as u64, page as u64) as usize)
                    .sum::<usize>();
            put(h, 1632, size32(recovery_dtbo, "recovery_dtbo")?);
            let offset = if recovery_dtbo.is_empty() {
                0
            } else {
                offset as u64
            };
            h[1636..1644].copy_from_slice(&offset.to_le_bytes());
            put(h, 1644, if version == 1 { 1648 } else { 1660 });
            parts.push(recovery_dtbo);
        }
        if version >= 2 {
            put(h, 1648, size32(dtb, "dtb")?);
            h[1652..1660].copy_from_slice(&addresses.dtb.to_le_bytes());
            parts.push(dtb);
        }
        for part in &parts {
            id.update(part);
            id.update((part.len() as u32).to_le_bytes());
        }
        h[576..596].copy_from_slice(&id.finalize());
        for part in parts {
            push_padded(&mut out, part, page);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn built_images_parse_back_for_every_header_version() {
        for version in 0..=4 {
            let image = BootImage {
                header: BootHeader {
                    header_version: version,
                    page_size: if version >= 3 { 4096 } else { 2048 },
                    os_version: "13.0.0".into(),
                    os_patch_level: "2023-02".into(),
                    name: (version < 3).then(|| "board".into()),
                    cmdline: "x".repeat(if version < 3 { 700 } else { 1000 }),
                    addresses: (version < 3).then(|| Addresses {
                        kernel: 0x8000,
                        dtb: if version == 2 { 0x1f00000 } else { 0 },
                        ..Default::default()
                    }),
                },
                kernel: vec![1; 5000],
                ramdisk: vec![2; 100],
                second: Vec::new(),
                recovery_dtbo: if version == 1 || version == 2 {
                    vec![3; 10]
                } else {
                    Vec::new()
                },
                dtb: Vec::new(),
                signature: if version == 4 {
                    vec![4; 4096]
                } else {
                    Vec::new()
                },
            };
            let built = image.build(&Signer::TestKeys).unwrap();
            assert_eq!(BootImage::parse(&built).unwrap(), image, "v{version}");
        }
    }
}
