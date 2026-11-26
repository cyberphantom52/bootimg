//! `bootimg info`: a readable summary of an image, including AVB verification.

use std::{fs, path::Path};

use bootimg::{
    Content, Image,
    avb::{self, Descriptor, Locator, Signature, VbMeta},
    compress::Compression,
    dtb,
};

use crate::cli::{IoAt, Result, workspace::vendor_ramdisk_file};

pub fn show(path: &Path) -> Result<()> {
    let data = fs::read(path).at(path)?;
    let image = Image::parse(&data)?;
    match &image.content {
        Content::Boot(boot) => {
            let header = &boot.header;
            say!(
                "Boot image, header v{}, page size {}",
                header.header_version,
                header.page_size
            );
            say!(
                "  OS version {}, patch level {}",
                header.os_version,
                header.os_patch_level
            );
            print_cmdline(&header.cmdline);
            print_part("kernel", &boot.kernel);
            print_part("ramdisk", &boot.ramdisk);
            print_part("second", &boot.second);
            print_part("recovery_dtbo", &boot.recovery_dtbo);
            print_part("dtb", &boot.dtb);
            print_part("boot_signature", &boot.signature);
            if boot.signature.starts_with(b"AVB0") {
                say!("  GKI boot signature:");
                print_vbmeta(&boot.signature, "    ")?;
            }
        }
        Content::VendorBoot(vendor) => {
            let header = &vendor.header;
            say!(
                "Vendor boot image, header v{}, page size {}",
                header.header_version,
                header.page_size
            );
            print_cmdline(&header.cmdline);
            for (index, ramdisk) in vendor.ramdisks.iter().enumerate() {
                let name = vendor_ramdisk_file(header.header_version, index);
                print_part(&name, &ramdisk.data);
                if header.header_version == 4 {
                    say!("    type {}, name {:?}", ramdisk.ramdisk_type, ramdisk.name);
                }
            }
            print_part("dtb", &vendor.dtb);
            print_part("bootconfig", &vendor.bootconfig);
        }
        Content::Vbmeta { .. } => {
            say!("vbmeta image");
            print_vbmeta(&data, "  ")?;
        }
        Content::Dtbo(dtbo) => {
            say!(
                "DTBO image, version {}, {} entries",
                dtbo.version,
                dtbo.entries.len()
            );
            for (index, entry) in dtbo.entries.iter().enumerate() {
                say!("  {index}: id {:#x}, rev {:#x}", entry.id, entry.rev);
            }
        }
        Content::Dtb { data } => {
            say!("Device tree blob, {} trees", dtb::split(data).len());
        }
    }

    if let Some(footer) = Locator::parse(&data) {
        let payload = footer.payload(&data)?;
        say!(
            "AVB footer: partition size {}, image size {}",
            data.len(),
            footer.original_image_size
        );
        let vbmeta = footer.vbmeta(&data)?;
        print_vbmeta(vbmeta, "  ")?;
        for descriptor in &VbMeta::parse(vbmeta)?.descriptors {
            if let Descriptor::Hash {
                hash_algorithm,
                salt,
                digest,
                image_size,
                partition_name,
                ..
            } = descriptor
            {
                let matches = *image_size == payload.len() as u64
                    && avb::hash(hash_algorithm, salt, payload).ok().as_ref() == Some(digest);
                say!(
                    "  {partition_name} hash: {}",
                    if matches {
                        "matches the image"
                    } else {
                        "DOES NOT match the image"
                    }
                );
            }
        }
    }
    Ok(())
}

fn print_cmdline(cmdline: &str) {
    if !cmdline.is_empty() {
        say!("  cmdline: {cmdline}");
    }
}

/// A component's size, and a ramdisk's compression.
fn print_part(name: &str, data: &[u8]) {
    if data.is_empty() {
        return;
    }
    let detail = if name.contains("ramdisk") {
        Compression::detect(data).map_or(String::new(), |c| format!(", {}", c.name()))
    } else {
        String::new()
    };
    say!("  {name}: {} bytes{detail}", data.len());
}

fn print_vbmeta(data: &[u8], indent: &str) -> Result<()> {
    let vbmeta = VbMeta::parse(data)?;
    let signature = VbMeta::verify(data)?;
    let key = avb::known_key(&vbmeta.public_key).unwrap_or_else(|| "a vendor key".into());
    let signature = match signature {
        Signature::Unsigned => "unsigned".to_string(),
        Signature::Valid => format!("valid signature by {key}"),
        Signature::Invalid => "INVALID signature".to_string(),
    };
    say!("{indent}{:?}, {signature}", vbmeta.algorithm);
    say!(
        "{indent}rollback index {} (location {}), flags {}",
        vbmeta.rollback_index,
        vbmeta.rollback_index_location,
        vbmeta.flags
    );
    for descriptor in &vbmeta.descriptors {
        let line = match descriptor {
            Descriptor::Property { key, value } => format!("property {key} = {value}"),
            Descriptor::Hash {
                partition_name,
                image_size,
                hash_algorithm,
                ..
            } => {
                format!("hash {partition_name}: {image_size} bytes, {hash_algorithm}")
            }
            Descriptor::Hashtree {
                partition_name,
                image_size,
                ..
            } => {
                format!("hashtree {partition_name}: {image_size} bytes")
            }
            Descriptor::KernelCmdline { cmdline, .. } => format!("cmdline {cmdline}"),
            Descriptor::ChainPartition {
                partition_name,
                rollback_index_location,
                ..
            } => {
                format!("chain {partition_name} (rollback location {rollback_index_location})")
            }
            Descriptor::Unknown { tag, data } => format!("unknown tag {tag}, {} bytes", data.len()),
        };
        say!("{indent}{line}");
    }
    Ok(())
}
