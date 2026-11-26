use std::{collections::BTreeMap, fs, path::Path};

use super::{STATE_DIR, State, Workspace, dtbo_file, vendor_ramdisk_file};
use crate::cli::{Error, IoAt, Result};
use bootimg::{
    Content, Image,
    avb::{self, Locator, Signature, VbMeta},
};

pub fn unpack(input: &Path, dir: &Path, force: bool) -> Result<()> {
    let data = fs::read(input).at(input)?;
    let image = Image::parse(&data)?;
    let vbmeta = match Locator::parse(&data) {
        Some(footer) => Some(footer.vbmeta(&data)?),
        None => data.starts_with(b"AVB0").then_some(&data[..]),
    };
    if let Some(vbmeta) = vbmeta
        && VbMeta::verify(vbmeta)? == Signature::Invalid
    {
        eprintln!("warning: the AVB signature does not verify");
    }

    if dir.exists() {
        let empty = fs::read_dir(dir).at(dir)?.next().is_none();
        if !empty && !(force && dir.join(STATE_DIR).is_dir()) {
            return Err(Error::WorkspaceExists(dir.to_path_buf()));
        }
        if !empty {
            fs::remove_dir_all(dir).at(dir)?;
        }
    }
    fs::create_dir_all(dir.join(STATE_DIR)).at(dir)?;
    let mut ws = Workspace {
        dir: dir.to_path_buf(),
        state: State {
            source: input
                .file_name()
                .map_or("image".into(), |name| name.to_string_lossy().into_owned()),
            hashes: BTreeMap::new(),
        },
    };
    // Kept so an unchanged workspace packs back to the exact original.
    let original = dir.join(STATE_DIR).join("original.img");
    fs::write(&original, &data).at(&original)?;

    let mut contents = Vec::new();
    let format = match &image.content {
        Content::Boot(boot) => {
            for (name, data) in [
                ("kernel", &boot.kernel),
                ("ramdisk", &boot.ramdisk),
                ("second", &boot.second),
                ("recovery_dtbo", &boot.recovery_dtbo),
                ("dtb", &boot.dtb),
                ("boot_signature", &boot.signature),
            ] {
                if data.is_empty() {
                    continue;
                }
                contents.push(match name {
                    "ramdisk" => ws.unpack_ramdisk(name, data)?,
                    "dtb" => ws.unpack_dtb(name, data)?,
                    _ => {
                        ws.write(name, data)?;
                        name.to_string()
                    }
                });
            }
            "boot"
        }
        Content::VendorBoot(vendor) => {
            for (index, ramdisk) in vendor.ramdisks.iter().enumerate() {
                let name = vendor_ramdisk_file(vendor.header.header_version, index);
                contents.push(ws.unpack_ramdisk(&name, &ramdisk.data)?);
            }
            if !vendor.dtb.is_empty() {
                contents.push(ws.unpack_dtb("dtb", &vendor.dtb)?);
            }
            if !vendor.bootconfig.is_empty() {
                ws.write("bootconfig", &vendor.bootconfig)?;
                contents.push("bootconfig".into());
            }
            "vendor_boot"
        }
        Content::Vbmeta { vbmeta, .. } => {
            contents.push(format!("image.json ({})", describe_vbmeta(vbmeta)));
            "vbmeta"
        }
        Content::Dtbo(dtbo) => {
            for (index, entry) in dtbo.entries.iter().enumerate() {
                contents.push(ws.unpack_dtb(&dtbo_file(index), &entry.tree)?);
            }
            "dtbo"
        }
        Content::Dtb { data } => {
            contents.push(ws.unpack_dtb("dtb", data)?);
            "dtb"
        }
    };
    if let Some(footer) = &image.footer {
        ws.write_json("avb.json", footer)?;
        contents.push(format!("avb.json ({})", describe_vbmeta(&footer.vbmeta)));
    }
    ws.write_json("image.json", &image.content)?;
    ws.save_state()?;

    say!(
        "Unpacked {} ({format}) into {}",
        input.display(),
        dir.display()
    );
    for line in contents {
        say!("  {line}");
    }
    Ok(())
}

fn describe_vbmeta(vbmeta: &VbMeta) -> String {
    let key = match vbmeta.algorithm {
        avb::Algorithm::NONE => String::new(),
        _ => match avb::known_key(&vbmeta.public_key) {
            Some(name) => format!(", {name}"),
            None => ", vendor key".into(),
        },
    };
    format!("{:?}{key}", vbmeta.algorithm)
}
