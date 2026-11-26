use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use super::{Workspace, dtbo_file, vbmeta, vendor_ramdisk_file};
use crate::cli::{Error, IoAt, Result};
use bootimg::{
    Content,
    avb::{Algorithm, Descriptor, Footer, Signer},
};

pub struct PackOptions<'a> {
    pub output: Option<&'a Path>,
    pub key: Option<&'a Path>,
    pub vbmeta: Option<&'a Path>,
}

pub fn pack(dir: &Path, options: &PackOptions) -> Result<()> {
    let ws = Workspace::open(dir)?;
    let signer = Signer::load(options.key)?;
    let original = ws.original()?;
    let footer: Option<Footer> = ws
        .exists("avb.json")
        .then(|| ws.read_json("avb.json"))
        .transpose()?;
    let changed = ws.changed_files()?;
    let output = match options.output {
        Some(path) => path.to_path_buf(),
        None => PathBuf::from(format!("{}.signed", ws.state.source)),
    };
    if changed.is_empty() && options.key.is_none() {
        fs::write(&output, &original).at(&output)?;
        say!(
            "No changes; wrote the original image to {}",
            output.display()
        );
        if let Some(path) = options.vbmeta {
            let footer = footer.ok_or(Error::NoFooterForVbmeta)?;
            let descriptor = footer
                .vbmeta
                .descriptors
                .iter()
                .find(|descriptor| is_hash(descriptor))
                .ok_or(Error::NoFooterForVbmeta)?;
            vbmeta::update(path, descriptor, &footer.vbmeta.public_key, &signer, &output)?;
        }
        return Ok(());
    }
    if !changed.is_empty() {
        say!("Changed: {}", changed.join(", "));
    }

    let content = content(&ws)?;
    // Edits to the footer alone keep the original image it signs.
    let payload = if footer.is_some() && changed.iter().all(|name| name == "avb.json") {
        Footer::split(&original)?.0.to_vec()
    } else {
        content.build(&signer)?
    };
    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&output)
        .at(&output)?;
    file.write_all(&payload).at(&output)?;
    if let Content::Vbmeta { vbmeta, .. } = &content {
        report_signing(&signer, vbmeta.algorithm)?;
    }
    let mut sealed = None;
    if let Some(mut footer) = footer {
        let (_, descriptor) = footer.seal(&mut file, payload.len() as u64, &signer)?;
        report_signing(&signer, footer.vbmeta.algorithm)?;
        sealed = Some((descriptor, footer.vbmeta.public_key));
    }
    say!("Wrote {}", output.display());

    if let Some(path) = options.vbmeta {
        let (descriptor, key) = sealed.ok_or(Error::NoFooterForVbmeta)?;
        vbmeta::update(path, &descriptor, &key, &signer, &output)?;
    }
    Ok(())
}

fn is_hash(descriptor: &Descriptor) -> bool {
    matches!(descriptor, Descriptor::Hash { .. })
}

fn report_signing(signer: &Signer, algorithm: Algorithm) -> Result<()> {
    match signer.key(algorithm)? {
        Some(key) => say!(
            "Signed {:?} with {}",
            algorithm.with_key_bits(key.bits())?,
            key.description
        ),
        None => say!("AVB metadata updated (algorithm NONE, unsigned)"),
    }
    Ok(())
}

/// The image's metadata from `image.json`, with its components from the
/// workspace's files.
fn content(ws: &Workspace) -> Result<Content> {
    let mut content: Content = ws.read_json("image.json")?;
    match &mut content {
        Content::Boot(boot) => {
            for (name, data) in [
                ("kernel", &mut boot.kernel),
                ("second", &mut boot.second),
                ("recovery_dtbo", &mut boot.recovery_dtbo),
                ("boot_signature", &mut boot.signature),
            ] {
                *data = ws.read_optional(name)?.unwrap_or_default();
            }
            boot.ramdisk = ws.pack_ramdisk("ramdisk")?.unwrap_or_default();
            boot.dtb = ws.pack_dtb("dtb")?.unwrap_or_default();
        }
        Content::VendorBoot(vendor) => {
            let version = vendor.header.header_version;
            for (index, ramdisk) in vendor.ramdisks.iter_mut().enumerate() {
                let name = vendor_ramdisk_file(version, index);
                ramdisk.data = ws
                    .pack_ramdisk(&name)?
                    .ok_or_else(|| Error::Missing(format!("{name}.img")))?;
            }
            vendor.dtb = ws.pack_dtb("dtb")?.unwrap_or_default();
            vendor.bootconfig = ws.read_optional("bootconfig")?.unwrap_or_default();
        }
        Content::Dtbo(dtbo) => {
            for (index, entry) in dtbo.entries.iter_mut().enumerate() {
                let name = dtbo_file(index);
                entry.tree = ws.pack_dtb(&name)?.ok_or(Error::Missing(name))?;
            }
        }
        Content::Dtb { data } => {
            *data = ws
                .pack_dtb("dtb")?
                .ok_or_else(|| Error::Missing("dtb".into()))?;
        }
        Content::Vbmeta { .. } => {}
    }
    Ok(content)
}
