//! dm-verity hashtrees, as `avbtool add_hashtree_footer` builds them, with
//! SHA-256 and no FEC.

use sha2::{Digest, Sha256};
use std::io::{Read, Seek, SeekFrom, Write};

use super::Descriptor;
use crate::{Result, util::align};

/// The data and hash block size, avbtool's default.
const BLOCK: usize = 4096;
/// The size of a SHA-256 digest.
const DIGEST: usize = 32;
/// How much of the image is read at a time, to be hashed across every core.
const CHUNK: usize = 64 << 20;

/// Appends after the `image_size` bytes at the start of `image`, a whole number
/// of blocks, their hashtree with the hashtree `descriptor`'s salt, and fills in
/// the descriptor. Returns the tree's size.
pub(super) fn append(
    descriptor: &mut Descriptor,
    image: &mut (impl Read + Write + Seek),
    size: u64,
) -> Result<u64> {
    let Descriptor::Hashtree {
        image_size,
        tree_offset,
        tree_size,
        data_block_size,
        hash_block_size,
        hash_algorithm,
        salt,
        root_digest,
        ..
    } = descriptor
    else {
        unreachable!("a hashtree is described by a hashtree descriptor");
    };
    let (tree, root) = tree(image, size, salt)?;
    image.seek(SeekFrom::Start(size))?;
    image.write_all(&tree)?;
    *image_size = size;
    *tree_offset = size;
    *tree_size = tree.len() as u64;
    *data_block_size = BLOCK as u32;
    *hash_block_size = BLOCK as u32;
    *hash_algorithm = "sha256".into();
    *root_digest = root;
    Ok(tree.len() as u64)
}

/// The hashtree of the `image_size` bytes at the start of `image`, its levels
/// from the top down as dm-verity stores them, and its root digest.
fn tree(
    image: &mut (impl Read + Seek),
    image_size: u64,
    salt: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    image.seek(SeekFrom::Start(0))?;
    let mut level = Vec::new();
    let mut buffer = vec![0; CHUNK];
    let mut left = image_size;
    while left > 0 {
        let len = left.min(CHUNK as u64) as usize;
        image.read_exact(&mut buffer[..len])?;
        level.extend(digests(&buffer[..len], salt));
        left -= len as u64;
    }
    // An image of one block has no tree: its digest is the root.
    if level.len() == DIGEST {
        return Ok((Vec::new(), level));
    }
    let mut levels = vec![padded(level)];
    while let Some(last) = levels.last().filter(|last| last.len() > BLOCK) {
        let next = padded(digests(last, salt));
        levels.push(next);
    }
    let root = digests(levels.last().expect("a tree has a level"), salt);
    Ok((levels.into_iter().rev().flatten().collect(), root))
}

/// The salted SHA-256 of each block of `data`, which is whole blocks, hashed
/// across every core.
fn digests(data: &[u8], salt: &[u8]) -> Vec<u8> {
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    let per_thread = data.len().div_ceil(BLOCK).div_ceil(threads).max(1) * BLOCK;
    std::thread::scope(|scope| {
        let threads: Vec<_> = data
            .chunks(per_thread)
            .map(|part| {
                scope.spawn(move || {
                    let mut out = Vec::with_capacity(part.len() / BLOCK * DIGEST);
                    for block in part.chunks(BLOCK) {
                        out.extend_from_slice(
                            &Sha256::new().chain_update(salt).chain_update(block).finalize(),
                        );
                    }
                    out
                })
            })
            .collect();
        threads
            .into_iter()
            .flat_map(|thread| thread.join().unwrap())
            .collect()
    })
}

/// A tree level, padded with zeros to a whole block.
fn padded(mut level: Vec<u8>) -> Vec<u8> {
    level.resize(align(level.len() as u64, BLOCK as u64) as usize, 0);
    level
}
