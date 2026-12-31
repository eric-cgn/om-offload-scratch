//! The module container.
//!
//! A module image holds one or more builds of the same kernels, each in a section named by its
//! architecture code, such as `wasm`, `tv6m` or `tm33`. A device loads the section of the
//! architecture it prefers most among those the module has. The container doesn't say which
//! sections a module must carry.
//!
//! Every field is little-endian, because a module is the device's own data. The image starts
//! with a 12-byte header, and a 12-byte directory entry for each section follows it.
//!
//! | Offset | Size | Field |
//! |--------|------|-------|
//! | 0      | 4    | signature, `OMMD` |
//! | 4      | 2    | format version, 1 |
//! | 6      | 2    | kernel ABI version, 5 |
//! | 8      | 2    | number of sections |
//! | 10     | 2    | reserved, 0 |
//!
//! Each directory entry is an architecture code in 4 bytes, the section's offset from the start
//! of the image and its length. Sections lie after the directory and don't overlap.

use alloc::vec::Vec;

/// The first four bytes of every module
pub const SIGNATURE: [u8; 4] = *b"OMMD";
/// The version of the container format that this runtime reads
pub const FORMAT_VERSION: u16 = 1;
/// The version of the kernel ABI that this runtime gives kernels
pub const ABI_VERSION: u16 = 5;
/// The length of the header
pub const HEADER_LEN: usize = 12;
/// The length of a directory entry
pub const ENTRY_LEN: usize = 12;

/// Why a module image can't load
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModuleError {
    /// The image doesn't follow the container format.
    Bad,
    /// The image is for a different kernel ABI.
    WrongAbi,
}

/// A module image that has been read and checked
#[derive(Clone, Debug)]
pub struct Image<'a> {
    pub abi_version: u16,
    /// Each section's architecture code and bytes, in directory order
    pub sections: Vec<([u8; 4], &'a [u8])>,
}

fn le16(p: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([p[i], p[i + 1]])
}

fn le32(p: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([p[i], p[i + 1], p[i + 2], p[i + 3]])
}

impl<'a> Image<'a> {
    /// Reads a module image and checks its header and its directory.
    pub fn parse(image: &'a [u8]) -> Result<Image<'a>, ModuleError> {
        if image.len() < HEADER_LEN
            || image[0..4] != SIGNATURE
            || le16(image, 4) != FORMAT_VERSION
            || le16(image, 10) != 0
        {
            return Err(ModuleError::Bad);
        }
        let count = usize::from(le16(image, 8));
        let dir_end = HEADER_LEN + count * ENTRY_LEN;
        if count == 0 || image.len() < dir_end {
            return Err(ModuleError::Bad);
        }
        let mut sections: Vec<([u8; 4], &[u8])> = Vec::with_capacity(count);
        let mut spans: Vec<(usize, usize)> = Vec::with_capacity(count);
        for i in 0..count {
            let e = HEADER_LEN + i * ENTRY_LEN;
            let arch = [image[e], image[e + 1], image[e + 2], image[e + 3]];
            let start = le32(image, e + 4) as usize;
            let len = le32(image, e + 8) as usize;
            let end = start.checked_add(len).ok_or(ModuleError::Bad)?;
            if start < dir_end
                || end > image.len()
                || sections.iter().any(|(a, _)| *a == arch)
                || spans.iter().any(|&(s, t)| start < t && s < end)
                || arch.iter().any(|&b| !(32..127).contains(&b))
            {
                return Err(ModuleError::Bad);
            }
            spans.push((start, end));
            sections.push((arch, &image[start..end]));
        }
        let abi_version = le16(image, 6);
        if abi_version != ABI_VERSION {
            return Err(ModuleError::WrongAbi);
        }
        Ok(Image {
            abi_version,
            sections,
        })
    }

    /// The section of the first architecture in `preferred` that the module has
    pub fn pick(&self, preferred: &[[u8; 4]]) -> Option<([u8; 4], &'a [u8])> {
        preferred
            .iter()
            .find_map(|p| self.sections.iter().find(|(a, _)| a == p).copied())
    }
}

/// Builds a module image from its sections. The tools/ommod.py tool does the same.
pub fn build(sections: &[([u8; 4], &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&SIGNATURE);
    out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&ABI_VERSION.to_le_bytes());
    out.extend_from_slice(&(sections.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    let mut at = HEADER_LEN + sections.len() * ENTRY_LEN;
    for (arch, bytes) in sections {
        out.extend_from_slice(arch);
        out.extend_from_slice(&(at as u32).to_le_bytes());
        out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        at += bytes.len();
    }
    for (_, bytes) in sections {
        out.extend_from_slice(bytes);
    }
    out
}
