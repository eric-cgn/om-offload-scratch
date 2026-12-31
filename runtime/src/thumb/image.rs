//! The ARM image, which is what a `tv6m` section of a module holds.
//!
//! It starts with a 24-byte header, and then come the export table, the import table, the
//! relocations, the code and the initialized data. Every field is little-endian.
//!
//! | Offset | Size | Field |
//! |--------|------|-------|
//! | 0      | 4    | code size, a multiple of 4 |
//! | 4      | 4    | initialized data size |
//! | 8      | 4    | zeroed data size |
//! | 12     | 2    | number of exports |
//! | 14     | 2    | number of imports |
//! | 16     | 4    | number of relocations |
//! | 20     | 4    | reserved, 0 |
//!
//! An export is a name in 28 bytes padded with zero bytes, the entry point's offset into the
//! code with the Thumb bit set, and the stack size the kernel needs. An import is a built-in's
//! name in 28 bytes and its version. A relocation is a 4-byte word. Its low 30 bits give the
//! offset of a 4-byte word in the code or the data. Bit 30 is 0 when that word is in the code
//! and 1 when it is in the data. Bit 31 is 0 when the word points into the code and 1 when it
//! points into the data. The word holds an offset into the part it points to, and the loader
//! adds that part's load address to it. The code and the data load separately, and the zeroed
//! data follows the initialized data.

use alloc::vec::Vec;

use crate::builtins::{name_field, MAX_NAME_LEN};

/// The length of the header
pub const HEADER_LEN: usize = 24;
/// The length of an export table entry
pub const EXPORT_LEN: usize = MAX_NAME_LEN + 8;
/// The length of an import table entry
pub const IMPORT_LEN: usize = MAX_NAME_LEN + 4;
/// The smallest stack a kernel can ask for
pub const MIN_STACK: u32 = 256;
/// The largest stack a kernel can ask for
pub const MAX_STACK: u32 = 64 * 1024;
/// The largest code or data an image can have
const MAX_PART: u32 = 1 << 20;

/// The two parts of an image that load
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    Code,
    Data,
}

/// A kernel that an image exports
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Export {
    pub name: Vec<u8>,
    /// The entry point's offset into the code, with the Thumb bit set
    pub entry: u32,
    pub stack_size: u32,
}

/// A built-in that an image imports
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Import {
    pub name: Vec<u8>,
    pub version: u32,
}

/// One relocation: the word at `offset` in `place` points into `target`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Relocation {
    pub place: Part,
    pub offset: u32,
    pub target: Part,
}

/// An image that has been read and checked
#[derive(Clone, Debug)]
pub struct Image {
    pub code: Vec<u8>,
    pub data: Vec<u8>,
    /// The bytes of zeroed data that follow the initialized data
    pub zeroed_size: u32,
    pub exports: Vec<Export>,
    pub imports: Vec<Import>,
    pub relocations: Vec<Relocation>,
}

fn le16(p: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([p[i], p[i + 1]])
}

fn le32(p: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([p[i], p[i + 1], p[i + 2], p[i + 3]])
}

impl Image {
    /// Reads an image and checks that everything in it is in bounds. It gives None for bytes
    /// that aren't a good image.
    pub fn parse(image: &[u8]) -> Option<Image> {
        if image.len() < HEADER_LEN || le32(image, 20) != 0 {
            return None;
        }
        let (code_size, data_size, zeroed_size) = (le32(image, 0), le32(image, 4), le32(image, 8));
        let exports = usize::from(le16(image, 12));
        let imports = usize::from(le16(image, 14));
        let relocs = le32(image, 16) as usize;
        if code_size % 4 != 0
            || code_size == 0
            || code_size > MAX_PART
            || data_size > MAX_PART
            || zeroed_size > MAX_PART
            || exports == 0
            || relocs > image.len()
        {
            return None;
        }
        let tables = exports * EXPORT_LEN + imports * IMPORT_LEN + relocs * 4;
        if image.len() != HEADER_LEN + tables + code_size as usize + data_size as usize {
            return None;
        }

        let mut at = HEADER_LEN;
        let mut out = Image {
            code: Vec::new(),
            data: Vec::new(),
            zeroed_size,
            exports: Vec::with_capacity(exports),
            imports: Vec::with_capacity(imports),
            relocations: Vec::with_capacity(relocs),
        };
        for _ in 0..exports {
            let e = &image[at..at + EXPORT_LEN];
            let name = name_field(&e[..MAX_NAME_LEN])?.to_vec();
            let entry = le32(e, MAX_NAME_LEN);
            let stack_size = le32(e, MAX_NAME_LEN + 4);
            if entry & 1 == 0
                || entry >= code_size
                || !(MIN_STACK..=MAX_STACK).contains(&stack_size)
                || stack_size % 8 != 0
                || out.exports.iter().any(|x| x.name == name)
            {
                return None;
            }
            out.exports.push(Export {
                name,
                entry,
                stack_size,
            });
            at += EXPORT_LEN;
        }
        for _ in 0..imports {
            let e = &image[at..at + IMPORT_LEN];
            out.imports.push(Import {
                name: name_field(&e[..MAX_NAME_LEN])?.to_vec(),
                version: le32(e, MAX_NAME_LEN),
            });
            at += IMPORT_LEN;
        }
        for _ in 0..relocs {
            let r = le32(image, at);
            at += 4;
            let place = if r & (1 << 30) == 0 { Part::Code } else { Part::Data };
            let target = if r & (1 << 31) == 0 { Part::Code } else { Part::Data };
            let offset = r & 0x3FFF_FFFF;
            let size = match place {
                Part::Code => code_size,
                Part::Data => data_size,
            };
            if offset % 4 != 0 || offset + 4 > size {
                return None;
            }
            out.relocations.push(Relocation {
                place,
                offset,
                target,
            });
        }
        out.code = image[at..at + code_size as usize].to_vec();
        at += code_size as usize;
        out.data = image[at..at + data_size as usize].to_vec();
        // Every relocated word must point inside its target part, or just past its end.
        for r in &out.relocations {
            let bytes = match r.place {
                Part::Code => &out.code,
                Part::Data => &out.data,
            };
            let limit = match r.target {
                Part::Code => code_size,
                Part::Data => data_size + zeroed_size,
            };
            if le32(bytes, r.offset as usize) > limit {
                return None;
            }
        }
        Some(out)
    }

    /// The bytes the code and the data take once they load
    pub fn loaded_size(&self) -> usize {
        self.code.len() + self.data.len() + self.zeroed_size as usize
    }

    /// Gives the code and the data, the data followed by its zeroed bytes, with each relocated
    /// word holding a load address. The code will load at `code_base` and the data at
    /// `data_base`.
    pub fn relocated(&self, code_base: u32, data_base: u32) -> (Vec<u8>, Vec<u8>) {
        let mut code = self.code.clone();
        let mut data = self.data.clone();
        data.resize(self.data.len() + self.zeroed_size as usize, 0);
        for r in &self.relocations {
            let bytes = match r.place {
                Part::Code => &mut code,
                Part::Data => &mut data,
            };
            let base = match r.target {
                Part::Code => code_base,
                Part::Data => data_base,
            };
            let i = r.offset as usize;
            let word = le32(bytes, i).wrapping_add(base);
            bytes[i..i + 4].copy_from_slice(&word.to_le_bytes());
        }
        (code, data)
    }
}
