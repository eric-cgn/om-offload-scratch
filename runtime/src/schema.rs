//! Built-in schemas, which say what a built-in takes and gives.
//!
//! A schema looks like a PyTorch operator schema, such as
//! `hash.sha256.update(mem<hash.sha256.state> state, mem data, u32 offset, u32 length)` or
//! `mem.alloc(u32 size) -> mem`. The types are `u32`, `i32`, `mem` for plain device memory,
//! `mem<tag>` for opaque memory with that type tag and `mem<*>` for memory of either kind. A
//! result is one type, or several in parentheses, or nothing.
//!
//! Arguments and results are encoded in order, in the byte order of the device's processor, which
//! is little-endian for tv6m. Every type takes 4 bytes. A `mem` is a handle.

use alloc::string::String;
use alloc::vec::Vec;

/// The tag `mem<*>` carries. It names memory of any kind, plain or opaque.
pub const ANY: &str = "*";

/// One type in a schema
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ty {
    U32,
    I32,
    /// Device memory. None is plain memory, and Some is opaque memory with that tag.
    Mem(Option<String>),
}

/// A parsed schema
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Schema {
    pub name: String,
    pub args: Vec<Ty>,
    pub results: Vec<Ty>,
}

/// Why encoded arguments don't fit a schema
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mismatch {
    /// The bytes don't follow the schema's layout.
    Layout,
    /// A memory handle isn't one the call may use.
    Mem,
}

fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '.' || c == '_'
}

struct Parser<'a> {
    s: &'a str,
}

impl<'a> Parser<'a> {
    fn skip_space(&mut self) {
        self.s = self.s.trim_start();
    }

    fn eat(&mut self, token: &str) -> bool {
        self.skip_space();
        match self.s.strip_prefix(token) {
            Some(rest) => {
                self.s = rest;
                true
            }
            None => false,
        }
    }

    fn word(&mut self) -> Option<&'a str> {
        self.skip_space();
        let end = self.s.find(|c: char| !is_name_char(c)).unwrap_or(self.s.len());
        if end == 0 {
            return None;
        }
        let (w, rest) = self.s.split_at(end);
        self.s = rest;
        Some(w)
    }

    fn ty(&mut self) -> Option<Ty> {
        Some(match self.word()? {
            "u32" => Ty::U32,
            "i32" => Ty::I32,
            "mem" => {
                if self.eat("<") {
                    let tag = if self.eat("*") { "*" } else { self.word()? };
                    if !self.eat(">") {
                        return None;
                    }
                    Ty::Mem(Some(tag.into()))
                } else {
                    Ty::Mem(None)
                }
            }
            _ => return None,
        })
    }

    /// A list of types, each maybe followed by a name, up to the closing parenthesis
    fn list(&mut self) -> Option<Vec<Ty>> {
        let mut out = Vec::new();
        if self.eat(")") {
            return Some(out);
        }
        loop {
            out.push(self.ty()?);
            self.skip_space();
            if self.s.starts_with(|c: char| is_name_char(c)) {
                self.word()?;
            }
            if self.eat(")") {
                return Some(out);
            }
            if !self.eat(",") {
                return None;
            }
        }
    }
}

impl Schema {
    /// Parses a schema. It gives None for text that isn't one.
    pub fn parse(text: &str) -> Option<Schema> {
        let mut p = Parser { s: text };
        let name = p.word()?.into();
        if !p.eat("(") {
            return None;
        }
        let args = p.list()?;
        let results = if p.eat("->") {
            if p.eat("(") {
                p.list()?
            } else {
                alloc::vec![p.ty()?]
            }
        } else {
            Vec::new()
        };
        p.skip_space();
        if !p.s.is_empty() {
            return None;
        }
        Some(Schema {
            name,
            args,
            results,
        })
    }

    /// Checks encoded arguments against the schema. `mem` checks each memory handle against
    /// the tag its type gives, None for plain memory.
    pub fn check_args(
        &self,
        input: &[u8],
        mem: &mut dyn FnMut(u32, Option<&str>) -> bool,
    ) -> Result<(), Mismatch> {
        check(&self.args, input, mem)
    }

    /// Checks encoded results against the schema.
    pub fn check_results(
        &self,
        output: &[u8],
        mem: &mut dyn FnMut(u32, Option<&str>) -> bool,
    ) -> Result<(), Mismatch> {
        check(&self.results, output, mem)
    }

    /// The bytes the encoded results take
    pub fn result_len(&self) -> usize {
        self.results.len() * 4
    }

    /// The memory tags the schema names
    pub fn tags(&self) -> impl Iterator<Item = &str> {
        self.args.iter().chain(&self.results).filter_map(|t| match t {
            Ty::Mem(Some(tag)) if tag != ANY => Some(tag.as_str()),
            _ => None,
        })
    }
}

fn take<'a>(bytes: &'a [u8], at: &mut usize, n: usize) -> Result<&'a [u8], Mismatch> {
    let end = at.checked_add(n).ok_or(Mismatch::Layout)?;
    let b = bytes.get(*at..end).ok_or(Mismatch::Layout)?;
    *at = end;
    Ok(b)
}

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn check(
    types: &[Ty],
    bytes: &[u8],
    mem: &mut dyn FnMut(u32, Option<&str>) -> bool,
) -> Result<(), Mismatch> {
    let mut at = 0usize;
    let mut handles = Vec::new();
    for t in types {
        match t {
            Ty::U32 | Ty::I32 => {
                take(bytes, &mut at, 4)?;
            }
            Ty::Mem(tag) => {
                let h = le32(take(bytes, &mut at, 4)?);
                handles.push((h, tag.as_deref()));
            }
        }
    }
    if at != bytes.len() {
        return Err(Mismatch::Layout);
    }
    for (h, tag) in handles {
        if !mem(h, tag) {
            return Err(Mismatch::Mem);
        }
    }
    Ok(())
}
