//! Built-ins, the standardized functions in a device's firmware.
//!
//! Each built-in has a name, a version and a schema, and a device lists them. Only kernels call
//! built-ins. Every built-in has the same calling convention, so a generic kernel can call any
//! of them. A built-in reads its arguments, encoded as its schema says, writes its results the
//! same way and gives a status. The runtime checks the arguments against the schema before the
//! built-in runs.
//!
//! A built-in can keep state in device memory. Memory it allocates is opaque and carries a type
//! tag, and only built-ins that declare the tag can open it. Plain memory, which kernels and
//! the host allocate, is open to built-ins that take a `mem` argument.

use sha2::digest::generic_array::GenericArray;

use crate::schema::Schema;
use crate::status::{self, Status};

/// What a built-in reaches while it runs. Everything happens in the context the call runs
/// for.
pub trait BuiltinCtx {
    /// Allocates opaque memory with a tag the built-in declares, and gives its handle.
    fn alloc(&mut self, size: u32, tag: &str) -> Result<u32, Status>;
    /// Opens opaque memory with a tag the built-in declares.
    fn open(&mut self, handle: u32, tag: &str) -> Option<&mut [u8]>;
    /// Opens plain memory.
    fn plain(&mut self, handle: u32) -> Option<&mut [u8]>;
    /// Allocates plain memory and gives its handle.
    fn alloc_plain(&mut self, size: u32) -> Result<u32, Status>;
    /// Frees plain memory.
    fn free_plain(&mut self, handle: u32) -> Status;
    /// Frees opaque memory with a tag the built-in declares.
    fn free(&mut self, handle: u32) -> Status;
    /// Frees memory of any kind in the context. Opaque memory is cleared first.
    fn free_any(&mut self, handle: u32) -> Status;
    /// Says how many bytes of work the call does, such as the bytes it hashes or copies. The
    /// device's cost model charges for them.
    fn work(&mut self, bytes: usize);
}

/// What one call of a built-in costs on the device, in device clock cycles: a fixed cost and a
/// cost for each byte of work, in 1/256 of a cycle
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cost {
    pub fixed: u32,
    pub per_byte_q8: u32,
}

impl Cost {
    pub fn cycles(&self, bytes: usize) -> u64 {
        u64::from(self.fixed) + (u64::from(self.per_byte_q8) * bytes as u64) / 256
    }
}

/// Which costs a device's built-ins have
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Profile {
    /// Every built-in runs in software on the device's CPU. Its costs come from
    /// tools/calibrate, which counts instructions of the built-ins compiled for the RP2350.
    #[default]
    Software,
    /// SHA-256 runs on the RP2350's SHA-256 accelerator, and the other built-ins run in
    /// software.
    HardwareSha,
}

/// The RP2350's SHA-256 accelerator takes 121 system clock cycles for each 64-byte block when
/// the DMA feeds it 32-bit writes. That is RP2350 datasheet section 12.13.2, "Throughput".
const SHA_HW_PER_BYTE_Q8: u32 = 121 * 256 / 64;
/// An estimate, not a measurement: setting up the accelerator and its DMA channel, and
/// reading the 8 result words. The accelerator keeps one state, so a built-in that keeps
/// state in device memory would also have to save and restore it, which this doesn't model.
const SHA_HW_FIXED: u32 = 400;

/// What the firmware's copy of bytes from the Mac into device memory costs. A copy in is a step
/// of its own. The figures are estimates from a similar function.
pub const COPY_IN_COST: Cost = Cost { fixed: 1516, per_byte_q8: 368 };
/// What the firmware's copy of bytes from device memory to the Mac costs, for the first
/// message of a copy out and for each byte. The figures are estimates from a similar function.
pub const COPY_OUT_COST: Cost = Cost { fixed: 2154, per_byte_q8: 962 };

/// A built-in's code. It reads `input`, writes its results at the start of `output`, stores the
/// number of bytes it wrote in `out_len` and gives a status. The results can't be longer than
/// `output`.
pub type BuiltinFn =
    fn(ctx: &mut dyn BuiltinCtx, input: &[u8], output: &mut [u8], out_len: &mut usize) -> i32;

/// The longest name a built-in can have
pub const MAX_NAME_LEN: usize = 28;

/// One entry of the registry
#[derive(Clone, Copy, Debug)]
pub struct Builtin {
    pub name: &'static str,
    pub version: u32,
    pub schema: &'static str,
    /// The opaque memory tags the built-in may allocate, open and free
    pub tags: &'static [&'static str],
    pub run: BuiltinFn,
}

/// The built-ins a device has, in the order it lists them
#[derive(Clone, Debug, Default)]
pub struct Registry {
    entries: alloc::vec::Vec<Builtin>,
    schemas: alloc::vec::Vec<Schema>,
    costs: alloc::vec::Vec<Cost>,
}

/// The tag of SHA-256 state
pub const SHA256_STATE: &str = "hash.sha256.state";
/// The bytes one SHA-256 state takes: the eight hash words, the message length, the number of
/// bytes waiting and the 64-byte block they wait in
pub const SHA256_STATE_LEN: u32 = 32 + 8 + 4 + 64;

impl Registry {
    pub const fn new() -> Self {
        Self {
            entries: alloc::vec::Vec::new(),
            schemas: alloc::vec::Vec::new(),
            costs: alloc::vec::Vec::new(),
        }
    }

    /// The registry with every built-in this crate provides
    pub fn standard() -> Self {
        let mut r = Self::new();
        let all: [Builtin; 6] = [
            Builtin {
                name: "hash.sha256.init",
                version: 1,
                schema: "hash.sha256.init() -> mem<hash.sha256.state>",
                tags: &[SHA256_STATE],
                run: sha256_init,
            },
            Builtin {
                name: "hash.sha256.update",
                version: 1,
                schema: "hash.sha256.update(mem<hash.sha256.state> state, mem data, u32 offset, u32 length)",
                tags: &[SHA256_STATE],
                run: sha256_update,
            },
            Builtin {
                name: "hash.sha256.final",
                version: 1,
                schema: "hash.sha256.final(mem<hash.sha256.state> state, mem out, u32 offset)",
                tags: &[SHA256_STATE],
                run: sha256_final,
            },
            Builtin {
                name: "mem.alloc",
                version: 1,
                schema: "mem.alloc(u32 size) -> mem",
                tags: &[],
                run: mem_alloc,
            },
            Builtin {
                name: "mem.free",
                version: 1,
                schema: "mem.free(mem<*> m)",
                tags: &[],
                run: mem_free,
            },
            Builtin {
                name: "mem.copy",
                version: 1,
                schema: "mem.copy(mem src, u32 src_offset, mem dst, u32 dst_offset, u32 length)",
                tags: &[],
                run: mem_copy,
            },
        ];
        for b in all {
            r.register(b);
        }
        crate::crypto::builtins::register(&mut r);
        r
    }

    /// Adds a built-in. A name and version already present is replaced. The schema must parse,
    /// name the built-in and use only tags the built-in declares.
    pub fn register(&mut self, builtin: Builtin) {
        assert!(!builtin.name.is_empty() && builtin.name.len() <= MAX_NAME_LEN);
        let schema = Schema::parse(builtin.schema).expect("a built-in's schema parses");
        assert_eq!(schema.name, builtin.name, "a schema names its built-in");
        assert!(
            schema.tags().all(|t| builtin.tags.contains(&t)),
            "a built-in declares the tags its schema names"
        );
        let cost = crate::costs::MEASURED
            .iter()
            .find(|c| c.0 == builtin.name && c.1 == builtin.version)
            .map(|c| Cost {
                fixed: c.2,
                per_byte_q8: c.3,
            })
            .unwrap_or_default();
        match self.position(builtin.name.as_bytes(), builtin.version) {
            Some(i) => {
                self.entries[i] = builtin;
                self.schemas[i] = schema;
                self.costs[i] = cost;
            }
            None => {
                self.entries.push(builtin);
                self.schemas.push(schema);
                self.costs.push(cost);
            }
        }
    }

    /// The cost of the built-in at `index`
    pub fn cost(&self, index: usize) -> Cost {
        self.costs[index]
    }

    /// Sets the cost of a built-in.
    pub fn set_cost(&mut self, name: &str, version: u32, cost: Cost) {
        if let Some(i) = self.position(name.as_bytes(), version) {
            self.costs[i] = cost;
        }
    }

    /// Gives the built-ins the costs of a profile.
    pub fn set_profile(&mut self, profile: Profile) {
        for (name, version) in [
            ("hash.sha256.update", 1),
            ("hash.sha256.final", 1),
        ] {
            let measured = crate::costs::MEASURED
                .iter()
                .find(|c| c.0 == name && c.1 == version)
                .map(|c| Cost {
                    fixed: c.2,
                    per_byte_q8: c.3,
                })
                .unwrap_or_default();
            let cost = match profile {
                Profile::Software => measured,
                Profile::HardwareSha => Cost {
                    fixed: SHA_HW_FIXED,
                    per_byte_q8: SHA_HW_PER_BYTE_Q8,
                },
            };
            self.set_cost(name, version, cost);
        }
    }

    pub fn find(&self, name: &[u8], version: u32) -> Option<&Builtin> {
        self.position(name, version).map(|i| &self.entries[i])
    }

    /// The index of the built-in with this name and version
    pub fn position(&self, name: &[u8], version: u32) -> Option<usize> {
        self.entries
            .iter()
            .position(|e| e.name.as_bytes() == name && e.version == version)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn entries(&self) -> &[Builtin] {
        &self.entries
    }

    /// The parsed schema of the built-in at `index`
    pub fn schema(&self, index: usize) -> &Schema {
        &self.schemas[index]
    }
}

/// Reads a name field of 28 bytes padded with zero bytes. A good name is 1 to 28 printable
/// ASCII characters with nothing but zero bytes after it.
pub fn name_field(field: &[u8]) -> Option<&[u8]> {
    let len = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let (name, pad) = field.split_at(len);
    if name.is_empty()
        || name.len() > MAX_NAME_LEN
        || pad.iter().any(|&b| b != 0)
        || name.iter().any(|&b| !(32..127).contains(&b))
    {
        return None;
    }
    Some(name)
}

fn le32(p: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([p[i], p[i + 1], p[i + 2], p[i + 3]])
}

fn err(s: Status) -> i32 {
    s.into()
}

/// Writes `results` as the built-in's output.
fn give(output: &mut [u8], out_len: &mut usize, results: &[u8]) -> i32 {
    *out_len = 0;
    let Some(out) = output.get_mut(..results.len()) else {
        return err(status::RESULT_TOO_LARGE);
    };
    out.copy_from_slice(results);
    *out_len = results.len();
    0
}

const H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// SHA-256 state as it sits in device memory
struct State {
    h: [u32; 8],
    length: u64,
    waiting: usize,
    block: [u8; 64],
}

impl State {
    fn load(b: &[u8]) -> State {
        let mut h = [0; 8];
        for (i, w) in h.iter_mut().enumerate() {
            *w = le32(b, i * 4);
        }
        let mut block = [0; 64];
        block.copy_from_slice(&b[44..108]);
        State {
            h,
            length: u64::from(le32(b, 32)) | u64::from(le32(b, 36)) << 32,
            waiting: (le32(b, 40) as usize).min(63),
            block,
        }
    }

    fn store(&self, b: &mut [u8]) {
        for (i, w) in self.h.iter().enumerate() {
            b[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        b[32..40].copy_from_slice(&self.length.to_le_bytes());
        b[40..44].copy_from_slice(&(self.waiting as u32).to_le_bytes());
        b[44..108].copy_from_slice(&self.block);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.length += data.len() as u64;
        if self.waiting > 0 {
            let n = (64 - self.waiting).min(data.len());
            self.block[self.waiting..self.waiting + n].copy_from_slice(&data[..n]);
            self.waiting += n;
            data = &data[n..];
            if self.waiting < 64 {
                return;
            }
            sha2::compress256(&mut self.h, &[GenericArray::clone_from_slice(&self.block)]);
            self.waiting = 0;
        }
        let whole = data.len() / 64 * 64;
        for chunk in data[..whole].chunks(64) {
            sha2::compress256(&mut self.h, &[GenericArray::clone_from_slice(chunk)]);
        }
        let rest = &data[whole..];
        self.block[..rest.len()].copy_from_slice(rest);
        self.waiting = rest.len();
    }

    fn finish(mut self) -> [u8; 32] {
        let bits = self.length.wrapping_mul(8);
        let mut pad = [0u8; 72];
        pad[0] = 0x80;
        let n = if self.waiting < 56 { 56 - self.waiting } else { 120 - self.waiting };
        self.update(&pad[..n]);
        self.update(&bits.to_be_bytes());
        let mut out = [0; 32];
        for (i, w) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }
}

/// "hash.sha256.init" version 1
pub fn sha256_init(
    ctx: &mut dyn BuiltinCtx,
    _: &[u8],
    output: &mut [u8],
    out_len: &mut usize,
) -> i32 {
    let handle = match ctx.alloc(SHA256_STATE_LEN, SHA256_STATE) {
        Ok(h) => h,
        Err(e) => return err(e),
    };
    let state = State {
        h: H0,
        length: 0,
        waiting: 0,
        block: [0; 64],
    };
    match ctx.open(handle, SHA256_STATE) {
        Some(b) => state.store(b),
        None => return err(status::BAD_MEM),
    }
    let st = give(output, out_len, &handle.to_le_bytes());
    if st != 0 {
        ctx.free(handle);
    }
    st
}

/// "hash.sha256.update" version 1. It hashes `length` bytes of `data` from `offset`.
pub fn sha256_update(
    ctx: &mut dyn BuiltinCtx,
    input: &[u8],
    _: &mut [u8],
    out_len: &mut usize,
) -> i32 {
    *out_len = 0;
    let (state, data, offset, length) = (le32(input, 0), le32(input, 4), le32(input, 8), le32(input, 12));
    let Some(d) = ctx.plain(data) else {
        return err(status::BAD_MEM);
    };
    let Some(r) = range(d.len(), offset, length) else {
        return err(status::BAD_MEM);
    };
    let bytes = d[r].to_vec();
    let Some(b) = ctx.open(state, SHA256_STATE) else {
        return err(status::BAD_MEM);
    };
    let mut s = State::load(b);
    s.update(&bytes);
    s.store(b);
    ctx.work(bytes.len());
    0
}

/// "hash.sha256.final" version 1. It writes the digest to `out` at `offset` and frees the
/// state.
pub fn sha256_final(
    ctx: &mut dyn BuiltinCtx,
    input: &[u8],
    _: &mut [u8],
    out_len: &mut usize,
) -> i32 {
    *out_len = 0;
    let (state, out, offset) = (le32(input, 0), le32(input, 4), le32(input, 8));
    let Some(b) = ctx.open(state, SHA256_STATE) else {
        return err(status::BAD_MEM);
    };
    let digest = State::load(b).finish();
    let Some(o) = ctx.plain(out) else {
        return err(status::BAD_MEM);
    };
    let Some(r) = range(o.len(), offset, 32) else {
        return err(status::BAD_MEM);
    };
    o[r].copy_from_slice(&digest);
    ctx.free(state);
    0
}

/// The range `offset..offset + length` of a block, or None when it runs past the end
pub(crate) fn range(len: usize, offset: u32, length: u32) -> Option<core::ops::Range<usize>> {
    let start = offset as usize;
    let end = start.checked_add(length as usize)?;
    (end <= len).then_some(start..end)
}

/// "mem.alloc" version 1. The memory is plain and starts out zeroed.
pub fn mem_alloc(ctx: &mut dyn BuiltinCtx, input: &[u8], output: &mut [u8], out_len: &mut usize) -> i32 {
    *out_len = 0;
    if output.len() < 4 {
        return err(status::RESULT_TOO_LARGE);
    }
    ctx.work(le32(input, 0) as usize);
    match ctx.alloc_plain(le32(input, 0)) {
        Ok(h) => give(output, out_len, &h.to_le_bytes()),
        Err(e) => err(e),
    }
}

/// "mem.free" version 1. It frees plain or opaque memory, and opaque memory is cleared first.
pub fn mem_free(ctx: &mut dyn BuiltinCtx, input: &[u8], _: &mut [u8], out_len: &mut usize) -> i32 {
    *out_len = 0;
    ctx.free_any(le32(input, 0)).into()
}

/// "mem.copy" version 1
pub fn mem_copy(ctx: &mut dyn BuiltinCtx, input: &[u8], _: &mut [u8], out_len: &mut usize) -> i32 {
    *out_len = 0;
    let (src, src_off, dst, dst_off, length) = (
        le32(input, 0),
        le32(input, 4),
        le32(input, 8),
        le32(input, 12),
        le32(input, 16),
    );
    ctx.work(length as usize);
    let data = match ctx.plain(src).and_then(|b| Some(b[range(b.len(), src_off, length)?].to_vec())) {
        Some(d) => d,
        None => return err(status::BAD_MEM),
    };
    let Some(b) = ctx.plain(dst) else {
        return err(status::BAD_MEM);
    };
    match range(b.len(), dst_off, length) {
        Some(r) => {
            b[r].copy_from_slice(&data);
            0
        }
        None => err(status::BAD_MEM),
    }
}
