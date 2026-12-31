//! A context's device memory and its built-in ids, and the calls that work on them for the
//! host, for kernels and for built-ins.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use crate::builtins::{BuiltinCtx, Registry};
use crate::executor::KernelHost;
use crate::schema::Mismatch;
use crate::status::{self, Status};

/// The largest block of device memory one allocation can give
pub const MAX_ALLOC: u32 = 1 << 20;

/// One block of device memory. Opaque memory is cleared when it is freed, because it can hold
/// secrets.
pub struct Block {
    pub bytes: Vec<u8>,
    /// None for plain memory. Some for opaque memory, with the tag of the built-ins that may
    /// open it.
    pub tag: Option<&'static str>,
}

impl Drop for Block {
    fn drop(&mut self) {
        if self.tag.is_some() {
            zeroize::Zeroize::zeroize(&mut self.bytes);
        }
    }
}

/// A context's device memory and the ids of the built-ins it found
#[derive(Default)]
pub struct Space {
    pub blocks: BTreeMap<u32, Block>,
    /// The registry index of each built-in id. An id is its index here plus 1.
    pub builtin_ids: Vec<usize>,
    /// The next number for memory that a kernel allocates, counted from 0
    next_auto: u32,
}

/// Handles with this bit set are the device's. The Mac never names memory with one.
pub const DEVICE_HANDLE: u32 = 0x8000_0000;

impl Space {
    /// The bytes the context's device memory takes
    pub fn size(&self) -> usize {
        self.blocks.values().map(|b| b.bytes.len()).sum()
    }

    /// The bytes of plain memory and of opaque memory
    pub fn usage(&self) -> (usize, usize) {
        let plain = self.blocks.values().filter(|b| b.tag.is_none()).map(|b| b.bytes.len()).sum();
        (plain, self.size() - plain)
    }

    /// Gives the context's id for a built-in, adding it to the table the first time.
    pub fn builtin_id(&mut self, registry: &Registry, name: &[u8], version: u32) -> Option<u32> {
        let index = registry.position(name, version)?;
        let at = match self.builtin_ids.iter().position(|&i| i == index) {
            Some(at) => at,
            None => {
                self.builtin_ids.push(index);
                self.builtin_ids.len() - 1
            }
        };
        Some(at as u32 + 1)
    }

    /// Allocates a block under the handle the Mac chose. `room` is the device memory left,
    /// and it shrinks by the block's size.
    pub fn alloc(
        &mut self,
        handle: u32,
        room: &mut usize,
        size: u32,
        tag: Option<&'static str>,
    ) -> Result<u32, Status> {
        if handle == 0 || handle & DEVICE_HANDLE != 0 || self.blocks.contains_key(&handle) {
            return Err(status::BAD_MEM);
        }
        if size == 0 {
            return Err(status::BAD_PARAM);
        }
        if size > MAX_ALLOC || size as usize > *room {
            return Err(status::NO_MEMORY);
        }
        *room -= size as usize;
        self.blocks.insert(
            handle,
            Block {
                bytes: vec![0; size as usize],
                tag,
            },
        );
        Ok(handle)
    }

    /// Allocates plain memory under a new handle that the device picks. The handle has the top
    /// bit set, and it isn't one that a live block has.
    pub fn alloc_device(&mut self, room: &mut usize, size: u32) -> Result<u32, Status> {
        if size == 0 {
            return Err(status::BAD_PARAM);
        }
        if size > MAX_ALLOC || size as usize > *room {
            return Err(status::NO_MEMORY);
        }
        let handle = loop {
            let h = DEVICE_HANDLE | self.next_auto;
            self.next_auto = self.next_auto.wrapping_add(1) & !DEVICE_HANDLE;
            if !self.blocks.contains_key(&h) {
                break h;
            }
        };
        *room -= size as usize;
        self.blocks.insert(handle, Block { bytes: vec![0; size as usize], tag: None });
        Ok(handle)
    }

    /// Frees a block. `room` grows by its size.
    pub fn free(&mut self, room: &mut usize, handle: u32) -> Status {
        match self.blocks.remove(&handle) {
            Some(b) => {
                *room += b.bytes.len();
                status::NO_ERR
            }
            None => status::BAD_MEM,
        }
    }

    /// Puts bytes in a plain block. The whole range must be inside the block, or nothing moves.
    pub fn write(&mut self, handle: u32, offset: u32, data: &[u8]) -> Status {
        let Some(block) = self.plain(handle) else {
            return status::BAD_MEM;
        };
        match crate::builtins::range(block.len(), offset, data.len() as u32) {
            Some(r) => {
                block[r].copy_from_slice(data);
                status::NO_ERR
            }
            None => status::BAD_MEM,
        }
    }

    /// The bytes of a range of a plain block, or None when the handle isn't plain memory of
    /// this space or the range runs past the end
    pub fn read(&mut self, handle: u32, offset: u32, length: u32) -> Option<&[u8]> {
        let block = self.plain(handle)?;
        let r = crate::builtins::range(block.len(), offset, length)?;
        Some(&block[r])
    }

    /// The bytes of a plain block
    pub fn plain(&mut self, handle: u32) -> Option<&mut [u8]> {
        self.blocks
            .get_mut(&handle)
            .filter(|b| b.tag.is_none())
            .map(|b| &mut b.bytes[..])
    }

    /// Calls a built-in for the context. The arguments are checked against its schema first.
    pub fn call_builtin(
        &mut self,
        registry: &Registry,
        created: &mut Option<u32>,
        room: &mut usize,
        id: u32,
        input: &[u8],
    ) -> Called {
        let refused = |st: Status| Called {
            status: st.into(),
            output: Vec::new(),
            work: 0,
            cycles: 0,
        };
        let Some(&index) = (id as usize).checked_sub(1).and_then(|i| self.builtin_ids.get(i))
        else {
            return refused(status::NOT_FOUND);
        };
        let blocks = &self.blocks;
        let checked = registry.schema(index).check_args(input, &mut |h, tag| {
            blocks.get(&h).is_some_and(|b| tag == Some(crate::schema::ANY) || b.tag == tag)
        });
        match checked {
            Ok(()) => {}
            Err(Mismatch::Layout) => return refused(status::BAD_PARAM),
            Err(Mismatch::Mem) => return refused(status::BAD_MEM),
        }
        let builtin = registry.entries()[index];
        let mut ctx = Ctx {
            space: self,
            created,
            room,
            tags: builtin.tags,
            work: 0,
        };
        let mut output = vec![0; registry.schema(index).result_len()];
        let mut n = 0;
        let st = (builtin.run)(&mut ctx, input, &mut output, &mut n);
        let work = ctx.work;
        output.truncate(if st == 0 { n.min(output.len()) } else { 0 });
        Called {
            status: st,
            output,
            work,
            cycles: registry.cost(index).cycles(work),
        }
    }
}

/// What a built-in call gave
pub struct Called {
    pub status: i32,
    pub output: Vec<u8>,
    /// The bytes of work the built-in said it did
    pub work: usize,
    /// What the call costs in device clock cycles, from the built-in's cost model
    pub cycles: u64,
}

/// What a built-in reaches while it runs
struct Ctx<'a> {
    space: &'a mut Space,
    /// The handle the Mac chose for the memory the launch creates, until the launch binds it
    created: &'a mut Option<u32>,
    room: &'a mut usize,
    tags: &'static [&'static str],
    work: usize,
}

impl Ctx<'_> {
    /// Takes the handle for the memory this call makes. A launch makes memory once, and only
    /// when the Mac gave it a handle.
    fn bind(&mut self) -> Result<u32, Status> {
        self.created.take().ok_or(status::BAD_PARAM)
    }

    fn declared(&self, tag: &str) -> Option<&'static str> {
        self.tags.iter().copied().find(|&t| t == tag)
    }
}

impl BuiltinCtx for Ctx<'_> {
    fn alloc(&mut self, size: u32, tag: &str) -> Result<u32, Status> {
        let tag = self.declared(tag).ok_or(status::BAD_MEM)?;
        let handle = self.bind()?;
        self.space.alloc(handle, self.room, size, Some(tag))
    }

    fn open(&mut self, handle: u32, tag: &str) -> Option<&mut [u8]> {
        let tag = self.declared(tag)?;
        self.space
            .blocks
            .get_mut(&handle)
            .filter(|b| b.tag == Some(tag))
            .map(|b| &mut b.bytes[..])
    }

    fn plain(&mut self, handle: u32) -> Option<&mut [u8]> {
        self.space.plain(handle)
    }

    fn alloc_plain(&mut self, size: u32) -> Result<u32, Status> {
        let handle = self.bind()?;
        self.space.alloc(handle, self.room, size, None)
    }

    fn free_plain(&mut self, handle: u32) -> Status {
        if self.space.plain(handle).is_none() {
            return status::BAD_MEM;
        }
        self.space.free(self.room, handle)
    }

    fn free_any(&mut self, handle: u32) -> Status {
        self.space.free(self.room, handle)
    }

    fn free(&mut self, handle: u32) -> Status {
        let declared = self
            .space
            .blocks
            .get(&handle)
            .and_then(|b| b.tag)
            .is_some_and(|t| self.tags.contains(&t));
        if !declared {
            return status::BAD_MEM;
        }
        self.space.free(self.room, handle)
    }

    fn work(&mut self, bytes: usize) {
        self.work += bytes;
    }
}

/// What a running launch reaches through the runtime
pub struct LaunchHost<'a> {
    pub registry: &'a Registry,
    pub space: &'a mut Space,
    /// The handle the Mac chose for the memory this launch creates, until it is bound
    pub created: &'a mut Option<u32>,
    /// The device memory left for allocations during this run
    pub room: usize,
    pub log: Option<fn(&str)>,
    /// The device's clock in milliseconds
    pub now_ms: u32,
    /// Device clock cycles that each call into the environment costs, an estimate
    pub env_call_cycles: u64,
    /// The cycles of the built-in calls and of the environment calls
    pub builtin_cycles: u64,
    pub env_cycles: u64,
}

impl KernelHost for LaunchHost<'_> {
    fn log(&mut self, text: &str) {
        if let Some(log) = self.log {
            log(text);
        }
    }

    fn find_builtin(&mut self, name: &[u8], version: u32) -> u32 {
        self.space.builtin_id(self.registry, name, version).unwrap_or(0)
    }

    fn call_builtin(&mut self, id: u32, input: &[u8]) -> i32 {
        let called = self.space.call_builtin(self.registry, self.created, &mut self.room, id, input);
        self.builtin_cycles += called.cycles;
        self.env_cycles += self.env_call_cycles;
        called.status
    }

    fn mem_alloc(&mut self, size: u32) -> Result<u32, Status> {
        self.space.alloc_device(&mut self.room, size)
    }

    fn mem_create(&mut self, size: u32) -> Result<u32, Status> {
        let handle = self.created.take().ok_or(status::BAD_PARAM)?;
        self.space.alloc(handle, &mut self.room, size, None)
    }

    fn mem_free(&mut self, handle: u32) -> Status {
        self.space.free(&mut self.room, handle)
    }

    fn mem(&mut self, handle: u32) -> Option<&mut [u8]> {
        self.space.plain(handle)
    }

    fn ticks(&mut self) -> u32 {
        self.now_ms
    }
}
