//! The executor for `tv6m` kernels, which runs them in an ARMv6-M Thumb interpreter.
//!
//! Each launch has its own registers, its own stack and its own parameter block. The launches
//! of one module share its code and its data, as they would on hardware. The interpreter
//! checks every access against the launch's regions, and a stray access ends the launch with
//! a fault. On hardware the MPU will do the same.
//!
//! A kernel reaches the device through its environment, the `om_env` table in
//! `kernels/include/OffloadKernel.h`. Each function in the table is the address of a
//! trampoline. When the kernel calls one, the CPU stops there, the executor runs the function
//! in Rust, puts the result in r0 and returns to the address in the link register. Built-ins
//! are reached through call_builtin with an id.
//!
//! Plain device memory that a kernel maps with env->mem gets a window of its own from
//! [`MAPPED_BASE`], and the interpreter reaches the block's bytes through the runtime.
//!
//! A kernel runs a slice of instructions at a time, so a kernel that runs long doesn't hold
//! up the device or other streams.

pub mod cpu;
pub mod image;
pub mod timing;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::builtins::MAX_NAME_LEN;
use crate::executor::{
    Executor, Fault, KernelHost, LoadError, Loaded, MissingImport, Started, Step,
};
use crate::module::ABI_VERSION;
use crate::status::{self, Status};
use cpu::{Cpu, Mapped, Memory, Region, Stop, LR, PC, SP, TRAMPOLINE_BASE, WINDOW};
use image::Image;

/// The architecture code of the kernels this executor runs
pub const ARCH: [u8; 4] = *b"tv6m";

/// Where each region of a launch is
pub const ENV_BASE: u32 = 0x0001_0000;
pub const CODE_BASE: u32 = 0x1000_0000;
pub const DATA_BASE: u32 = 0x2000_0000;
pub const PARAM_BASE: u32 = 0x3000_0000;
pub const STACK_TOP: u32 = 0x4000_0000;
/// Where the windows of mapped device memory start
pub const MAPPED_BASE: u32 = 0x5000_0000;
/// The most blocks of device memory one launch can map
pub const MAX_MAPPED: usize = 16;

/// The length of the om_env table, and where the import table follows it
const ENV_LEN: usize = 44;
const IMPORTS_AT: usize = 44;
/// The most imports a module can have
pub const MAX_IMPORTS: usize = 256;

/// The trampoline slots. Slot 0 is where a kernel returns to, and the others are the
/// environment's functions.
const SLOT_EXIT: u32 = 0;
const SLOT_FIND_BUILTIN: u32 = 1;
const SLOT_CALL_BUILTIN: u32 = 2;
const SLOT_TICKS: u32 = 3;
const SLOT_LOG: u32 = 4;
const SLOT_MEM_ALLOC: u32 = 5;
const SLOT_MEM_FREE: u32 = 6;
const SLOT_MEM: u32 = 7;
const SLOT_MEM_CREATE: u32 = 8;

/// The largest input or output one built-in call can have
const MAX_BUILTIN_BYTES: u32 = 64 * 1024;
/// The longest line a kernel can log
const MAX_LOG: usize = 255;

/// The address a kernel calls to reach a trampoline slot
fn slot_address(slot: u32) -> u32 {
    TRAMPOLINE_BASE + slot * 4 + 1
}

/// A loaded module
struct ModuleMem {
    code: Vec<u8>,
    data: Vec<u8>,
    /// The om_env table and the import table
    env: Vec<u8>,
    /// Each export's entry address and stack size
    exports: Vec<(u32, u32)>,
}

/// The handle of a loaded module. The runtime gives it back through Executor::unload.
pub struct ThumbModule(u32);

/// A launch that has started
pub struct ThumbLaunch {
    module: u32,
    cpu: Cpu,
    params: Vec<u8>,
    stack: Vec<u8>,
    /// The device memory handles the kernel mapped, in window order
    maps: Vec<u32>,
    instructions: u64,
}

impl ThumbLaunch {
    /// The instructions the launch has run so far
    pub fn instructions(&self) -> u64 {
        self.instructions
    }
}

/// The executor
pub struct ThumbExecutor {
    clock: fn() -> u32,
    modules: BTreeMap<u32, ModuleMem>,
    next_module: u32,
    instructions: u64,
}

impl ThumbExecutor {
    /// Makes an executor whose tick count, in milliseconds, comes from `clock`.
    pub fn new(clock: fn() -> u32) -> Self {
        Self {
            clock,
            modules: BTreeMap::new(),
            next_module: 1,
            instructions: 0,
        }
    }

    /// The instructions every launch has run so far
    pub fn instructions(&self) -> u64 {
        self.instructions
    }
}

/// Builds the om_env table and the import table, which holds built-in ids.
fn env_table(imports: &[u32]) -> Vec<u8> {
    let mut env = vec![0u8; IMPORTS_AT + imports.len() * 4];
    let words = [
        u32::from(ABI_VERSION),
        imports.len() as u32,
        ENV_BASE + IMPORTS_AT as u32,
        slot_address(SLOT_FIND_BUILTIN),
        slot_address(SLOT_CALL_BUILTIN),
        slot_address(SLOT_TICKS),
        slot_address(SLOT_LOG),
        slot_address(SLOT_MEM_ALLOC),
        slot_address(SLOT_MEM_FREE),
        slot_address(SLOT_MEM),
        slot_address(SLOT_MEM_CREATE),
    ];
    debug_assert_eq!(words.len() * 4, ENV_LEN);
    for (i, w) in words.iter().enumerate() {
        env[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    for (i, &id) in imports.iter().enumerate() {
        let at = IMPORTS_AT + i * 4;
        env[at..at + 4].copy_from_slice(&id.to_le_bytes());
    }
    env
}

/// What a trampoline did
enum Outcome {
    /// Return to the kernel with this value in r0.
    Return(u32),
    /// The kernel returned this value from its entry point.
    Exit(i32),
    /// The kernel gave a function a pointer outside its memory.
    Fault(u32),
}

/// Reads a string that ends with a zero byte, of at most `max` bytes before it
fn read_cstr(mem: &mut Memory, address: u32, max: usize) -> Result<Vec<u8>, u32> {
    let mut s = Vec::new();
    for i in 0..=max as u32 {
        let a = address.wrapping_add(i);
        let mut b = [0];
        mem.read(a, &mut b).ok_or(a)?;
        if b[0] == 0 {
            return Ok(s);
        }
        s.push(b[0]);
    }
    Ok(s)
}

fn status_word(s: Status) -> u32 {
    i32::from(s) as u32
}

/// Runs the native side of a trampoline slot.
fn trampoline(slot: u32, cpu: &Cpu, mem: &mut Memory, maps_full: bool, now: u32) -> Outcome {
    let a = [cpu.r[0], cpu.r[1], cpu.r[2], cpu.r[3]];
    match slot {
        SLOT_EXIT => Outcome::Exit(a[0] as i32),
        SLOT_FIND_BUILTIN => match read_cstr(mem, a[0], MAX_NAME_LEN) {
            Ok(name) => Outcome::Return(mem.host().expect("a host").find_builtin(&name, a[1])),
            Err(address) => Outcome::Fault(address),
        },
        SLOT_CALL_BUILTIN => {
            // call_builtin(id, in, in_len)
            let (id, input, in_len) = (a[0], a[1], a[2]);
            if in_len > MAX_BUILTIN_BYTES {
                return Outcome::Return(status_word(status::BAD_PARAM));
            }
            let mut data = vec![0; in_len as usize];
            if mem.read(input, &mut data).is_none() {
                return Outcome::Fault(input);
            }
            let st = mem.host().expect("a host").call_builtin(id, &data);
            Outcome::Return(st as u32)
        }
        SLOT_TICKS => Outcome::Return(now),
        SLOT_LOG => match read_cstr(mem, a[0], MAX_LOG) {
            Ok(text) => {
                mem.host()
                    .expect("a host")
                    .log(&String::from_utf8_lossy(&text));
                Outcome::Return(0)
            }
            Err(address) => Outcome::Fault(address),
        },
        SLOT_MEM_ALLOC => Outcome::Return(mem.host().expect("a host").mem_alloc(a[0]).unwrap_or(0)),
        SLOT_MEM_CREATE => Outcome::Return(mem.host().expect("a host").mem_create(a[0]).unwrap_or(0)),
        SLOT_MEM_FREE => Outcome::Return(status_word(mem.host().expect("a host").mem_free(a[0]))),
        SLOT_MEM => {
            // mem(handle, length): maps plain memory and gives its address.
            if a[1] != 0 && !mem.writable(a[1], 4) {
                return Outcome::Fault(a[1]);
            }
            let m = mem.mapped.as_mut().expect("a host");
            let Some(len) = m.host.mem(a[0]).map(|b| b.len() as u32) else {
                if a[1] != 0 {
                    mem.write(a[1], &0u32.to_le_bytes());
                }
                return Outcome::Return(0);
            };
            let window = match m.handles.iter().position(|&h| h == a[0]) {
                Some(w) => w,
                None if !maps_full => {
                    m.handles.push(a[0]);
                    m.handles.len() - 1
                }
                None => return Outcome::Return(0),
            };
            let address = m.base + window as u32 * WINDOW;
            if a[1] != 0 {
                mem.write(a[1], &len.to_le_bytes());
            }
            Outcome::Return(address)
        }
        _ => Outcome::Fault(TRAMPOLINE_BASE + slot * 4),
    }
}

impl Executor for ThumbExecutor {
    type Module = ThumbModule;
    type Launch = ThumbLaunch;

    fn arches(&self) -> &[[u8; 4]] {
        &[ARCH]
    }

    fn ticks(&self) -> u32 {
        (self.clock)()
    }

    fn load(
        &mut self,
        _arch: [u8; 4],
        section: &[u8],
        resolve: &mut dyn FnMut(&[u8], u32) -> Option<u32>,
    ) -> Result<Loaded<ThumbModule>, LoadError> {
        let image = Image::parse(section).ok_or(LoadError::Status(status::BAD_MODULE))?;
        if image.imports.len() > MAX_IMPORTS {
            return Err(LoadError::Status(status::BAD_MODULE));
        }
        let mut imports = Vec::with_capacity(image.imports.len());
        for i in &image.imports {
            match resolve(&i.name, i.version) {
                Some(b) => imports.push(b),
                None => {
                    return Err(LoadError::MissingImport(MissingImport {
                        name: i.name.clone(),
                        version: i.version,
                    }))
                }
            }
        }
        let (code, data) = image.relocated(CODE_BASE, DATA_BASE);
        let env = env_table(&imports);
        let size = image.loaded_size() + env.len();
        let mem = ModuleMem {
            code,
            data,
            env,
            exports: image
                .exports
                .iter()
                .map(|e| (CODE_BASE + e.entry, e.stack_size))
                .collect(),
        };
        let modules = &self.modules;
        let mut id = self.next_module;
        while id == 0 || modules.contains_key(&id) {
            id = id.wrapping_add(1);
        }
        self.next_module = id.wrapping_add(1);
        self.modules.insert(id, mem);
        Ok(Loaded {
            exec: ThumbModule(id),
            exports: image.exports.into_iter().map(|e| e.name).collect(),
            size,
        })
    }

    fn unload(&mut self, module: ThumbModule) {
        self.modules.remove(&module.0);
    }

    fn start(
        &mut self,
        module: &ThumbModule,
        export: usize,
        params: &[u8],
    ) -> Result<Started<ThumbLaunch>, Status> {
        let m = self.modules.get(&module.0).ok_or(status::BAD_FUNCTION)?;
        let (entry, stack) = m.exports[export];
        let mut cpu = Cpu::default();
        cpu.r[0] = ENV_BASE;
        cpu.r[1] = PARAM_BASE;
        cpu.r[2] = params.len() as u32;
        cpu.r[SP] = STACK_TOP;
        cpu.r[LR] = slot_address(SLOT_EXIT);
        cpu.r[PC] = entry & !1;
        Ok(Started {
            exec: ThumbLaunch {
                module: module.0,
                cpu,
                params: params.to_vec(),
                stack: vec![0; stack as usize],
                maps: Vec::new(),
                instructions: 0,
            },
            size: stack as usize + params.len(),
        })
    }

    fn launch_cycles(&self, launch: &ThumbLaunch) -> u64 {
        launch.cpu.cycles
    }

    fn run(&mut self, launch: &mut ThumbLaunch, host: &mut dyn KernelHost, budget: u32) -> Step {
        let now = host.ticks();
        let Some(m) = self.modules.get_mut(&launch.module) else {
            return Step::Returned(status::CANCELED.into());
        };
        let stack_len = launch.stack.len() as u32;
        let mut regions = [
            Region {
                base: CODE_BASE,
                bytes: &mut m.code,
                writable: false,
                executable: true,
            },
            Region {
                base: STACK_TOP - stack_len,
                bytes: &mut launch.stack,
                writable: true,
                executable: false,
            },
            Region {
                base: DATA_BASE,
                bytes: &mut m.data,
                writable: true,
                executable: false,
            },
            Region {
                base: PARAM_BASE,
                bytes: &mut launch.params,
                writable: true,
                executable: false,
            },
            Region {
                base: ENV_BASE,
                bytes: &mut m.env,
                writable: false,
                executable: false,
            },
        ];
        let mut mem = Memory {
            regions: &mut regions,
            mapped: Some(Mapped {
                base: MAPPED_BASE,
                handles: &mut launch.maps,
                host,
            }),
        };
        let cpu = &mut launch.cpu;

        let mut ran = 0u32;
        let step = loop {
            if ran >= budget {
                break Step::Yielded;
            }
            ran += 1;
            match cpu.step(&mut mem) {
                Ok(()) => continue,
                Err(Stop::Idle) => break Step::Yielded,
                Err(Stop::Fault(f)) => break Step::Faulted(f),
                Err(Stop::Trampoline(address)) => {
                    let slot = (address - TRAMPOLINE_BASE) / 4;
                    if address & 3 != 0 {
                        break Step::Faulted(Fault {
                            kind: Fault::MEMORY,
                            address,
                        });
                    }
                    let maps_full =
                        mem.mapped.as_ref().is_some_and(|m| m.handles.len() >= MAX_MAPPED);
                    match trampoline(slot, cpu, &mut mem, maps_full, now) {
                        Outcome::Return(v) => {
                            cpu.r[0] = v;
                            cpu.r[PC] = cpu.r[LR] & !1;
                        }
                        Outcome::Exit(v) => break Step::Returned(v),
                        Outcome::Fault(address) => {
                            break Step::Faulted(Fault {
                                kind: Fault::MEMORY,
                                address,
                            })
                        }
                    }
                }
            }
        };
        drop(mem);
        launch.instructions += u64::from(ran);
        self.instructions += u64::from(ran);
        step
    }
}

/// The program counter of a launch, for tests and debugging
pub fn pc(launch: &ThumbLaunch) -> u32 {
    launch.cpu.r[PC]
}
