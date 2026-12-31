//! The kernel executor, which runs the kernels of loaded modules.
//!
//! The runtime keeps contexts, modules, streams and device memory, and it decides which launch
//! runs next. An executor turns a module section into something it can run,
//! starts launches and runs each one for a while when the runtime asks. Nothing here depends on
//! the kind of code a kernel is, so a device can use an executor for whichever architectures it
//! lists.
//!
//! A running launch reaches the device only through [`KernelHost`], which the runtime gives the
//! executor for each run.

use alloc::vec::Vec;

use crate::status::Status;

/// How a run of a launch ended
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// The kernel returned this value.
    Returned(i32),
    /// The kernel used its budget and can run again.
    Yielded,
    /// The kernel faulted, and the launch is over.
    Faulted(Fault),
}

/// Why a kernel faulted. The completion of a launch that faulted carries both fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fault {
    pub kind: u32,
    /// The address the kernel touched, or 0 when the fault has none
    pub address: u32,
}

impl Fault {
    /// The kernel touched memory outside its own. A stack overflow is one of these.
    pub const MEMORY: u32 = 1;
    /// The kernel ran an instruction it can't run.
    pub const INSTRUCTION: u32 = 2;
    /// The kernel made an access that isn't aligned to its size.
    pub const ALIGNMENT: u32 = 3;
}

/// A built-in that a module imports and the device doesn't have
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MissingImport {
    pub name: Vec<u8>,
    pub version: u32,
}

/// Why a module section didn't load
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoadError {
    Status(Status),
    MissingImport(MissingImport),
}

/// A module section that an executor loaded
pub struct Loaded<M> {
    pub exec: M,
    /// The names of the kernels the module exports, in the order the executor numbers them
    pub exports: Vec<Vec<u8>>,
    /// The device memory the loaded module takes
    pub size: usize,
}

/// A launch that an executor started
pub struct Started<L> {
    pub exec: L,
    /// The device memory the launch takes while it runs
    pub size: usize,
}

/// What a running kernel reaches on the device. Everything happens in the launch's context.
pub trait KernelHost {
    /// Writes a line to the device's log.
    fn log(&mut self, text: &str);
    /// Gives the context's id for a built-in, or 0 when the device has none by that name and
    /// version.
    fn find_builtin(&mut self, name: &[u8], version: u32) -> u32;
    /// Calls a built-in by its id with encoded arguments and gives its status. The built-in's
    /// results go nowhere, because a kernel works on device memory.
    fn call_builtin(&mut self, id: u32, input: &[u8]) -> i32;
    /// Allocates plain device memory under a new handle that the device picks, with the top bit
    /// set. The memory lasts until it is freed or the context closes.
    fn mem_alloc(&mut self, size: u32) -> Result<u32, Status>;
    /// Allocates plain device memory under the handle the Mac gave the launch. A launch can do
    /// this once.
    fn mem_create(&mut self, size: u32) -> Result<u32, Status>;
    /// Frees device memory of the context.
    fn mem_free(&mut self, handle: u32) -> Status;
    /// Gives the bytes of plain device memory of the context, or None for any other handle.
    fn mem(&mut self, handle: u32) -> Option<&mut [u8]>;
    /// Milliseconds since the device started, on the device's own clock
    fn ticks(&mut self) -> u32;
}

/// The executor of one device
pub trait Executor {
    /// A loaded module, ready to launch kernels from
    type Module;
    /// A launch that has started
    type Launch;

    /// The kernel architectures this executor runs, in the device's order of preference
    fn arches(&self) -> &[[u8; 4]];

    /// Milliseconds since the device started
    fn ticks(&self) -> u32;

    /// Loads one section of a module, whose architecture is one of [`Executor::arches`].
    /// `resolve` gives the context's id for each built-in the section imports, or None when the
    /// device doesn't have it.
    fn load(
        &mut self,
        arch: [u8; 4],
        section: &[u8],
        resolve: &mut dyn FnMut(&[u8], u32) -> Option<u32>,
    ) -> Result<Loaded<Self::Module>, LoadError>;

    /// Frees a module that the runtime no longer needs. None of its launches are running.
    fn unload(&mut self, module: Self::Module) {
        drop(module);
    }

    /// Starts a launch of the export numbered `export` with its parameter block.
    fn start(
        &mut self,
        module: &Self::Module,
        export: usize,
        params: &[u8],
    ) -> Result<Started<Self::Launch>, Status>;

    /// Runs a launch for at most about `budget` units of work.
    fn run(&mut self, launch: &mut Self::Launch, host: &mut dyn KernelHost, budget: u32) -> Step;

    /// The device clock cycles a launch's own code has taken so far. An executor that doesn't
    /// count them gives 0.
    fn launch_cycles(&self, _launch: &Self::Launch) -> u64 {
        0
    }
}
