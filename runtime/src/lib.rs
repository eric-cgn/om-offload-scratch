//! The device side of the Offload Manager.
//!
//! This crate is the runtime that every Offload device carries. It knows nothing about the
//! transport. A device hands it each request it receives, a header and a payload, and sends
//! back the messages the runtime queues. docs/protocol.md describes the
//! requests and the messages.
//!
//! The runtime follows the shape of CUDA's driver API. A host opens a context, loads a module
//! into it, finds a function in the module and launches it on a stream. Every piece of work
//! the device does is a launch of a compiled kernel. Built-ins are functions in the device's
//! firmware, named and versioned one by one, and only kernels call them. A kernel takes one
//! step. It runs once, works on device memory and returns a status.
//!
//! A device gives the runtime its kernel executor through the [`Executor`] trait.
//!
//! The crate is `no_std` with `alloc`, so the same code runs in an emulator and in firmware.

#![no_std]

extern crate alloc;

pub mod builtins;
pub mod costs;
pub mod crypto;
pub mod executor;
pub mod header;
pub mod module;
mod runtime;
pub mod schema;
pub mod space;
#[cfg(feature = "stand-in")]
pub mod stand_in;
pub mod status;
pub mod thumb;
pub mod trace;
pub mod wire;

pub use builtins::{Builtin, BuiltinFn, Registry};
pub use executor::{Executor, Fault, KernelHost, LoadError, Step};
pub use runtime::{Config, Runtime, Timing, RUN_RESERVE, STEP_BYTES};
pub use status::Status;
pub use wire::{Message, RequestError, SendError};

/// The version of the runtime. The high byte is the major version and the low byte is the
/// minor version, so 0005h is version 0.5.
pub const RUNTIME_VERSION: u16 = 0x0005;
