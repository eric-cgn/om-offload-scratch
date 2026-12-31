//! An H.263 video decoder that a Mac program carries with it and loads into an Offload device.
//! The device needs no video support of its own.
#![cfg_attr(target_os = "none", no_std)]

mod codec;
pub mod h263;
#[cfg(target_os = "none")]
mod kernel;
