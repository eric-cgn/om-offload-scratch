//! om-runtime's built-ins, built for the RP2350's target, thumbv8m.main-none-eabihf, with the
//! release profile. tools/calibrate loads this into an emulated Cortex-M33 and calls the
//! functions here to count what each built-in call costs. A call goes through
//! `Space::call_builtin`, the same code the firmware runs, so it includes the schema check, the
//! allocations and the built-in itself.

#![no_std]
#![no_main]

extern crate alloc;

use core::panic::PanicInfo;
use core::ptr::addr_of_mut;

use embedded_alloc::LlffHeap as Heap;
use om_runtime::builtins::Registry;
use om_runtime::space::Space;

#[global_allocator]
static HEAP: Heap = Heap::empty();

const HEAP_SIZE: usize = 1 << 21;
static mut HEAP_MEM: [u8; HEAP_SIZE] = [0; HEAP_SIZE];

/// The host writes a call's arguments here.
#[no_mangle]
pub static mut OM_INPUT: [u8; 8192] = [0; 8192];
/// A call leaves its status, its output's length, its work bytes and its output here.
#[no_mangle]
pub static mut OM_OUTPUT: [u8; 8192] = [0; 8192];

struct State {
    registry: Registry,
    space: Space,
    room: usize,
}

static mut STATE: Option<State> = None;

#[allow(static_mut_refs)]
fn state() -> &'static mut State {
    unsafe { STATE.as_mut().unwrap() }
}

/// A fixed sequence, so every run of the calibration counts the same instructions. It is not
/// random and no device would use it.
fn measuring_random(out: &mut [u8]) {
    static mut X: u32 = 0x1234_5678;
    for b in out {
        unsafe {
            X ^= X << 13;
            X ^= X >> 17;
            X ^= X << 5;
            *b = X as u8;
        }
    }
}

#[no_mangle]
pub extern "C" fn om_setup() {
    unsafe {
        HEAP.init(addr_of_mut!(HEAP_MEM) as usize, HEAP_SIZE);
        om_runtime::crypto::builtins::set_random_source(measuring_random);
        STATE = Some(State {
            registry: Registry::standard(),
            space: Space::default(),
            room: 1 << 20,
        });
    }
}

/// Finds a built-in whose name is the first `len` bytes of OM_INPUT.
#[no_mangle]
#[allow(static_mut_refs)]
pub extern "C" fn om_find(len: u32, version: u32) -> u32 {
    let s = state();
    let name = unsafe { &OM_INPUT[..len as usize] };
    s.space.builtin_id(&s.registry, name, version).unwrap_or(0)
}

/// Calls a built-in with the first `in_len` bytes of OM_INPUT as its arguments. `created` is the
/// handle the call binds to the memory it makes, or 0.
#[no_mangle]
#[allow(static_mut_refs)]
pub extern "C" fn om_call(id: u32, in_len: u32, out_max: u32, created: u32) -> i32 {
    let s = state();
    let mut created = (created != 0).then_some(created);
    let input = unsafe { &OM_INPUT[..in_len as usize] };
    let called = s.space.call_builtin(
        &s.registry,
        &mut created,
        &mut s.room,
        id,
        input,
    );
    let _ = out_max;
    let out = unsafe { &mut OM_OUTPUT };
    out[0..4].copy_from_slice(&called.status.to_le_bytes());
    out[4..8].copy_from_slice(&(called.output.len() as u32).to_le_bytes());
    out[8..12].copy_from_slice(&(called.work as u32).to_le_bytes());
    let n = called.output.len().min(out.len() - 12);
    out[12..12 + n].copy_from_slice(&called.output[..n]);
    called.status
}

/// Puts the first `len` bytes of OM_INPUT in plain memory at `offset`. The calibration uses it to
/// fill memory, where a program would copy bytes in.
#[no_mangle]
#[allow(static_mut_refs)]
pub extern "C" fn om_poke(handle: u32, offset: u32, len: u32) -> i32 {
    let input = unsafe { &OM_INPUT[..len as usize] };
    state().space.write(handle, offset, input).into()
}

/// Puts `len` bytes of plain memory from `offset` at the start of OM_OUTPUT.
#[no_mangle]
#[allow(static_mut_refs)]
pub extern "C" fn om_peek(handle: u32, offset: u32, len: u32) -> i32 {
    let out = unsafe { &mut OM_OUTPUT };
    match state().space.read(handle, offset, len) {
        Some(bytes) => {
            out[..bytes.len()].copy_from_slice(bytes);
            0
        }
        None => i32::from(om_runtime::status::BAD_MEM),
    }
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {
        cortex_m::asm::bkpt();
    }
}
