//! The two kernels of the module. `start` makes the decoder's state, and `picture` decodes one
//! picture and draws it in the Mac's 256 system colors.

use crate::h263::Decoder;
use core::slice::from_raw_parts_mut;

/// `om_env` in OffloadKernel.h
#[repr(C)]
pub struct Env {
    abi_version: u32,
    import_count: u32,
    imports: *const u32,
    find_builtin: extern "C" fn(*const u8, u32) -> u32,
    call_builtin: extern "C" fn(u32, *const u8, u32) -> i32,
    ticks: extern "C" fn() -> u32,
    log: extern "C" fn(*const u8),
    mem_alloc: extern "C" fn(u32) -> u32,
    mem_free: extern "C" fn(u32) -> i32,
    mem: extern "C" fn(u32, *mut u32) -> *mut u8,
    mem_create: extern "C" fn(u32) -> u32,
}

const BAD_PARAM: i32 = -7;
const NO_MEMORY: i32 = -8;
const BAD_MEM: i32 = -17;

impl Env {
    /// Maps a block. The caller must not map one block twice.
    unsafe fn block(&self, handle: u32) -> Option<&'static mut [u8]> {
        let mut length = 0;
        let p = (self.mem)(handle, &mut length);
        (!p.is_null()).then(|| from_raw_parts_mut(p, length as usize))
    }
}

/// Reads the parameters, which are big-endian numbers.
unsafe fn numbers<const N: usize>(params: *const u32, length: u32) -> Option<[usize; N]> {
    (length as usize >= N * 4).then(|| core::array::from_fn(|i| u32::from_be(*params.add(i)) as usize))
}

/// start(width, height) makes the state under the handle that the launch creates.
unsafe extern "C" fn start(env: &Env, params: *const u32, length: u32) -> i32 {
    let Some([width, height]) = numbers(params, length) else { return BAD_PARAM };
    let Some(size) = Decoder::size(width, height) else { return BAD_PARAM };
    let state = (env.mem_create)(size as u32);
    if state == 0 {
        return NO_MEMORY;
    }
    let Some(memory) = env.block(state) else { return BAD_MEM };
    Decoder::create(memory, width, height);
    0
}

/// picture(state, data, length, pixels) decodes the picture in the first `length` bytes of
/// `data`. It draws the picture in `pixels`, one byte a pixel, unless that is 0.
unsafe extern "C" fn picture(env: &Env, params: *const u32, length: u32) -> i32 {
    let Some([state, data, size, pixels]) = numbers(params, length) else { return BAD_PARAM };
    if state == data || state == pixels || data == pixels {
        return BAD_PARAM;
    }
    let (Some(state), Some(data)) = (env.block(state as u32), env.block(data as u32)) else { return BAD_MEM };
    let Some(data) = data.get(..size) else { return BAD_PARAM };
    let Ok(mut decoder) = Decoder::open(state) else { return BAD_MEM };
    // A damaged picture leaves its frame partly drawn, and the movie goes on.
    let _ = decoder.picture(data);
    let size = decoder.width * decoder.height;
    let mut status = 0;
    if pixels != 0 {
        match env.block(pixels as u32).and_then(|p| p.get_mut(..size)) {
            Some(out) => decoder.to_colors(out),
            None => status = BAD_MEM,
        }
    }
    decoder.close();
    status
}

/// `om_export_record` in OffloadKernel.h
#[repr(C)]
struct Export {
    name: [u8; 28],
    entry: unsafe extern "C" fn(&Env, *const u32, u32) -> i32,
    stack: u32,
}
const fn name(s: &[u8]) -> [u8; 28] {
    let mut n = [0; 28];
    let mut i = 0;
    while i < s.len() {
        n[i] = s[i];
        i += 1;
    }
    n
}
#[no_mangle]
#[link_section = ".om.exports"]
static OM_EXPORTS: [Export; 2] = [
    Export { name: name(b"start"), entry: start, stack: 1024 },
    Export { name: name(b"picture"), entry: picture, stack: 4096 },
];

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // An undefined instruction ends the launch with a fault.
    unsafe { core::arch::asm!("udf #0", options(noreturn)) }
}
