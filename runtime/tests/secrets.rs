//! Opaque memory is cleared when it is freed and when its context closes.
//!
//! The test binary has its own allocator, which looks at the bytes of a block of a size no
//! other allocation here uses just before it gives the block back. A block that still held its
//! secret would show up as bytes that aren't zero.

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use common::u32_arg;
use om_runtime::space::Space;
use om_runtime::thumb::ThumbExecutor;
use om_runtime::wire::CALL_CLOSE_CONTEXT;
use om_runtime::{Config, Registry};

const CALL: &[u8] = include_bytes!("../../kernels/build/call-tv6m.omm");
/// A size nothing else here allocates
const SIZE: usize = 4177;

static FREED: AtomicUsize = AtomicUsize::new(0);
static DIRTY: AtomicUsize = AtomicUsize::new(0);

struct Watch;

unsafe impl GlobalAlloc for Watch {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if l.size() == SIZE {
            FREED.fetch_add(1, Ordering::SeqCst);
            if std::slice::from_raw_parts(p, SIZE).iter().any(|b| *b != 0) {
                DIRTY.fetch_add(1, Ordering::SeqCst);
            }
        }
        System.dealloc(p, l)
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        System.realloc(p, l, n)
    }
}

#[global_allocator]
static A: Watch = Watch;

#[test]
fn opaque_memory_is_cleared_when_it_is_freed_and_when_the_context_closes() {
    // Freeing opaque memory directly clears it.
    let mut space = Space::default();
    let mut room = 1 << 20;
    space.alloc(1, &mut room, SIZE as u32, Some("secret")).unwrap();
    space.blocks.get_mut(&1).unwrap().bytes.fill(0xAA);
    let before = FREED.load(Ordering::SeqCst);
    space.free(&mut room, 1);
    assert_eq!(FREED.load(Ordering::SeqCst), before + 1, "the block was freed");

    // mem.free frees a secret and clears it, and closing the context clears what is left.
    let mut host = common::Host::with(Config::default(), Registry::standard(), ThumbExecutor::new(|| 0));
    let ctx = host.open();
    let s = host.first_stream(ctx);
    let module = host.load_ok(ctx, CALL);
    let call = host.function(ctx, module, "call");
    host.alloc(ctx, s, call, 1, 16);
    let zero = host.call_request(ctx, s, call, "hkdf.sha256.zero", 2, &[]);
    host.step(zero);
    for handle in [3, 4] {
        let mut a = Vec::new();
        for v in [2, 1, 0, 16, SIZE as u32] {
            u32_arg(&mut a, v);
        }
        let r = host.call_request(ctx, s, call, "hkdf.sha256.expand", handle, &a);
        host.step(r);
    }
    assert_eq!(host.wait(ctx, s), (0, 0));
    let before = FREED.load(Ordering::SeqCst);
    host.free(ctx, s, call, 3);
    assert_eq!(host.wait(ctx, s), (0, 0), "mem.free takes opaque memory");
    assert!(FREED.load(Ordering::SeqCst) > before);
    let before = FREED.load(Ordering::SeqCst);
    host.ask(CALL_CLOSE_CONTEXT, ctx, &[]);
    assert!(FREED.load(Ordering::SeqCst) > before, "closing the context freed the second secret");
    assert_eq!(DIRTY.load(Ordering::SeqCst), 0, "a block was freed with its bytes still in it");
}
