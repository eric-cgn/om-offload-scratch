//! Tests of device memory, built-in schemas and built-in steps, with the compiled call kernel run
//! by the ARMv6-M interpreter

mod common;

use common::{hex, u32_arg, BUDGET};
use om_runtime::builtins::{BuiltinCtx, SHA256_STATE, SHA256_STATE_LEN};
use om_runtime::status::*;
use om_runtime::thumb::ThumbExecutor;
use om_runtime::wire::*;
use om_runtime::{Builtin, Config, Registry};

type Host = common::Host<ThumbExecutor>;

const CALL: &[u8] = include_bytes!("../../kernels/build/call-tv6m.omm");
const SELFTEST: &[u8] = include_bytes!("../../kernels/build/selftest-tv6m.omm");

const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const TWO_BLOCK: &str = "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1";
const TWO_BLOCK_MSG: &[u8] = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
/// SHA-256 of the 1 MB message whose byte i is (i * 31 + 7) mod 256, from Python's hashlib
const ONE_MB: &str = "06b7bbfb7824aa03382051691630eb26de85102d1b08a81e907ec0744cd8a286";

/// A built-in with a tag of its own, for tests of opaque memory with the wrong tag
fn other_init(ctx: &mut dyn BuiltinCtx, _: &[u8], out: &mut [u8], n: &mut usize) -> i32 {
    match ctx.alloc(16, "test.other") {
        Ok(h) => {
            out[..4].copy_from_slice(&h.to_le_bytes());
            *n = 4;
            0
        }
        Err(e) => e.into(),
    }
}

fn host() -> Host {
    let mut builtins = Registry::standard();
    builtins.register(Builtin {
        name: "test.other.init",
        version: 1,
        schema: "test.other.init() -> mem<test.other>",
        tags: &["test.other"],
        run: other_init,
    });
    Host::with(Config::default(), builtins, ThumbExecutor::new(|| 0))
}

/// Opens a context with the call kernel loaded. It gives the context, its first stream and
/// the call kernel's function.
fn setup(host: &mut Host) -> (u32, u32, u32) {
    let ctx = host.open();
    let m = host.load_ok(ctx, CALL);
    let call = host.function(ctx, m, "call");
    (ctx, host.first_stream(ctx), call)
}

fn pattern(range: std::ops::Range<usize>) -> Vec<u8> {
    range.map(|i| (i * 31 + 7) as u8).collect()
}

/// Runs a built-in as one step and gives the status the stream reports, which is 0 when the
/// step succeeded. A failed step is reported once, and the stream works again.
fn status_of(host: &mut Host, ctx: u32, s: u32, call: u32, builtin: &str, created: u32, args: &[u8]) -> Status {
    let r = host.call_request(ctx, s, call, builtin, created, args);
    host.step(r);
    host.wait(ctx, s).0
}

/// A call whose arguments are words
fn words(vs: &[u32]) -> Vec<u8> {
    let mut a = Vec::new();
    for &v in vs {
        u32_arg(&mut a, v);
    }
    a
}

/// The parameter block of a kernel, whose numbers are big-endian
fn be_words(vs: &[u32]) -> Vec<u8> {
    vs.iter().flat_map(|v| v.to_be_bytes()).collect()
}

/// Copies bytes in as one step and gives the status the stream reports.
fn copy_in_status(host: &mut Host, ctx: u32, s: u32, handle: u32, offset: u32, data: &[u8]) -> Status {
    let r = host.copy_in_request(ctx, s, handle, offset, data);
    host.step(r);
    host.wait(ctx, s).0
}

fn init(host: &mut Host, ctx: u32, s: u32, call: u32, state: u32) {
    assert_eq!(status_of(host, ctx, s, call, "hash.sha256.init", state, &[]), 0);
}

#[test]
fn sha256_of_a_megabyte_with_a_device_buffer_and_one_wait() {
    let mut host = host();
    let (ctx, s, call) = setup(&mut host);
    let free = host.rt.memory_free();
    // A buffer for the data, a place for the digest and the state, all named by the Mac.
    const BUF: u32 = 4000;
    host.alloc(ctx, s, call, 1, BUF);
    host.alloc(ctx, s, call, 2, 32);
    let r = host.call_request(ctx, s, call, "hash.sha256.init", 3, &[]);
    host.step(r);
    assert_eq!(host.rt.memory_free(), free - BUF - 32 - SHA256_STATE_LEN);

    // Each piece is a copy into the buffer and an update of it. Eight pieces go in each SEND,
    // and nothing waits until the end.
    let total = 1 << 20;
    let mut at = 0;
    let mut requests = Vec::new();
    while at < total {
        let end = (at + BUF as usize).min(total);
        requests.push(host.copy_in_request(ctx, s, 1, 0, &pattern(at..end)).1);
        let u = words(&[3, 1, 0, (end - at) as u32]);
        requests.push(host.call_request(ctx, s, call, "hash.sha256.update", 0, &u).1);
        at = end;
    }
    requests.push(host.call_request(ctx, s, call, "hash.sha256.final", 0, &words(&[3, 2, 0])).1);
    for pack in requests.chunks(16) {
        let mut rest = pack;
        while !rest.is_empty() {
            match host.send_pack(rest) {
                Ok(()) => rest = &[],
                Err(om_runtime::SendError::NoRoom { taken }) => {
                    rest = &rest[taken as usize..];
                    host.rt.run(BUDGET);
                }
                Err(e) => panic!("{:?}", e),
            }
        }
        host.rt.run(BUDGET);
    }
    assert_eq!(host.wait(ctx, s), (NO_ERR, 0));
    assert_eq!(host.read(ctx, s, call, 2, 0, 32).unwrap(), hex(ONE_MB));
    // Final freed the state.
    assert_eq!(host.rt.memory_free(), free - BUF - 32);
    assert_eq!(status_of(&mut host, ctx, s, call, "hash.sha256.update", 0, &words(&[3, 1, 0, 1])), BAD_MEM);
}

#[test]
fn sha256_fips_vectors() {
    let mut host = host();
    let (ctx, s, call) = setup(&mut host);
    host.alloc(ctx, s, call, 1, 64);
    host.alloc(ctx, s, call, 2, 32);
    for (state, msg, want) in [(3, &b"abc"[..], ABC), (4, TWO_BLOCK_MSG, TWO_BLOCK)] {
        init(&mut host, ctx, s, call, state);
        host.write(ctx, s, call, 1, 0, msg);
        let r = host.call_request(ctx, s, call, "hash.sha256.update", 0, &words(&[state, 1, 0, msg.len() as u32]));
        host.step(r);
        let r = host.call_request(ctx, s, call, "hash.sha256.final", 0, &words(&[state, 2, 0]));
        host.step(r);
        assert_eq!(host.read(ctx, s, call, 2, 0, 32).unwrap(), hex(want));
    }
    // An update takes a range of the data, so a digest can start part way in.
    init(&mut host, ctx, s, call, 5);
    host.write(ctx, s, call, 1, 0, b"xxabcyy");
    let r = host.call_request(ctx, s, call, "hash.sha256.update", 0, &words(&[5, 1, 2, 3]));
    host.step(r);
    let r = host.call_request(ctx, s, call, "hash.sha256.final", 0, &words(&[5, 2, 0]));
    host.step(r);
    assert_eq!(host.read(ctx, s, call, 2, 0, 32).unwrap(), hex(ABC));
    // Ranges that run past the end are refused. A final writes its digest into `out` at an
    // offset, and the state survives a refusal.
    init(&mut host, ctx, s, call, 6);
    assert_eq!(status_of(&mut host, ctx, s, call, "hash.sha256.update", 0, &words(&[6, 1, 60, 5])), BAD_MEM);
    assert_eq!(status_of(&mut host, ctx, s, call, "hash.sha256.final", 0, &words(&[6, 2, 1])), BAD_MEM);
    assert_eq!(status_of(&mut host, ctx, s, call, "hash.sha256.final", 0, &words(&[6, 1, 32])), 0);
}

#[test]
fn state_is_opaque() {
    let mut host = host();
    let (ctx, s, call) = setup(&mut host);
    init(&mut host, ctx, s, call, 7);
    host.alloc(ctx, s, call, 1, 200);
    // The mem built-ins can't read, write or copy it. They can free it, which the secrets test covers.
    assert_eq!(host.read(ctx, s, call, 7, 0, 4).unwrap_err().0, BAD_MEM);
    assert_eq!(copy_in_status(&mut host, ctx, s, 7, 0, b"x"), BAD_MEM);
    assert_eq!(status_of(&mut host, ctx, s, call, "mem.copy", 0, &words(&[7, 0, 1, 0, 16])), BAD_MEM);
    // A kernel can't map it.
    let m = host.load_ok(ctx, SELFTEST);
    let f = host.function(ctx, m, "mem_test");
    let k = host.stream(ctx);
    let (id, r) = host.launch_request(ctx, k, f, 2, &be_words(&[1, 7]));
    host.step((id, r));
    assert_eq!(host.wait(ctx, k), (NO_ERR, 0));
    assert_eq!(host.read(ctx, s, call, 1, 68, 4).unwrap(), 1u32.to_be_bytes());
    // Only final, or closing the context, frees it.
    assert_eq!(status_of(&mut host, ctx, s, call, "hash.sha256.update", 0, &words(&[7, 1, 0, 3])), 0);
    assert_eq!(status_of(&mut host, ctx, s, call, "hash.sha256.final", 0, &words(&[7, 1, 0])), 0);
}

#[test]
fn handles_of_another_context_and_another_tag_are_refused() {
    let mut host = host();
    let (a, sa, ca) = setup(&mut host);
    let (b, sb, cb) = setup(&mut host);
    init(&mut host, a, sa, ca, 1);
    host.alloc(a, sa, ca, 2, 16);
    host.alloc(b, sb, cb, 3, 16);
    // Context b has no memory 1 or 2, though they have those numbers in a.
    assert_eq!(status_of(&mut host, b, sb, cb, "hash.sha256.update", 0, &words(&[1, 3, 0, 1])), BAD_MEM);
    assert_eq!(status_of(&mut host, b, sb, cb, "hash.sha256.final", 0, &words(&[1, 3, 0])), BAD_MEM);
    assert_eq!(host.read(b, sb, cb, 2, 0, 4).unwrap_err().0, BAD_MEM);
    assert_eq!(status_of(&mut host, b, sb, cb, "mem.free", 0, &2u32.to_le_bytes()), BAD_MEM);
    // Context a can't use b's memory either.
    assert_eq!(host.read(a, sa, ca, 3, 0, 4).unwrap_err().0, BAD_MEM);
    assert_eq!(host.read(a, sa, ca, 2, 0, 4).unwrap(), vec![0; 4]);
    // Opaque memory with another tag, and plain memory, aren't SHA-256 state.
    let r = host.call_request(a, sa, ca, "test.other.init", 4, &[]);
    host.step(r);
    assert_eq!(host.wait(a, sa), (NO_ERR, 0));
    assert_eq!(status_of(&mut host, a, sa, ca, "hash.sha256.update", 0, &words(&[4, 2, 0, 1])), BAD_MEM);
    assert_eq!(status_of(&mut host, a, sa, ca, "hash.sha256.update", 0, &words(&[2, 2, 0, 1])), BAD_MEM);
    // A built-in id of a's means nothing in b until b finds it.
    let built = host.launch_request(b, sb, cb, 0, &call_args(99, &[]));
    host.step(built);
    assert_eq!(host.wait(b, sb).0, NOT_FOUND);
    // The state still works in a.
    assert_eq!(status_of(&mut host, a, sa, ca, "hash.sha256.update", 0, &words(&[1, 2, 0, 1])), 0);
}

#[test]
fn closing_a_context_frees_what_built_ins_allocated() {
    let mut host = host();
    let free = host.rt.memory_free();
    let (ctx, s, call) = setup(&mut host);
    for h in 1..=5 {
        init(&mut host, ctx, s, call, h);
    }
    host.alloc(ctx, s, call, 6, 1000);
    assert!(host.rt.memory_free() < free - 5 * SHA256_STATE_LEN - 1000);
    host.send(CALL_CLOSE_CONTEXT, ctx, 0, &[]);
    host.drain();
    assert_eq!(host.rt.memory_free(), free);
    // A new context has none of those handles, and may name the same numbers.
    let (c, cs, ccall) = setup(&mut host);
    assert_eq!(status_of(&mut host, c, cs, ccall, "hash.sha256.final", 0, &words(&[1, 6, 0])), BAD_MEM);
    init(&mut host, c, cs, ccall, 1);
}

#[test]
fn arguments_are_checked_against_the_schema() {
    let mut host = host();
    let (ctx, s, call) = setup(&mut host);
    init(&mut host, ctx, s, call, 1);
    host.alloc(ctx, s, call, 2, 16);
    // An argument too many
    assert_eq!(status_of(&mut host, ctx, s, call, "hash.sha256.update", 0, &words(&[1, 2, 0, 1, 0])), BAD_PARAM);
    // An argument missing
    assert_eq!(status_of(&mut host, ctx, s, call, "hash.sha256.update", 0, &words(&[1, 2, 0])), BAD_PARAM);
    // An argument init doesn't take
    assert_eq!(status_of(&mut host, ctx, s, call, "hash.sha256.init", 8, &[0; 4]), BAD_PARAM);
    // None of those touched the state.
    assert_eq!(status_of(&mut host, ctx, s, call, "hash.sha256.update", 0, &words(&[1, 2, 0, 3])), 0);
}

#[test]
fn a_copy_in_on_a_stream_lands_in_order() {
    let mut host = host();
    let (ctx, s, call) = setup(&mut host);
    host.alloc(ctx, s, call, 1, 16);
    host.write(ctx, s, call, 1, 0, b"before");
    // Queue everything in one SEND before the device runs, with reads between the writes.
    let read = |host: &mut Host| host.copy_out_request(ctx, s, 1, 0, 6);
    let (r1, read1) = read(&mut host);
    let (_, write) = host.copy_in_request(ctx, s, 1, 0, b"after!");
    let (r2, read2) = read(&mut host);
    host.send_pack(&[read1, write, read2]).unwrap();
    host.rt.run(BUDGET);
    host.drain();
    assert_eq!(host.data, vec![(r1, b"before".to_vec()), (r2, b"after!".to_vec())]);
}

#[test]
fn mem_copy_and_ranges() {
    let mut host = host();
    let (ctx, s, call) = setup(&mut host);
    host.alloc(ctx, s, call, 1, 64);
    host.alloc(ctx, s, call, 2, 64);
    host.write(ctx, s, call, 1, 0, b"0123456789");
    assert_eq!(status_of(&mut host, ctx, s, call, "mem.copy", 0, &words(&[1, 2, 2, 10, 5])), 0);
    assert_eq!(host.read(ctx, s, call, 2, 10, 5).unwrap(), b"23456");
    // Ranges past the end
    assert_eq!(status_of(&mut host, ctx, s, call, "mem.copy", 0, &words(&[1, 60, 2, 0, 5])), BAD_MEM);
}

#[test]
fn mem_alloc_and_free() {
    let mut host = host();
    let (ctx, s, call) = setup(&mut host);
    let free_before = host.rt.memory_free();
    host.alloc(ctx, s, call, 1, 100);
    assert_eq!(host.wait(ctx, s), (NO_ERR, 0));
    assert_eq!(host.rt.memory_free(), free_before - 100);
    assert_eq!(host.read(ctx, s, call, 1, 0, 2).unwrap(), vec![0, 0]);
    host.write(ctx, s, call, 1, 96, b"abcd");
    assert_eq!(host.read(ctx, s, call, 1, 96, 4).unwrap(), b"abcd");
    assert_eq!(copy_in_status(&mut host, ctx, s, 1, 97, b"abcd"), BAD_MEM);
    assert_eq!(host.read(ctx, s, call, 1, 100, 1).unwrap_err().0, BAD_MEM);
    assert_eq!(host.read(ctx, s, call, 1001, 0, 1).unwrap_err().0, BAD_MEM);
    assert_eq!(status_of(&mut host, ctx, s, call, "mem.alloc", 2, &0u32.to_le_bytes()), BAD_PARAM);
    assert_eq!(status_of(&mut host, ctx, s, call, "mem.alloc", 2, &(1u32 << 24).to_le_bytes()), NO_MEMORY);
    // A failed alloc binds nothing, so the handle is still free to name.
    host.alloc(ctx, s, call, 2, 8);
    assert_eq!(host.wait(ctx, s), (NO_ERR, 0));
    host.free(ctx, s, call, 1);
    host.free(ctx, s, call, 2);
    assert_eq!(host.wait(ctx, s), (NO_ERR, 0));
    assert_eq!(host.rt.memory_free(), free_before);
    assert_eq!(status_of(&mut host, ctx, s, call, "mem.free", 0, &1u32.to_le_bytes()), BAD_MEM);
    assert_eq!(host.read(ctx, s, call, 1, 0, 1).unwrap_err().0, BAD_MEM);
    // The wire has no memory calls, and no messages.
    assert_eq!(host.ask(10, ctx, &[0; 12]).status, BAD_CALL);
    assert_eq!(host.ask(23, ctx, &[0; 12]).status, BAD_CALL);
    // Finding a built-in gives its schema, and an unknown one isn't found.
    let (_, schema) = host.find_builtin(ctx, "hash.sha256.final", 1);
    assert_eq!(schema, "hash.sha256.final(mem<hash.sha256.state> state, mem out, u32 offset)");
    assert_eq!(host.find_builtin(ctx, "mem.free", 1).1, "mem.free(mem<*> m)");
    let m = host.ask(CALL_FIND_BUILTIN, ctx, b"\0\0\0\x01\x08hash.md5");
    assert_eq!(m.status, NOT_FOUND);
    // The one-shot hash is gone.
    let m = host.ask(CALL_FIND_BUILTIN, ctx, b"\0\0\0\x01\x0bhash.sha256");
    assert_eq!(m.status, NOT_FOUND);
}

/// The fields of a statistics reply that the test below checks
fn parse(p: &[u8]) -> (u32, u32, Vec<(u32, u32, u32, usize, u32, Vec<(u32, usize, u8)>)>, Vec<(u32, u32, u32, u32)>) {
    let be32 = |i: usize| u32::from_be_bytes(p[i..i + 4].try_into().unwrap());
    let be16 = |i: usize| u16::from_be_bytes([p[i], p[i + 1]]) as usize;
    let (total, free) = (be32(0), be32(4));
    let mut at = 10;
    let mut contexts = Vec::new();
    for _ in 0..be16(8) {
        let (ctx, plain, opaque, modules, module_bytes) =
            (be32(at), be32(at + 4), be32(at + 8), be16(at + 12), be32(at + 14));
        // Then the context's 8-byte total of device cycles
        let mut streams = Vec::new();
        let n = be16(at + 26);
        at += 28;
        for _ in 0..n {
            streams.push((be32(at), be16(at + 4), p[at + 6]));
            // Then the stream's 8-byte device cycles and 8-byte count of the steps it ran
            at += 7 + 8 + 8;
        }
        contexts.push((ctx, plain, opaque, modules, module_bytes, streams));
    }
    let mut faults = Vec::new();
    let n = be16(at);
    at += 2;
    for _ in 0..n {
        faults.push((be32(at), be32(at + 4), be32(at + 8), be32(at + 12)));
        at += 16;
    }
    // The firmware's 8-byte total of overhead cycles, 0 when the device doesn't model time
    assert_eq!(&p[at..at + 8], &[0; 8]);
    at += 8;
    // The 8-byte total of bus cycles, 0 until the device adds some
    assert_eq!(&p[at..at + 8], &[0; 8]);
    at += 8;
    assert_eq!(at, p.len());
    (total, free, contexts, faults)
}

#[test]
fn statistics() {
    let mut host = host();
    let (a, sa, ca) = setup(&mut host);
    let (b, sb, cb) = setup(&mut host);
    host.alloc(a, sa, ca, 1, 300);
    init(&mut host, b, sb, cb, 1);
    init(&mut host, b, sb, cb, 2);
    // A fault on a stream of b's
    let m = host.load_ok(b, SELFTEST);
    let f = host.function(b, m, "stray_pointer");
    let fs = host.stream(b);
    let (id, r) = host.launch_request(b, fs, f, 0, &[]);
    host.step((id, r));
    assert_eq!(host.wait(b, fs), (KERNEL_FAULT, id));

    let m = host.ask(CALL_STATISTICS, 0, &[]);
    assert_eq!(m.status, NO_ERR);
    let (total, free, contexts, faults) = parse(&m.payload);
    assert_eq!(total, 256 * 1024);
    assert_eq!(free, host.rt.memory_free());
    assert_eq!(contexts.len(), 2);
    let (ctx, plain, opaque, modules, module_bytes, streams) = &contexts[0];
    assert_eq!((*ctx, *plain, *opaque, *modules), (a, 300, 0, 1));
    assert!(*module_bytes > 0);
    assert_eq!(streams, &vec![(sa, 0, 0)]);
    let (ctx, plain, opaque, modules, _, streams) = &contexts[1];
    assert_eq!((*ctx, *plain, *opaque, *modules), (b, 0, 2 * SHA256_STATE_LEN, 2));
    assert_eq!(streams, &vec![(sb, 0, 0), (fs, 0, 0)]);
    assert_eq!(faults, vec![(b, fs, 1, 0x5000_0000)]);

    // Asking about one context gives only its entry and its faults.
    let m = host.ask(CALL_STATISTICS, 0, &a.to_be_bytes());
    let (_, _, contexts, faults) = parse(&m.payload);
    assert_eq!(contexts.len(), 1);
    assert_eq!(contexts[0].0, a);
    assert!(faults.is_empty());
    assert_eq!(host.ask(CALL_STATISTICS, 0, &999u32.to_be_bytes()).status, BAD_CONTEXT);
    // The steps waiting behind the running one show as the queue depth. The device doesn't run
    // between these requests, and a launch waits behind a running one.
    let qs = host.stream(b);
    let selftest = host.load_ok(b, SELFTEST);
    let count = host.function(b, selftest, "count_down");
    for _ in 0..3 {
        let r = host.launch_request(b, qs, count, 0, &1_000_000u32.to_be_bytes()).1;
        host.send_pack(&[r]).unwrap();
    }
    let (_, _, contexts, _) = parse(&host.rt.statistics(Some(b)));
    let streams = &contexts[0].5;
    assert_eq!(streams.iter().find(|s| s.0 == qs), Some(&(qs, 2, 1)));
}

#[test]
fn kernels_allocate_map_and_free_memory() {
    let mut host = host();
    let (ctx, cs, call) = setup(&mut host);
    let m = host.load_ok(ctx, SELFTEST);
    let f = host.function(ctx, m, "mem_test");
    host.alloc(ctx, cs, call, 1, 128);
    let free = host.rt.memory_free();
    let s = host.stream(ctx);
    // The launch carries the handle the kernel's own allocation gets.
    let (id, r) = host.launch_request(ctx, s, f, 9, &be_words(&[1, 0]));
    host.step((id, r));
    assert_eq!(host.wait(ctx, s), (NO_ERR, 0));
    let out = host.read(ctx, cs, call, 1, 64, 20).unwrap();
    let out: Vec<u32> = out.chunks(4).map(|c| u32::from_be_bytes(c.try_into().unwrap())).collect();
    // The memory's length, that mapping handle 0 failed, the kernel's memory's length and its
    // last byte, and that a second allocation failed.
    assert_eq!(out, vec![128, 1, 100, 99, 1]);
    assert_eq!(host.read(ctx, cs, call, 1, 0, 6).unwrap(), b"kernel");
    // The kernel freed what it allocated.
    assert_eq!(host.read(ctx, cs, call, 9, 0, 1).unwrap_err().0, BAD_MEM);
    assert_eq!(host.rt.memory_free(), free);
    // Without a handle to bind, the kernel can't allocate, and its step fails.
    let (id, r) = host.launch_request(ctx, s, f, 0, &be_words(&[1, 0]));
    host.step((id, r));
    assert_eq!(host.wait(ctx, s), (NO_MEMORY, id));
    // A handle that is in use can't be bound either.
    let (id, r) = host.launch_request(ctx, s, f, 1, &be_words(&[1, 0]));
    host.step((id, r));
    assert_eq!(host.wait(ctx, s), (NO_MEMORY, id));

    // Memory a kernel freed is gone from its address space.
    let f = host.function(ctx, m, "use_after_free");
    let (id, r) = host.launch_request(ctx, s, f, 9, &[]);
    host.step((id, r));
    assert_eq!(host.wait(ctx, s), (KERNEL_FAULT, id));
    let m = host.ask(CALL_STATISTICS, 0, &[]);
    let (_, _, _, faults) = parse(&m.payload);
    assert_eq!(faults, vec![(ctx, s, 1, 0x5000_0000)]);
}

#[test]
fn sha256_state_costs_what_it_says() {
    assert_eq!(SHA256_STATE_LEN, 108);
    assert_eq!(SHA256_STATE, "hash.sha256.state");
}

/// Runs a self-test kernel with one handle as its parameter block and gives the step's result.
fn run_kernel(host: &mut Host, ctx: u32, s: u32, module: u32, name: &str, report: u32) -> (u32, (Status, u32)) {
    let f = host.function(ctx, module, name);
    let (id, r) = host.launch_request(ctx, s, f, 0, &be_words(&[report]));
    host.step((id, r));
    (id, host.wait(ctx, s))
}

fn be(bytes: Vec<u8>) -> u32 {
    u32::from_be_bytes(bytes.try_into().unwrap())
}

#[test]
fn kernels_allocate_often_and_the_memory_outlives_them() {
    let mut host = host();
    let (ctx, cs, call) = setup(&mut host);
    let m = host.load_ok(ctx, SELFTEST);
    let k = host.stream(ctx);
    host.alloc(ctx, cs, call, 1, 64);
    let before = host.rt.memory_free();
    // One launch allocates twice, and the handles have the top bit set.
    assert_eq!(run_kernel(&mut host, ctx, k, m, "make_two", 1).1, (NO_ERR, 0));
    assert_eq!(before - host.rt.memory_free(), 32);
    let b = be(host.read(ctx, cs, call, 1, 0, 4).unwrap());
    assert!(b & 0x8000_0000 != 0);
    // A second kernel finds the first block through the handle that the first stored in the
    // second block, in a launch of its own.
    assert_eq!(run_kernel(&mut host, ctx, k, m, "follow", 1).1, (NO_ERR, 0));
    assert_eq!(host.read(ctx, cs, call, 1, 4, 4).unwrap(), [1, 2, 3, 4]);
    // The Mac reads the handle out of the second block, and it frees both blocks.
    let a = be(host.read(ctx, cs, call, b, 0, 4).unwrap());
    assert!(a & 0x8000_0000 != 0 && a != b);
    host.free(ctx, cs, call, a);
    host.free(ctx, cs, call, b);
    assert_eq!(host.wait(ctx, cs), (NO_ERR, 0));
    assert_eq!(host.rt.memory_free(), before);
    assert_eq!(host.read(ctx, cs, call, b, 0, 4).unwrap_err().0, BAD_MEM);
    // A freed number isn't reused while the Mac might still hold it.
    assert_eq!(run_kernel(&mut host, ctx, k, m, "make_two", 1).1, (NO_ERR, 0));
    assert!(be(host.read(ctx, cs, call, 1, 0, 4).unwrap()) != b);
    // The Mac can't name new memory with the top bit set.
    host.alloc(ctx, cs, call, 0x8000_0005, 16);
    assert_eq!(host.wait(ctx, cs).0, BAD_MEM);
}

#[test]
fn memory_a_kernel_allocated_survives_its_fault() {
    let mut host = host();
    let (ctx, cs, call) = setup(&mut host);
    let m = host.load_ok(ctx, SELFTEST);
    let k = host.stream(ctx);
    host.alloc(ctx, cs, call, 1, 16);
    let (id, error) = run_kernel(&mut host, ctx, k, m, "alloc_then_fault", 1);
    assert_eq!(error, (KERNEL_FAULT, id));
    let h = be(host.read(ctx, cs, call, 1, 0, 4).unwrap());
    assert_eq!(host.read(ctx, cs, call, h, 0, 1).unwrap(), [7]);
}

#[test]
fn contexts_keep_their_device_memory_apart() {
    let mut host = host();
    let (a, sa, ca) = setup(&mut host);
    let (b, sb, cb) = setup(&mut host);
    let (ma, mb) = (host.load_ok(a, SELFTEST), host.load_ok(b, SELFTEST));
    let (ka, kb) = (host.stream(a), host.stream(b));
    host.alloc(a, sa, ca, 1, 16);
    host.alloc(b, sb, cb, 1, 16);
    // Each context counts its own handles, so both get the same two numbers.
    assert_eq!(run_kernel(&mut host, a, ka, ma, "make_two", 1).1, (NO_ERR, 0));
    assert_eq!(run_kernel(&mut host, b, kb, mb, "make_two", 1).1, (NO_ERR, 0));
    let hb = be(host.read(a, sa, ca, 1, 0, 4).unwrap());
    assert_eq!(hb, be(host.read(b, sb, cb, 1, 0, 4).unwrap()));
    let ha = be(host.read(a, sa, ca, hb, 0, 4).unwrap());
    host.write(a, sa, ca, ha, 0, &[9, 9, 9, 9]);
    assert_eq!(host.read(a, sa, ca, ha, 0, 4).unwrap(), [9, 9, 9, 9]);
    assert_eq!(host.read(b, sb, cb, ha, 0, 4).unwrap(), [1, 2, 3, 4]);
    // A handle that only the first context made means nothing to the second.
    assert_eq!(run_kernel(&mut host, a, ka, ma, "make_two", 1).1, (NO_ERR, 0));
    let only_a = be(host.read(a, sa, ca, 1, 0, 4).unwrap());
    assert!(host.read(a, sa, ca, only_a, 0, 4).is_ok());
    assert_eq!(host.read(b, sb, cb, only_a, 0, 4).unwrap_err().0, BAD_MEM);
}

#[test]
fn closing_the_context_frees_what_kernels_allocated() {
    let mut host = host();
    let start = host.rt.memory_free();
    let (ctx, cs, call) = setup(&mut host);
    let m = host.load_ok(ctx, SELFTEST);
    let k = host.stream(ctx);
    host.alloc(ctx, cs, call, 1, 16);
    for _ in 0..3 {
        assert_eq!(run_kernel(&mut host, ctx, k, m, "make_two", 1).1, (NO_ERR, 0));
    }
    assert!(host.rt.memory_free() < start - 96);
    host.send(CALL_CLOSE_CONTEXT, ctx, 0, &[]);
    host.drain();
    assert_eq!(host.rt.memory_free(), start);
}
