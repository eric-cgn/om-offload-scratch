//! Tests of copies, the steps that move bytes between the Mac and device memory. They run the
//! stand-in executor, and mem.copy stands for any launch that changes device memory.

mod common;

use common::{Host as BaseHost, BUDGET};
use om_runtime::module;
use om_runtime::stand_in::{self, TestExecutor};
use om_runtime::status::*;
use om_runtime::wire::*;
use om_runtime::{Config, Registry, SendError, Timing};

type Host = BaseHost<TestExecutor>;

fn host_with(config: Config) -> Host {
    Host::with(config, Registry::standard(), TestExecutor::default())
}

struct Setup {
    ctx: u32,
    s: u32,
    call: u32,
}

fn setup(host: &mut Host) -> Setup {
    let ctx = host.open();
    let section = stand_in::section(&["call"], &[]);
    let m = host.load_ok(ctx, &module::build(&[(stand_in::ARCH, &section)]));
    Setup { ctx, s: host.first_stream(ctx), call: host.function(ctx, m, "call") }
}

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 31 + 7) as u8).collect()
}

/// A step that copies `length` bytes inside device memory
fn device_copy(host: &mut Host, c: &Setup, src: u32, so: u32, dst: u32, d_o: u32, length: u32) -> (u32, Vec<u8>) {
    let mut a = Vec::new();
    for v in [src, so, dst, d_o, length] {
        a.extend_from_slice(&v.to_le_bytes());
    }
    host.call_request(c.ctx, c.s, c.call, "mem.copy", 0, &a)
}

/// Fills a block with a pattern, in copies that each fit a SEND.
fn fill(host: &mut Host, c: &Setup, handle: u32, bytes: &[u8]) {
    for (i, piece) in bytes.chunks(4000).enumerate() {
        let r = host.copy_in_request(c.ctx, c.s, handle, (i * 4000) as u32, piece);
        host.step(r);
    }
    assert_eq!(host.wait(c.ctx, c.s), (NO_ERR, 0));
}

/// The data that came back for a request, put together, and how many messages it took
fn collect(host: &mut Host, request: u32) -> (Vec<u8>, usize) {
    host.drain();
    let mut all = Vec::new();
    let mut messages = 0;
    host.data.retain(|(r, bytes)| {
        if *r == request {
            all.extend_from_slice(bytes);
            messages += 1;
            false
        } else {
            true
        }
    });
    (all, messages)
}

#[test]
fn a_copy_out_can_be_larger_than_the_free_memory() {
    let mut host = host_with(Config { memory_total: 64 * 1024, ..Config::default() });
    let c = setup(&mut host);
    let size = 40_000u32;
    host.alloc(c.ctx, c.s, c.call, 1, size);
    let data = pattern(size as usize);
    fill(&mut host, &c, 1, &data);
    assert!(host.rt.memory_free() < size);

    let r = host.copy_out_request(c.ctx, c.s, 1, 0, size);
    let id = host.step(r);
    // Nobody reads yet. The device queues what it has room for and keeps the memory it needs
    // for the steps that run next.
    assert!(host.rt.queued_message_bytes() < size as usize);
    assert!(host.rt.memory_free() as usize >= om_runtime::RUN_RESERVE);
    assert!(!host.query(c.ctx, c.s).0, "the step isn't done while bytes are left");

    // Each time the host reads, the device queues more.
    let mut got = Vec::new();
    let mut messages = 0;
    for _ in 0..1000 {
        host.rt.run(BUDGET);
        host.drain();
        let (bytes, n) = collect(&mut host, id);
        got.extend(bytes);
        messages += n;
        if host.query(c.ctx, c.s).0 {
            break;
        }
    }
    let (rest, n) = collect(&mut host, id);
    got.extend(rest);
    messages += n;
    assert_eq!(got.len(), size as usize);
    assert!(got == data, "the bytes arrived in order");
    assert!(messages > 1, "the copy came in several messages");
    assert_eq!(host.wait(c.ctx, c.s), (NO_ERR, 0));
}

#[test]
fn each_message_fits_one_receive() {
    for max_receive in [4112u32, 16384] {
        let mut host = host_with(Config { max_receive, ..Config::default() });
        let c = setup(&mut host);
        host.alloc(c.ctx, c.s, c.call, 1, 100_000);
        fill(&mut host, &c, 1, &pattern(100_000));
        let r = host.copy_out_request(c.ctx, c.s, 1, 0, 100_000);
        let id = host.step(r);
        assert_eq!(host.wait(c.ctx, c.s), (NO_ERR, 0));
        let sizes: Vec<usize> = host.data.iter().filter(|d| d.0 == id).map(|d| d.1.len()).collect();
        assert!(sizes.iter().all(|&n| n + 16 <= max_receive as usize), "{max_receive}: {sizes:?}");
        assert_eq!(sizes.iter().sum::<usize>(), 100_000);
        // The messages are as large as one RECEIVE allows, except the last.
        assert!(sizes[..sizes.len() - 1].iter().all(|&n| n == max_receive as usize - 16), "{sizes:?}");
    }
}

#[test]
fn copies_and_launches_keep_their_order() {
    let mut host = host_with(Config::default());
    let c = setup(&mut host);
    host.alloc(c.ctx, c.s, c.call, 1, 64);
    host.alloc(c.ctx, c.s, c.call, 2, 64);
    // In one SEND: copy in, launch, copy out, copy in again, launch, copy out.
    let (_, in1) = host.copy_in_request(c.ctx, c.s, 1, 0, b"first!");
    let copy1 = device_copy(&mut host, &c, 1, 0, 2, 8, 6);
    let (out1, read1) = host.copy_out_request(c.ctx, c.s, 2, 8, 6);
    let (_, in2) = host.copy_in_request(c.ctx, c.s, 1, 0, b"second");
    let copy2 = device_copy(&mut host, &c, 1, 0, 2, 8, 6);
    let (out2, read2) = host.copy_out_request(c.ctx, c.s, 2, 8, 6);
    host.send_pack(&[in1, copy1.1, read1, in2, copy2.1, read2]).unwrap();
    assert_eq!(host.wait(c.ctx, c.s), (NO_ERR, 0));
    assert_eq!(collect(&mut host, out1).0, b"first!");
    assert_eq!(collect(&mut host, out2).0, b"second");
}

#[test]
fn a_launch_behind_a_copy_out_waits_for_it() {
    let mut host = host_with(Config { memory_total: 64 * 1024, ..Config::default() });
    let c = setup(&mut host);
    let size = 30_000usize;
    host.alloc(c.ctx, c.s, c.call, 1, size as u32);
    host.alloc(c.ctx, c.s, c.call, 2, size as u32);
    let data = pattern(size);
    fill(&mut host, &c, 1, &data);
    // The copy out can't finish before the host reads, and the launch behind it would zero
    // the source if it ran early. Block 2 is all zeros.
    let (id, out) = host.copy_out_request(c.ctx, c.s, 1, 0, size as u32);
    let (_, zero) = device_copy(&mut host, &c, 2, 0, 1, 0, size as u32);
    host.send_pack(&[out, zero]).unwrap();
    host.rt.run(BUDGET);
    assert!(!host.query(c.ctx, c.s).0);
    assert_eq!(host.wait(c.ctx, c.s), (NO_ERR, 0));
    let (got, _) = collect(&mut host, id);
    assert!(got == data, "the copy out saw the memory as it was when its turn came");
    // The launch ran after it.
    let r = host.copy_out_request(c.ctx, c.s, 1, 0, 8);
    let id = host.step(r);
    assert_eq!(host.wait(c.ctx, c.s), (NO_ERR, 0));
    assert_eq!(collect(&mut host, id).0, vec![0; 8]);
}

#[test]
fn a_range_out_of_bounds_fails_the_step_and_moves_nothing() {
    let mut host = host_with(Config::default());
    let c = setup(&mut host);
    host.alloc(c.ctx, c.s, c.call, 1, 16);
    fill(&mut host, &c, 1, &pattern(16));
    let check = |host: &mut Host, built: (u32, Vec<u8>)| {
        let id = host.step(built);
        assert_eq!(host.wait(c.ctx, c.s), (BAD_MEM, id));
        host.drain();
    };
    // A copy in that starts inside the block and ends outside it changes nothing.
    let r = host.copy_in_request(c.ctx, c.s, 1, 12, &[0xEE; 8]);
    check(&mut host, r);
    let r = host.copy_in_request(c.ctx, c.s, 1, 17, &[1]);
    check(&mut host, r);
    let r = host.copy_in_request(c.ctx, c.s, 1, u32::MAX, &[1, 2]);
    check(&mut host, r);
    // The same for a copy out. It sends no bytes at all.
    for (offset, length) in [(8, 9), (17, 1), (u32::MAX, 2), (0, u32::MAX)] {
        let r = host.copy_out_request(c.ctx, c.s, 1, offset, length);
        check(&mut host, r);
    }
    assert!(host.data.is_empty());
    assert_eq!(host.read(c.ctx, c.s, c.call, 1, 0, 16).unwrap(), pattern(16));
    // The whole block is in range, and so is an empty copy at its end.
    let r = host.copy_in_request(c.ctx, c.s, 1, 8, &[0xEE; 8]);
    host.step(r);
    let r = host.copy_in_request(c.ctx, c.s, 1, 16, &[]);
    host.step(r);
    assert_eq!(host.wait(c.ctx, c.s), (NO_ERR, 0));
    assert_eq!(host.read(c.ctx, c.s, c.call, 1, 8, 8).unwrap(), vec![0xEE; 8]);
}

#[test]
fn opaque_memory_and_unknown_handles_are_refused() {
    let mut host = host_with(Config::default());
    let c = setup(&mut host);
    let r = host.call_request(c.ctx, c.s, c.call, "hash.sha256.init", 5, &[]);
    host.step(r);
    assert_eq!(host.wait(c.ctx, c.s), (NO_ERR, 0));
    for handle in [5, 6, 0, 0x8000_0001] {
        let (id, r) = host.copy_in_request(c.ctx, c.s, handle, 0, b"x");
        host.step((id, r));
        assert_eq!(host.wait(c.ctx, c.s), (BAD_MEM, id), "copy in to {handle}");
        let (id, r) = host.copy_out_request(c.ctx, c.s, handle, 0, 1);
        host.step((id, r));
        assert_eq!(host.wait(c.ctx, c.s), (BAD_MEM, id), "copy out of {handle}");
    }
    assert!(host.data.is_empty());
    // A freed handle is refused too.
    host.alloc(c.ctx, c.s, c.call, 7, 8);
    host.free(c.ctx, c.s, c.call, 7);
    let (id, r) = host.copy_out_request(c.ctx, c.s, 7, 0, 1);
    host.step((id, r));
    assert_eq!(host.wait(c.ctx, c.s), (BAD_MEM, id));
}

#[test]
fn another_contexts_handle_is_refused() {
    let mut host = host_with(Config::default());
    let a = setup(&mut host);
    let b = setup(&mut host);
    host.alloc(a.ctx, a.s, a.call, 1, 16);
    fill(&mut host, &a, 1, b"secret of a.....");
    // Context b has no handle 1, so it can't copy to it or from it.
    let (id, r) = host.copy_out_request(b.ctx, b.s, 1, 0, 16);
    host.step((id, r));
    assert_eq!(host.wait(b.ctx, b.s), (BAD_MEM, id));
    let (id, r) = host.copy_in_request(b.ctx, b.s, 1, 0, b"overwritten");
    host.step((id, r));
    assert_eq!(host.wait(b.ctx, b.s), (BAD_MEM, id));
    assert!(host.data.is_empty());
    assert_eq!(host.read(a.ctx, a.s, a.call, 1, 0, 16).unwrap(), b"secret of a.....");
    // A stream of another context is no stream here.
    let (id, r) = host.copy_out_request(b.ctx, a.s, 1, 0, 1);
    host.rt.submit(&r).unwrap();
    let all = host.drain();
    assert_eq!((all[0].status, all[0].request), (BAD_STREAM, id));
}

#[test]
fn a_failed_step_in_front_of_a_copy_out_drops_it() {
    let mut host = host_with(Config::default());
    let c = setup(&mut host);
    host.alloc(c.ctx, c.s, c.call, 1, 16);
    fill(&mut host, &c, 1, &pattern(16));
    let (bad, fail) = host.copy_in_request(c.ctx, c.s, 9, 0, b"x");
    let (out, read) = host.copy_out_request(c.ctx, c.s, 1, 0, 16);
    let (_, write) = host.copy_in_request(c.ctx, c.s, 1, 0, b"not written");
    host.send_pack(&[fail, read, write]).unwrap();
    assert_eq!(host.wait(c.ctx, c.s), (BAD_MEM, bad));
    assert!(collect(&mut host, out).0.is_empty(), "the dropped copy sent nothing");
    // The copy in behind the failure didn't run either.
    assert_eq!(host.read(c.ctx, c.s, c.call, 1, 0, 16).unwrap(), pattern(16));
}

#[test]
fn closing_the_context_in_the_middle_of_a_copy_out_ends_it() {
    let mut host = host_with(Config { memory_total: 64 * 1024, ..Config::default() });
    let free = host.rt.memory_free();
    let c = setup(&mut host);
    host.alloc(c.ctx, c.s, c.call, 1, 40_000);
    fill(&mut host, &c, 1, &pattern(40_000));
    // The device has other contexts to serve, so it keeps going.
    let other = setup(&mut host);
    let (id, r) = host.copy_out_request(c.ctx, c.s, 1, 0, 40_000);
    host.step((id, r));
    assert!(host.rt.queued_messages() > 0, "the device queued some of it");
    host.send(CALL_CLOSE_CONTEXT, c.ctx, 0, &[]);
    host.rt.run(BUDGET);
    host.drain();
    assert!(host.data.iter().all(|d| d.0 != id), "the closed context's data is gone");
    assert_eq!(host.rt.queued_messages(), 0);
    // Nothing more comes, and all the memory is back apart from the other context's.
    for _ in 0..5 {
        host.rt.run(BUDGET);
    }
    assert_eq!(host.rt.queued_messages(), 0);
    let used_by_other = free - host.rt.memory_free();
    host.send(CALL_CLOSE_CONTEXT, other.ctx, 0, &[]);
    host.drain();
    assert_eq!(host.rt.memory_free(), free, "{used_by_other} bytes were the other context's");
}

#[test]
fn a_copy_in_that_the_device_has_no_room_for_waits_for_room() {
    let mut host = host_with(Config { memory_total: 64 * 1024, ..Config::default() });
    let c = setup(&mut host);
    host.alloc(c.ctx, c.s, c.call, 1, 8192);
    // Steps take memory while they wait, so a SEND of many copies is refused in the middle
    // and the host sends the rest again.
    let requests: Vec<Vec<u8>> =
        (0..30).map(|i| host.copy_in_request(c.ctx, c.s, 1, 0, &[i as u8; 4000]).1).collect();
    let mut rest = &requests[..];
    let mut refusals = 0;
    while !rest.is_empty() {
        match host.send_pack(rest) {
            Ok(()) => rest = &[],
            Err(SendError::NoRoom { taken }) => {
                refusals += 1;
                rest = &rest[taken as usize..];
                host.rt.run(BUDGET);
            }
            Err(e) => panic!("{e:?}"),
        }
        assert!(refusals < 100, "no progress");
    }
    assert_eq!(host.wait(c.ctx, c.s), (NO_ERR, 0));
    assert_eq!(host.read(c.ctx, c.s, c.call, 1, 0, 1).unwrap(), vec![29]);
}

#[test]
fn copies_count_in_the_statistics_the_trace_and_the_clock() {
    let config = Config { timing: Some(Timing::default()), ..Config::default() };
    let mut host = host_with(config);
    let c = setup(&mut host);
    assert_eq!(host.ask(CALL_TRACE_ON, c.ctx, &16u32.to_be_bytes()).status, 0);
    host.alloc(c.ctx, c.s, c.call, 1, 8192);
    let before = stream_cycles(&host, c.ctx);
    let (_, r) = host.copy_in_request(c.ctx, c.s, 1, 0, &pattern(4096));
    host.step((0, r));
    assert_eq!(host.wait(c.ctx, c.s), (NO_ERR, 0));
    let after_in = stream_cycles(&host, c.ctx);
    // A copy in costs 1516 cycles and 368/256 of a cycle for each byte.
    assert_eq!(after_in - before, 1516 + 368 * 4096 / 256);
    let (id, r) = host.copy_out_request(c.ctx, c.s, 1, 0, 4096);
    host.step((id, r));
    assert_eq!(host.wait(c.ctx, c.s), (NO_ERR, 0));
    let after_out = stream_cycles(&host, c.ctx);
    assert_eq!(after_out - after_in, 2154 + 962 * 4096 / 256);
    // The data isn't ready before the copy would have finished.
    let data = collect(&mut host, id).0;
    assert_eq!(data, pattern(4096));
    // The trace has a record for each of the three steps, and the copy out's is taken once the
    // host has read the data.
    host.rt.set_now(host.rt.now() + 10_000_000);
    let m = host.rt.trace_read(c.ctx).unwrap();
    assert_eq!(u32::from_be_bytes(m[4..8].try_into().unwrap()), 3);
    let stats = host.rt.statistics(Some(c.ctx));
    assert!(stats.len() > 30);
}

/// The device cycles the context's streams have taken, from the statistics
fn stream_cycles(host: &Host, ctx: u32) -> u64 {
    let p = host.rt.statistics(Some(ctx));
    // The device header is 10 bytes. Then comes the context's number, its two memory counts,
    // the module count and the module bytes.
    let at = 10 + 4 + 4 + 4 + 2 + 4;
    u64::from_be_bytes(p[at..at + 8].try_into().unwrap())
}

#[test]
fn a_copy_out_of_rows_leaves_out_the_gaps() {
    let mut host = host_with(Config { memory_total: 64 * 1024, ..Config::default() });
    let c = setup(&mut host);
    let size = 40_000u32;
    host.alloc(c.ctx, c.s, c.call, 1, size);
    let data = pattern(size as usize);
    fill(&mut host, &c, 1, &data);
    let rows = |offset: u32, row: u32, stride: u32, count: u32| {
        [1, offset, row, stride, count].iter().flat_map(|v| v.to_be_bytes()).collect::<Vec<u8>>()
    };

    let id = host.number();
    host.step((id, common::request(CALL_COPY_OUT, c.ctx, id, c.s, &rows(5, 240, 301, 132))));
    let mut got = Vec::new();
    for _ in 0..1000 {
        host.rt.run(BUDGET);
        host.drain();
        got.extend(collect(&mut host, id).0);
        if host.query(c.ctx, c.s).0 {
            break;
        }
    }
    got.extend(collect(&mut host, id).0);
    let want: Vec<u8> = (0..132).flat_map(|y| data[5 + y * 301..][..240].to_vec()).collect();
    assert!(got == want, "the rows arrived in order");
    assert_eq!(host.wait(c.ctx, c.s), (NO_ERR, 0));

    // The last row runs past the end, the rows overlap, and the size overflows.
    for (p, e) in [
        (rows(5, 240, 301, 134), BAD_MEM),
        (rows(0, 240, 239, 2), BAD_PARAM),
        (rows(0, 0x10000, 0x10000, 0x10000), BAD_PARAM),
    ] {
        let id = host.number();
        host.step((id, common::request(CALL_COPY_OUT, c.ctx, id, c.s, &p)));
        assert_eq!(host.wait(c.ctx, c.s).0, e);
    }
}
