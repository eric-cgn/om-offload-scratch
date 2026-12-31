//! Tests of the runtime through its wire format, the way a host would use it. They run the
//! stand-in executor, whose kernels play the parts of the call, fault and spin kernels.

mod common;

use common::{hex, request, u32_arg, Host as BaseHost, BUDGET};
use om_runtime::module;
use om_runtime::stand_in::{self, TestExecutor};
use om_runtime::status::*;
use om_runtime::wire::*;
use om_runtime::{builtins, Config, Registry, RequestError, SendError};

type Host = BaseHost<TestExecutor>;

fn host_with(config: Config) -> Host {
    Host::with(config, Registry::standard(), TestExecutor::default())
}

fn new_host() -> Host {
    host_with(Config::default())
}

/// A module with the stand-in kernels and the given imports
fn module(exports: &[&str], imports: &[(&str, u32)]) -> Vec<u8> {
    let section = stand_in::section(exports, imports);
    module::build(&[(stand_in::ARCH, &section)])
}

/// A context with the stand-in kernels loaded
struct Setup {
    ctx: u32,
    /// The stream that open() made
    s: u32,
    call: u32,
    spin: u32,
    fault: u32,
}

fn setup(host: &mut Host) -> Setup {
    let ctx = host.open();
    let m = host.load_ok(ctx, &module(&["call", "fault", "spin"], &[]));
    Setup {
        ctx,
        s: host.first_stream(ctx),
        call: host.function(ctx, m, "call"),
        spin: host.function(ctx, m, "spin"),
        fault: host.function(ctx, m, "fault"),
    }
}

fn spin_request(host: &mut Host, c: &Setup, stream: u32, turns: u32) -> (u32, Vec<u8>) {
    host.launch_request(c.ctx, stream, c.spin, 0, &turns.to_be_bytes())
}

const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

#[test]
fn a_send_can_pack_several_steps_and_other_requests() {
    let mut host = new_host();
    let c = setup(&mut host);
    let (_, alloc) = host.call_request(c.ctx, c.s, c.call, "mem.alloc", 1, &64u32.to_le_bytes());
    let (_, write) = host.copy_in_request(c.ctx, c.s, 1, 0, b"hello");
    let info = request(CALL_DEVICE_INFO, 0, 900, 0, &[]);
    let (read_id, read) = host.copy_out_request(c.ctx, c.s, 1, 1, 4);
    host.send_pack(&[alloc, write, info, read]).unwrap();
    host.rt.run(BUDGET);
    // Only the device info replies, and the read's bytes come back with the read's number.
    let all = host.drain();
    assert_eq!(all.len(), 1);
    assert_eq!((all[0].kind, all[0].status, all[0].request), (KIND_REPLY, NO_ERR, 900));
    assert_eq!(host.data, vec![(read_id, b"ello".to_vec())]);
    assert_eq!(host.wait(c.ctx, c.s), (NO_ERR, 0));
}

#[test]
fn a_step_that_succeeds_sends_nothing_back() {
    let mut host = new_host();
    let c = setup(&mut host);
    let r = host.call_request(c.ctx, c.s, c.call, "mem.alloc", 1, &8u32.to_le_bytes());
    host.step(r);
    assert!(host.drain().is_empty());
    assert!(host.data.is_empty());
    assert_eq!(host.rt.launches(), 1);
}

#[test]
fn running_out_of_room_in_the_middle_of_a_send() {
    let mut host = new_host();
    let c = setup(&mut host);
    // Take all but a little of the device's memory.
    let free = host.rt.memory_free();
    host.alloc(c.ctx, c.s, c.call, 100, free - 3000);
    assert_eq!(host.wait(c.ctx, c.s), (NO_ERR, 0));
    // Ten writes of 400 bytes, each followed by an allocation of its own. Too many fit.
    let mut requests = Vec::new();
    for i in 0..10u32 {
        requests.push(host.copy_in_request(c.ctx, c.s, 100, i * 400, &[i as u8 + 1; 400]).1);
        requests.push(host.call_request(c.ctx, c.s, c.call, "mem.alloc", 200 + i, &1u32.to_le_bytes()).1);
    }
    let mut rest = &requests[..];
    let mut refusals = Vec::new();
    while !rest.is_empty() {
        match host.send_pack(rest) {
            Ok(()) => rest = &[],
            Err(SendError::NoRoom { taken }) => {
                refusals.push(taken);
                rest = &rest[taken as usize..];
                host.rt.run(BUDGET);
            }
            Err(e) => panic!("{:?}", e),
        }
        assert!(refusals.len() < 100, "no progress");
    }
    assert!(!refusals.is_empty(), "the device never ran out of room");
    assert!(refusals[0] > 0 && (refusals[0] as usize) < requests.len(), "{:?}", refusals);
    // Nothing was lost and nothing ran twice. A step that ran twice would have failed on its
    // handle, and the stream's error would say so.
    assert_eq!(host.wait(c.ctx, c.s), (NO_ERR, 0));
    for i in 0..10u32 {
        let got = host.read(c.ctx, c.s, c.call, 100, i * 400, 400).unwrap();
        assert_eq!(got, vec![i as u8 + 1; 400], "write {}", i);
        assert!(host.read(c.ctx, c.s, c.call, 200 + i, 0, 1).is_ok(), "alloc {}", i);
    }
}

#[test]
fn a_failed_step_drops_the_steps_queued_after_it() {
    let mut host = new_host();
    let c = setup(&mut host);
    let other = host.stream(c.ctx);
    let (_, a1) = host.call_request(c.ctx, c.s, c.call, "mem.alloc", 1, &16u32.to_le_bytes());
    // Handle 9 isn't bound, so the copy fails.
    let (bad, write) = host.copy_in_request(c.ctx, c.s, 9, 0, b"x");
    let (_, a2) = host.call_request(c.ctx, c.s, c.call, "mem.alloc", 2, &16u32.to_le_bytes());
    let (_, a3) = host.call_request(c.ctx, c.s, c.call, "mem.alloc", 3, &16u32.to_le_bytes());
    let (_, ev) = host.record_request(c.ctx, c.s, 5);
    host.send_pack(&[a1, write, a2, a3, ev]).unwrap();
    // Another stream isn't affected.
    let r = host.call_request(c.ctx, other, c.call, "mem.alloc", 8, &16u32.to_le_bytes());
    host.step(r);
    // A step that arrives before the host asks is dropped too.
    let r = host.call_request(c.ctx, c.s, c.call, "mem.alloc", 4, &16u32.to_le_bytes());
    host.step(r);
    // The event that was recorded behind the failure happens anyway, and it reports the error
    // and clears it.
    let (happened, _, error) = host.read_event(c.ctx, 5);
    assert!(happened);
    assert_eq!(error, (BAD_MEM, bad));
    assert_eq!(host.query(c.ctx, c.s), (true, (NO_ERR, 0)));
    // The first alloc ran. The ones behind the failure didn't, and the other stream's did.
    assert!(host.read(c.ctx, c.s, c.call, 1, 0, 1).is_ok());
    for handle in [2, 3, 4] {
        assert_eq!(host.read(c.ctx, c.s, c.call, handle, 0, 1).unwrap_err().0, BAD_MEM);
    }
    assert!(host.read(c.ctx, other, c.call, 8, 0, 1).is_ok());
    // The stream works again.
    let r = host.call_request(c.ctx, c.s, c.call, "mem.alloc", 4, &16u32.to_le_bytes());
    host.step(r);
    assert_eq!(host.wait(c.ctx, c.s), (NO_ERR, 0));
    assert!(host.read(c.ctx, c.s, c.call, 4, 0, 1).is_ok());
}

#[test]
fn only_the_first_error_is_kept() {
    let mut host = new_host();
    let c = setup(&mut host);
    let (first, a) = host.call_request(c.ctx, c.s, c.call, "mem.alloc", 0, &16u32.to_le_bytes());
    host.step((first, a));
    let r = host.call_request(c.ctx, c.s, c.call, "mem.free", 0, &77u32.to_le_bytes());
    host.step(r);
    // The alloc had no handle to bind, and the free came after the failure.
    assert_eq!(host.wait(c.ctx, c.s), (BAD_PARAM, first));
    assert_eq!(host.wait(c.ctx, c.s), (NO_ERR, 0));
}

#[test]
fn a_step_may_name_memory_before_it_is_bound() {
    let mut host = new_host();
    let c = setup(&mut host);
    // In one SEND, a copy to handle 7 comes before the alloc that binds it. It fails.
    let (early, write) = host.copy_in_request(c.ctx, c.s, 7, 0, b"abc");
    let (_, alloc) = host.call_request(c.ctx, c.s, c.call, "mem.alloc", 7, &16u32.to_le_bytes());
    host.send_pack(&[write.clone(), alloc.clone()]).unwrap();
    host.rt.run(BUDGET);
    assert_eq!(host.wait(c.ctx, c.s), (BAD_MEM, early));
    assert_eq!(host.read(c.ctx, c.s, c.call, 7, 0, 1).unwrap_err().0, BAD_MEM);

    // The other way round works. The alloc and the write that names its handle go together.
    let (_, alloc) = host.call_request(c.ctx, c.s, c.call, "mem.alloc", 7, &16u32.to_le_bytes());
    let (_, write) = host.copy_in_request(c.ctx, c.s, 7, 0, b"abc");
    host.send_pack(&[alloc, write]).unwrap();
    host.rt.run(BUDGET);
    assert_eq!(host.read(c.ctx, c.s, c.call, 7, 0, 3).unwrap(), b"abc");

    // A handle that is in use can't be named again.
    let (again, alloc) = host.call_request(c.ctx, c.s, c.call, "mem.alloc", 7, &16u32.to_le_bytes());
    host.step((again, alloc));
    assert_eq!(host.wait(c.ctx, c.s), (BAD_MEM, again));
    assert_eq!(host.read(c.ctx, c.s, c.call, 7, 0, 3).unwrap(), b"abc");
    // Once it is freed, it is free to name again.
    host.free(c.ctx, c.s, c.call, 7);
    let r = host.call_request(c.ctx, c.s, c.call, "mem.alloc", 7, &4u32.to_le_bytes());
    host.step(r);
    assert_eq!(host.wait(c.ctx, c.s), (NO_ERR, 0));
    assert_eq!(host.read(c.ctx, c.s, c.call, 7, 0, 4).unwrap(), vec![0; 4]);
    // A launch that makes memory needs a handle, and 0 isn't one.
    let (none, r) = host.call_request(c.ctx, c.s, c.call, "mem.alloc", 0, &4u32.to_le_bytes());
    host.step((none, r));
    assert_eq!(host.wait(c.ctx, c.s), (BAD_PARAM, none));
}

#[test]
fn two_streams_meet_at_an_event() {
    let mut host = new_host();
    let c = setup(&mut host);
    let b = host.stream(c.ctx);
    let probe = host.stream(c.ctx);
    // Stream a spins for a long time and then records event 5. Stream b waits for it and
    // then allocates handle 1.
    // Finding a built-in runs the device, so the requests are built before the first is sent.
    let (_, spin) = spin_request(&mut host, &c, c.s, 10_000);
    let (_, record) = host.record_request(c.ctx, c.s, 5);
    let (_, wait) = host.wait_request(c.ctx, b, 5);
    let (_, alloc) = host.call_request(c.ctx, b, c.call, "mem.alloc", 1, &8u32.to_le_bytes());
    host.send_pack(&[spin, record]).unwrap();
    host.send_pack(&[wait, alloc]).unwrap();
    // A few slices later, a is still spinning, and b hasn't allocated.
    for i in 0..5 {
        assert!(host.rt.run(20_000), "slice {}", i);
    }
    assert_eq!(host.query(c.ctx, c.s).0, false);
    assert_eq!(host.query(c.ctx, b).0, false);
    assert!(!host.read_event(c.ctx, 5).0);
    assert_eq!(host.read(c.ctx, probe, c.call, 1, 0, 1).unwrap_err().0, BAD_MEM);
    // When a is done, the event has happened, b goes on, and its alloc binds the handle.
    assert_eq!(host.wait(c.ctx, c.s), (NO_ERR, 0));
    assert_eq!(host.wait(c.ctx, b), (NO_ERR, 0));
    assert!(host.read_event(c.ctx, 5).0);
    assert!(host.read(c.ctx, probe, c.call, 1, 0, 1).is_ok());
}

#[test]
fn a_wait_for_an_event_that_isnt_bound_fails() {
    let mut host = new_host();
    let c = setup(&mut host);
    let (w, wait) = host.wait_request(c.ctx, c.s, 99);
    host.step((w, wait));
    assert_eq!(host.wait(c.ctx, c.s), (BAD_EVENT, w));
    // An event number that is in use, or 0, can't be recorded again.
    let (_, record) = host.record_request(c.ctx, c.s, 3);
    host.step((0, record));
    let (again, record) = host.record_request(c.ctx, c.s, 3);
    host.step((again, record));
    assert_eq!(host.wait(c.ctx, c.s), (BAD_EVENT, again));
    let (zero, record) = host.record_request(c.ctx, c.s, 0);
    host.step((zero, record));
    assert_eq!(host.wait(c.ctx, c.s), (BAD_EVENT, zero));
}

#[test]
fn a_stream_that_fails_still_lets_the_streams_waiting_on_it_go() {
    let mut host = new_host();
    let c = setup(&mut host);
    let b = host.stream(c.ctx);
    let (bad, fail) = host.call_request(c.ctx, c.s, c.call, "mem.alloc", 0, &8u32.to_le_bytes());
    let (_, record) = host.record_request(c.ctx, c.s, 5);
    let (_, wait) = host.wait_request(c.ctx, b, 5);
    let (_, alloc) = host.call_request(c.ctx, b, c.call, "mem.alloc", 1, &8u32.to_le_bytes());
    host.send_pack(&[wait, alloc, fail, record]).unwrap();
    host.rt.run(BUDGET);
    assert_eq!(host.wait(c.ctx, b), (NO_ERR, 0));
    assert_eq!(host.wait(c.ctx, c.s), (BAD_PARAM, bad));
    assert!(host.read(c.ctx, b, c.call, 1, 0, 1).is_ok());
}

#[test]
fn two_contexts_are_kept_apart() {
    let mut host = new_host();
    let a = setup(&mut host);
    let b = setup(&mut host);
    // Both name memory 1, an event 5, and so on. They don't meet.
    host.alloc(a.ctx, a.s, a.call, 1, 8);
    host.alloc(b.ctx, b.s, b.call, 1, 16);
    host.write(a.ctx, a.s, a.call, 1, 0, b"from a");
    host.write(b.ctx, b.s, b.call, 1, 0, b"from b");
    assert_eq!(host.read(a.ctx, a.s, a.call, 1, 0, 6).unwrap(), b"from a");
    assert_eq!(host.read(b.ctx, b.s, b.call, 1, 0, 6).unwrap(), b"from b");
    assert_eq!(host.read(a.ctx, a.s, a.call, 1, 0, 9).unwrap_err().0, BAD_MEM);
    assert_eq!(host.read(b.ctx, b.s, b.call, 1, 0, 9).unwrap().len(), 9);
    // Memory that only a has is no memory in b.
    host.alloc(a.ctx, a.s, a.call, 2, 8);
    assert_eq!(host.read(b.ctx, b.s, b.call, 2, 0, 1).unwrap_err().0, BAD_MEM);
    for c in [&a, &b] {
        let (_, record) = host.record_request(c.ctx, c.s, 5);
        host.step((0, record));
        assert_eq!(host.wait(c.ctx, c.s), (NO_ERR, 0));
    }
    // An event of a can't be waited for in b, and a stream of a isn't a stream of b.
    let (_, record) = host.record_request(a.ctx, a.s, 6);
    host.step((0, record));
    let (w, wait) = host.wait_request(b.ctx, b.s, 6);
    host.step((w, wait));
    assert_eq!(host.wait(b.ctx, b.s), (BAD_EVENT, w));
    let (id, r) = host.call_request(b.ctx, a.s, b.call, "mem.alloc", 3, &8u32.to_le_bytes());
    host.rt.submit(&r).unwrap();
    let all = host.drain();
    assert_eq!((all[0].kind, all[0].status, all[0].request), (KIND_REPLY, BAD_STREAM, id));
    // Closing a frees its memory and leaves b's alone.
    host.send(CALL_CLOSE_CONTEXT, a.ctx, 0, &[]);
    host.drain();
    assert_eq!(host.read(b.ctx, b.s, b.call, 1, 0, 6).unwrap(), b"from b");
}

#[test]
fn read_data_is_tagged_and_limited_to_what_a_receive_holds() {
    let mut host = new_host();
    let c = setup(&mut host);
    host.alloc(c.ctx, c.s, c.call, 1, 8000);
    let pattern: Vec<u8> = (0..4096).map(|i| (i * 7) as u8).collect();
    host.write(c.ctx, c.s, c.call, 1, 0, &pattern[..4000]);
    host.write(c.ctx, c.s, c.call, 1, 4000, &pattern[4000..]);
    assert_eq!(host.read(c.ctx, c.s, c.call, 1, 0, 4096).unwrap(), pattern);
    // Two reads in one SEND come back tagged with their own numbers, in order.
    let mut requests = Vec::new();
    let mut ids = Vec::new();
    for i in 0..2u32 {
        let (id, r) = host.copy_out_request(c.ctx, c.s, 1, i * 10, 5);
        ids.push(id);
        requests.push(r);
    }
    host.send_pack(&requests).unwrap();
    host.rt.run(BUDGET);
    host.drain();
    assert_eq!(host.data, vec![(ids[0], pattern[0..5].to_vec()), (ids[1], pattern[10..15].to_vec())]);
}

#[test]
fn sha256_through_init_update_and_final() {
    let mut host = new_host();
    let c = setup(&mut host);
    host.alloc(c.ctx, c.s, c.call, 1, 64);
    host.alloc(c.ctx, c.s, c.call, 2, 32);
    host.write(c.ctx, c.s, c.call, 1, 8, b"abc");
    let r = host.call_request(c.ctx, c.s, c.call, "hash.sha256.init", 3, &[]);
    host.step(r);
    let mut u = Vec::new();
    for v in [3, 1, 8, 3] {
        u32_arg(&mut u, v);
    }
    let r = host.call_request(c.ctx, c.s, c.call, "hash.sha256.update", 0, &u);
    host.step(r);
    let mut f = Vec::new();
    for v in [3, 2, 0] {
        u32_arg(&mut f, v);
    }
    let r = host.call_request(c.ctx, c.s, c.call, "hash.sha256.final", 0, &f);
    host.step(r);
    assert_eq!(host.read(c.ctx, c.s, c.call, 2, 0, 32).unwrap(), hex(ABC));
    // Final freed the state.
    let r = host.call_request(c.ctx, c.s, c.call, "hash.sha256.update", 0, &u);
    let id = host.step(r);
    assert_eq!(host.wait(c.ctx, c.s), (BAD_MEM, id));
}

#[test]
fn a_fault_fails_only_its_step() {
    let mut host = new_host();
    let c = setup(&mut host);
    let other = host.stream(c.ctx);
    let (f, r) = host.launch_request(c.ctx, c.s, c.fault, 0, &0x5000_0000u32.to_be_bytes());
    host.step((f, r));
    let r = host.call_request(c.ctx, other, c.call, "mem.alloc", 1, &8u32.to_le_bytes());
    host.step(r);
    assert_eq!(host.wait(c.ctx, c.s), (KERNEL_FAULT, f));
    assert_eq!(host.wait(c.ctx, other), (NO_ERR, 0));
    // The statistics remember the fault, with its kind and its address.
    let m = host.ask(CALL_STATISTICS, 0, &[]);
    let p = &m.payload;
    let at = p.len() - 16 - 16 - 2;
    assert_eq!(&p[at..at + 2], &1u16.to_be_bytes());
    assert_eq!(&p[at + 10..at + 14], &1u32.to_be_bytes());
    assert_eq!(&p[at + 14..at + 18], &0x5000_0000u32.to_be_bytes());
}

#[test]
fn a_long_kernel_doesnt_stall_the_device_or_other_streams() {
    let mut host = new_host();
    let c = setup(&mut host);
    let b = host.stream(c.ctx);
    let (_, spin) = spin_request(&mut host, &c, c.s, 100_000);
    host.send_pack(&[spin]).unwrap();
    // The device runs a bounded amount, and the other stream's step still gets its turn.
    assert!(host.rt.run(100_000));
    let r = host.call_request(c.ctx, b, c.call, "mem.alloc", 1, &8u32.to_le_bytes());
    host.step(r);
    assert_eq!(host.query(c.ctx, b), (true, (NO_ERR, 0)));
    assert_eq!(host.query(c.ctx, c.s).0, false);
}

#[test]
fn destroying_a_stream_drops_its_steps_and_closing_a_context_frees_it() {
    let mut host = new_host();
    let free = host.rt.memory_free();
    let c = setup(&mut host);
    let b = host.stream(c.ctx);
    host.alloc(c.ctx, c.s, c.call, 1, 1000);
    assert!(host.rt.memory_free() < free);
    let (_, spin) = spin_request(&mut host, &c, b, 1_000_000);
    let (_, record) = host.record_request(c.ctx, b, 4);
    host.send_pack(&[spin, record]).unwrap();
    host.rt.run(40_000);
    assert_eq!(host.ask_on(CALL_DESTROY_STREAM, c.ctx, b, &[]).status, NO_ERR);
    // Its event happened when the stream went away.
    assert!(host.read_event(c.ctx, 4).0);
    assert_eq!(host.ask(CALL_STREAM_QUERY, c.ctx, &[]).status, BAD_STREAM);
    assert!(!host.rt.run(BUDGET));
    host.send(CALL_CLOSE_CONTEXT, c.ctx, 0, &[]);
    host.drain();
    assert_eq!(host.rt.memory_free(), free);
    assert_eq!(host.ask(CALL_CLOSE_CONTEXT, c.ctx, &[]).status, BAD_CONTEXT);
}

#[test]
fn launches_that_are_wrong_fail_their_stream_in_order() {
    let mut host = new_host();
    let c = setup(&mut host);
    let s = c.s;
    let check = |host: &mut Host, function: u32, args: &[u8], want: Status| {
        let (id, r) = host.launch_request(c.ctx, s, function, 0, args);
        host.step((id, r));
        assert_eq!(host.wait(c.ctx, s), (want, id));
    };
    check(&mut host, 99, &[], BAD_FUNCTION);
    check(&mut host, 0, &[], BAD_FUNCTION);
    // A launch takes 4100 parameter bytes, which are the program's 4096 and the 4 bytes that the
    // driver puts in front, a built-in's id. One more fails.
    let ok = call_args(0, &[0; 4096]);
    assert_eq!(ok.len(), 4100);
    let (id, r) = host.launch_request(c.ctx, s, c.call, 0, &ok);
    host.step((id, r));
    // The call kernel's built-in id 0 isn't one, so it fails there and not for its size.
    assert_eq!(host.wait(c.ctx, s), (NOT_FOUND, id));
    check(&mut host, c.call, &[0; 4101], PARAM_TOO_LARGE);
    // A launch with no function and no handle is too short.
    let id = host.number();
    host.rt.submit(&request(CALL_LAUNCH, c.ctx, id, s, &[0, 0])).unwrap();
    host.rt.run(BUDGET);
    assert_eq!(host.wait(c.ctx, s), (BAD_PARAM, id));
    // With no context or stream there is no stream to fail, so a reply says so.
    for (ctx, stream, want) in [(c.ctx + 50, s, BAD_CONTEXT), (c.ctx, s + 50, BAD_STREAM), (c.ctx, 0, BAD_STREAM)] {
        let (id, r) = host.launch_request(ctx, stream, c.call, 0, &[]);
        host.rt.submit(&r).unwrap();
        let all = host.drain();
        assert_eq!(all.len(), 1);
        assert_eq!((all[0].kind, all[0].status, all[0].request), (KIND_REPLY, want, id));
    }
    // A kernel that returns a status fails its step with it.
    let (id, r) = host.launch_request(c.ctx, s, c.spin, 0, &[1]);
    host.step((id, r));
    assert_eq!(host.wait(c.ctx, s), (BAD_PARAM, id));
}

#[test]
fn steps_on_a_stream_run_in_order() {
    let mut host = new_host();
    let c = setup(&mut host);
    host.alloc(c.ctx, c.s, c.call, 1, 8);
    for i in 0..5u8 {
        host.write(c.ctx, c.s, c.call, 1, 0, &[i]);
    }
    assert_eq!(host.read(c.ctx, c.s, c.call, 1, 0, 1).unwrap(), vec![4]);
}

#[test]
fn loading_modules() {
    let mut host = new_host();
    let ctx = host.open();
    let a = host.load_ok(ctx, &module(&["call"], &[]));
    let b = host.load_ok(ctx, &module(&["call"], &[]));
    assert!(a != 0 && b != 0 && a != b);
    // A function's handle is the same each time it's found, and each module's is its own.
    let fa = host.function(ctx, a, "call");
    assert_eq!(host.function(ctx, a, "call"), fa);
    assert_ne!(host.function(ctx, b, "call"), fa);
    assert_eq!(host.find(ctx, a, "nope").status, NOT_FOUND);
    // Module 0 doesn't exist, and neither does a module of another context.
    assert_eq!(host.find(ctx, 0, "call").status, NOT_FOUND);
    let other = host.open();
    assert_eq!(host.find(other, a, "call").status, NOT_FOUND);
    assert_eq!(host.load(0, &module(&["call"], &[])).status, BAD_CONTEXT);
}

#[test]
fn a_module_with_a_missing_import_is_refused() {
    let mut host = new_host();
    let ctx = host.open();
    let m = host.load(ctx, &module(&["call"], &[("mem.alloc", 1), ("hash.blake3", 2)]));
    assert_eq!((m.kind, m.status), (KIND_REPLY, MISSING_IMPORT));
    let mut want = 2u32.to_be_bytes().to_vec();
    want.extend_from_slice(b"\x0bhash.blake3");
    assert_eq!(m.payload, want);
    let m = host.load(ctx, &module(&["call"], &[("mem.alloc", 1)]));
    assert_eq!(m.status, NO_ERR);
}

#[test]
fn bad_modules_are_refused() {
    let mut host = new_host();
    let ctx = host.open();
    let good = module(&["call"], &[]);
    let mut cases = vec![good[..11].to_vec(), b"OMMX".to_vec()];
    let mut bad_sig = good.clone();
    bad_sig[3] = b'X';
    cases.push(bad_sig);
    let mut bad_version = good.clone();
    bad_version[4] = 2;
    cases.push(bad_version);
    // A module for kernel ABI 2, the one before this
    let mut bad_abi = good.clone();
    bad_abi[6] = 2;
    cases.push(bad_abi);
    let mut no_sections = good.clone();
    no_sections[8] = 0;
    cases.push(no_sections);
    let mut past_end = good.clone();
    past_end[20] = 0xFF;
    cases.push(past_end);
    // A section the stand-in can't read
    cases.push(module::build(&[(stand_in::ARCH, b"export nothing\n")]));
    cases.push(module::build(&[(stand_in::ARCH, b"")]));
    // Two sections with the same architecture
    cases.push(module::build(&[(stand_in::ARCH, b"export call\n"), (stand_in::ARCH, b"export call\n")]));
    // An image of no bytes isn't a load.
    assert_eq!(host.load(ctx, &[]).status, BAD_PARAM);
    for image in cases {
        let m = host.load(ctx, &image);
        assert_eq!((m.kind, m.status), (KIND_REPLY, BAD_MODULE), "{:?}", image);
    }
}

#[test]
fn a_module_for_another_architecture_is_refused() {
    let mut host = new_host();
    let ctx = host.open();
    let m = host.load(ctx, &module::build(&[(*b"tm33", b"\0\0\0\0")]));
    assert_eq!((m.kind, m.status), (KIND_REPLY, WRONG_ARCH));
    // A module with several sections loads the one the device runs.
    let image = module::build(&[(*b"wasm", b"\0asm"), (stand_in::ARCH, b"export call\n")]);
    let m = host.load(ctx, &image);
    assert_eq!(m.status, NO_ERR);
}

#[test]
fn device_info_gives_the_sizes_the_driver_needs() {
    let mut host = new_host();
    let m = host.ask(CALL_DEVICE_INFO, 0, &[]);
    let p = &m.payload;
    assert_eq!(&p[0..4], &5u32.to_be_bytes());
    assert_eq!(&p[4..6], &1u16.to_be_bytes());
    assert_eq!(&p[6..10], b"test");
    assert_eq!(&p[10..14], &(256u32 * 1024).to_be_bytes());
    // The largest SEND and the largest RECEIVE are the least the spec allows.
    assert_eq!(&p[18..22], &4128u32.to_be_bytes());
    assert_eq!(&p[22..26], &4112u32.to_be_bytes());
    let n = usize::from(p[26]);
    assert_eq!(&p[27..27 + n], b"Offload Device");
    // The clock rate comes last, 0 because this device doesn't model time.
    assert_eq!(&p[27 + n..], &[0; 4]);

    // A device can take more, but never less than the spec's least.
    let config = Config { max_send: 16384, max_receive: 100, ..Config::default() };
    let mut host = host_with(config);
    let m = host.ask(CALL_DEVICE_INFO, 0, &[]);
    assert_eq!(&m.payload[18..22], &16384u32.to_be_bytes());
    assert_eq!(&m.payload[22..26], &4112u32.to_be_bytes());

    // Each listed built-in is its version, its name and its schema.
    let m = host.ask(CALL_LIST_BUILTINS, 0, &[]);
    let p = &m.payload;
    let total = om_runtime::Registry::standard().len() as u32;
    assert_eq!(&p[0..4], &total.to_be_bytes());
    assert_eq!(&p[4..12], &[0, 0, 0, 0, 0, 0, 0, 16]);
    let mut want = 1u32.to_be_bytes().to_vec();
    want.extend_from_slice(b"\x10hash.sha256.init");
    let schema = b"hash.sha256.init() -> mem<hash.sha256.state>";
    want.extend_from_slice(&(schema.len() as u16).to_be_bytes());
    want.extend_from_slice(schema);
    assert_eq!(&p[12..12 + want.len()], &want[..]);
    let m = host.ask(CALL_LIST_BUILTINS, 0, &total.to_be_bytes());
    assert_eq!(&m.payload[8..12], &0u32.to_be_bytes());
}

#[test]
fn streams_and_contexts_are_limited() {
    let mut host = new_host();
    let ctx = host.open();
    let mut streams = Vec::new();
    for _ in 1..8 {
        streams.push(host.stream(ctx));
    }
    assert_eq!(host.ask(CALL_CREATE_STREAM, ctx, &[]).status, NO_MEMORY);
    assert_eq!(host.ask(CALL_CREATE_STREAM, 77, &[]).status, BAD_CONTEXT);
    for _ in 1..8 {
        host.open();
    }
    assert_eq!(host.ask(CALL_OPEN_CONTEXT, 0, &[]).status, NO_MEMORY);
    let mut seen = streams.clone();
    seen.sort();
    seen.dedup();
    assert_eq!(seen.len(), 7);
    assert!(!seen.contains(&0));
}

#[test]
fn unknown_calls_and_malformed_sends() {
    let mut host = new_host();
    assert_eq!(host.ask(99, 0, &[]).status, BAD_CALL);
    // Call 10 is unassigned.
    assert_eq!(host.ask(10, 0, &[]).status, BAD_CALL);
    assert_eq!(host.rt.submit(&[0; 8]), Err(SendError::Framing(RequestError::TooShort)));
    let mut data = request(CALL_DEVICE_INFO, 0, 1, 0, &[1, 2, 3]);
    data.push(4);
    assert_eq!(host.rt.submit(&data), Err(SendError::Framing(RequestError::TooShort)));
    let mut data = request(CALL_DEVICE_INFO, 0, 1, 0, &[1, 2, 3]);
    data.truncate(data.len() - 1);
    assert_eq!(host.rt.submit(&data), Err(SendError::Framing(RequestError::LengthMismatch)));
    // A SEND that doesn't follow the framing takes none of its requests, the good ones too.
    let mut data = request(CALL_DEVICE_INFO, 0, 1, 0, &[]);
    data.extend_from_slice(&[0; 7]);
    assert!(host.rt.submit(&data).is_err());
    assert_eq!(host.rt.queued_messages(), 0);
    assert_eq!(host.rt.requests(), 2);
}

#[test]
fn a_device_can_have_its_own_builtins() {
    // Flips every bit of a range of plain memory.
    fn flip(ctx: &mut dyn builtins::BuiltinCtx, input: &[u8], _: &mut [u8], n: &mut usize) -> i32 {
        *n = 0;
        let word = |i: usize| u32::from_le_bytes(input[i..i + 4].try_into().unwrap());
        let Some(block) = ctx.plain(word(0)) else {
            return BAD_MEM.into();
        };
        let (offset, length) = (word(4) as usize, word(8) as usize);
        match block.get_mut(offset..offset + length) {
            Some(range) => {
                range.iter_mut().for_each(|b| *b = !*b);
                0
            }
            None => BAD_MEM.into(),
        }
    }
    let mut builtins = Registry::standard();
    builtins.register(om_runtime::Builtin {
        name: "test.flip",
        version: 3,
        schema: "test.flip(mem data, u32 offset, u32 length)",
        tags: &[],
        run: flip,
    });
    let mut host = Host::with(Config::default(), builtins, TestExecutor::default());
    let c = setup(&mut host);
    let (_, schema) = host.find_builtin(c.ctx, "test.flip", 3);
    assert_eq!(schema, "test.flip(mem data, u32 offset, u32 length)");
    host.alloc(c.ctx, c.s, c.call, 1, 8);
    host.write(c.ctx, c.s, c.call, 1, 0, b"abc");
    let id = host.id_of(c.ctx, "test.flip", 3);
    let (_, r) = host.launch_request(c.ctx, c.s, c.call, 0, &call_args(id, &[1, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0]));
    host.step((0, r));
    assert_eq!(host.read(c.ctx, c.s, c.call, 1, 0, 4).unwrap(), [!b'a', !b'b', !b'c', 0]);
}

#[test]
fn stream_numbers_are_unique_across_contexts() {
    let mut host = new_host();
    let mut seen = Vec::new();
    let mut contexts = Vec::new();
    for _ in 0..2 {
        let c = setup(&mut host);
        let second = host.stream(c.ctx);
        seen.extend([c.s, second]);
        contexts.push((c, second));
    }
    let mut unique = seen.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), 4, "{:?}", seen);
    assert!(!seen.contains(&0));
    // Neither context can use the other's streams, and stream 0 is no stream.
    let (a, _) = &contexts[0];
    let (b, b_second) = &contexts[1];
    for s in [b.s, *b_second, 0] {
        assert_eq!(host.ask_on(CALL_DESTROY_STREAM, a.ctx, s, &[]).status, BAD_STREAM);
        assert_eq!(host.ask_on(CALL_STREAM_QUERY, a.ctx, s, &[]).status, BAD_STREAM);
    }
    // A new context's stream gets a number that no live stream has.
    let c = host.open();
    assert!(!seen.contains(&host.first_stream(c)));
}

#[test]
fn a_module_loads_in_pieces() {
    let mut host = new_host();
    let ctx = host.open();
    let image = module(&["call", "spin"], &[("mem.alloc", 1)]);
    // Every piece gets a reply. The others carry handle 0, and the last one carries the module's.
    let mut handles = Vec::new();
    let mut at = 0;
    while at < image.len() {
        let end = (at + 7).min(image.len());
        let m = host.load_piece(ctx, image.len(), at, &image[at..end]);
        assert_eq!((m.kind, m.status), (KIND_REPLY, NO_ERR), "{:?}", m);
        handles.push(Host::u32_reply(&m));
        at = end;
    }
    let (last, others) = handles.split_last().unwrap();
    assert!(others.len() > 3 && others.iter().all(|&h| h == 0));
    assert_ne!(*last, 0);
    assert_ne!(host.function(ctx, *last, "spin"), 0);

    // A piece at offset 0 starts over, so a load that was half sent can be sent again.
    host.load_piece(ctx, image.len(), 0, &image[..5]);
    let m = host.load_piece(ctx, image.len(), 0, &image[..9]);
    assert_eq!(Host::u32_reply(&m), 0);
    let m = host.load_piece(ctx, image.len(), 9, &image[9..]);
    assert_ne!(Host::u32_reply(&m), 0);

    // Pieces come in order, with the same total, and a piece with no load before it is refused.
    host.load_piece(ctx, image.len(), 0, &image[..5]);
    assert_eq!(host.load_piece(ctx, image.len(), 6, &image[6..9]).status, BAD_PARAM);
    assert_eq!(host.load_piece(ctx, image.len(), 5, &image[5..9]).status, BAD_PARAM, "the load was dropped");
    host.load_piece(ctx, image.len(), 0, &image[..5]);
    assert_eq!(host.load_piece(ctx, image.len() + 1, 5, &image[5..]).status, BAD_PARAM);
    host.load_piece(ctx, image.len(), 0, &image[..5]);
    let too_long = [&image[5..], &[0][..]].concat();
    assert_eq!(host.load_piece(ctx, image.len(), 5, &too_long).status, BAD_PARAM);
    assert_eq!(host.load_piece(ctx, 0, 0, &[]).status, BAD_PARAM);
    assert_eq!(host.ask(CALL_LOAD_MODULE, ctx, &[0, 0, 0]).status, BAD_PARAM);

    // A module that isn't one is refused when the last piece comes, with the usual reason.
    host.load_piece(ctx, 20, 0, &[0; 10]);
    assert_eq!(host.load_piece(ctx, 20, 10, &[0; 10]).status, BAD_MODULE);
    let bad = module(&["call"], &[("hash.blake3", 2)]);
    host.load_piece(ctx, bad.len(), 0, &bad[..10]);
    let m = host.load_piece(ctx, bad.len(), 10, &bad[10..]);
    assert_eq!(m.status, MISSING_IMPORT);
    assert_eq!(&m.payload[0..4], &2u32.to_be_bytes());
}

#[test]
fn a_module_larger_than_the_device_has_room_for_is_refused_at_once() {
    let mut host = new_host();
    let ctx = host.open();
    let free = host.rt.memory_free() as usize;
    assert_eq!(host.load_piece(ctx, free + 1, 0, &[0; 8]).status, NO_MEMORY);
    // An unfinished load takes the memory it asked for, and closing the context frees it.
    let before = host.rt.memory_free();
    host.load_piece(ctx, 100_000, 0, &[0; 8]);
    assert_eq!(host.rt.memory_free(), before - 100_000);
    host.send(CALL_CLOSE_CONTEXT, ctx, 0, &[]);
    host.drain();
    assert!(host.rt.memory_free() >= before);
}

#[test]
fn a_freed_event_stays_until_it_has_happened_and_nothing_waits_for_it() {
    let mut host = new_host();
    let c = setup(&mut host);
    let b = host.stream(c.ctx);
    let probe = host.stream(c.ctx);
    // Stream a spins and records event 5. Stream b waits for it and then allocates.
    let (_, spin) = spin_request(&mut host, &c, c.s, 10_000);
    let (_, record) = host.record_request(c.ctx, c.s, 5);
    let (_, wait) = host.wait_request(c.ctx, b, 5);
    let (_, alloc) = host.call_request(c.ctx, b, c.call, "mem.alloc", 1, &8u32.to_le_bytes());
    let (again_id, again) = host.record_request(c.ctx, probe, 5);
    let (late, late_wait) = host.wait_request(c.ctx, probe, 5);
    host.send_pack(&[spin, record]).unwrap();
    host.send_pack(&[wait, alloc]).unwrap();
    // The program frees the event before it happens. The wait that is already queued still
    // sees it happen.
    assert_eq!(host.ask(CALL_FREE_EVENT, c.ctx, &5u32.to_be_bytes()).status, NO_ERR);
    assert_eq!(host.ask(CALL_FREE_EVENT, c.ctx, &5u32.to_be_bytes()).status, BAD_EVENT);
    assert_eq!(host.ask(CALL_READ_EVENT, c.ctx, &5u32.to_be_bytes()).status, BAD_EVENT);
    // The number can't be used again while the event is still needed, and a new wait on it fails.
    host.send_pack(&[again]).unwrap();
    assert_eq!(host.wait(c.ctx, probe), (BAD_EVENT, again_id));
    host.send_pack(&[late_wait]).unwrap();
    assert_eq!(host.wait(c.ctx, probe), (BAD_EVENT, late));
    assert_eq!(host.wait(c.ctx, c.s), (NO_ERR, 0));
    assert_eq!(host.wait(c.ctx, b), (NO_ERR, 0));
    assert!(host.read(c.ctx, probe, c.call, 1, 0, 1).is_ok(), "the waiting stream went on");
    // Now the event has happened and nothing waits, so it is gone and its number is free.
    let (_, again) = host.record_request(c.ctx, probe, 5);
    host.step((0, again));
    assert_eq!(host.wait(c.ctx, probe), (NO_ERR, 0));
    assert!(host.read_event(c.ctx, 5).0);
}

#[test]
fn an_event_freed_after_it_happened_is_dropped_at_once() {
    let mut host = new_host();
    let c = setup(&mut host);
    let (_, record) = host.record_request(c.ctx, c.s, 7);
    host.step((0, record));
    assert_eq!(host.wait(c.ctx, c.s), (NO_ERR, 0));
    assert_eq!(host.ask(CALL_FREE_EVENT, c.ctx, &7u32.to_be_bytes()).status, NO_ERR);
    let (_, record) = host.record_request(c.ctx, c.s, 7);
    host.step((0, record));
    assert_eq!(host.wait(c.ctx, c.s), (NO_ERR, 0));
}
