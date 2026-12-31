//! Tests of bus time, events and the trace

mod common;

use common::{request, BUDGET};
use om_runtime::status::*;
use om_runtime::thumb::ThumbExecutor;
use om_runtime::wire::*;
use om_runtime::{Config, Message, Registry, Timing};

type Host = common::Host<ThumbExecutor>;

const CALL: &[u8] = include_bytes!("../../kernels/build/call-tv6m.omm");
const SELFTEST: &[u8] = include_bytes!("../../kernels/build/selftest-tv6m.omm");

fn host() -> Host {
    let config = Config {
        timing: Some(Timing::default()),
        ..Config::default()
    };
    Host::with(config, Registry::standard(), ThumbExecutor::new(|| 0))
}

fn be64(p: &[u8], i: usize) -> u64 {
    u64::from_be_bytes(p[i..i + 8].try_into().unwrap())
}

/// A context with the call kernel and the self-test kernels loaded
struct Setup {
    ctx: u32,
    s: u32,
    call: u32,
    selftest: u32,
}

fn setup(h: &mut Host) -> Setup {
    let ctx = h.open();
    let m = h.load_ok(ctx, CALL);
    let t = h.load_ok(ctx, SELFTEST);
    Setup {
        ctx,
        s: h.first_stream(ctx),
        call: h.function(ctx, m, "call"),
        selftest: t,
    }
}

/// Sends a request and takes its reply once the firmware has handled it, leaving everything
/// that isn't ready yet.
fn quick(h: &mut Host, call: u16, ctx: u32, stream: u32, payload: &[u8]) -> Message {
    let id = h.number();
    h.rt.submit(&request(call, ctx, id, stream, payload)).unwrap();
    h.rt.run(BUDGET);
    h.rt.set_now(h.rt.now() + u64::from(Timing::default().request_cycles));
    loop {
        let m = h.rt.pop_message().expect("the reply is ready");
        if m.request == id && m.kind == KIND_REPLY {
            return m;
        }
        if m.kind == KIND_READ_DATA {
            h.data.push((m.request, m.payload));
        }
    }
}

fn record(h: &mut Host, ctx: u32, s: u32, event: u32) {
    let r = h.record_request(ctx, s, event);
    h.step(r);
}

/// Reads an event without moving the host's clock past the firmware's handling.
fn read(h: &mut Host, ctx: u32, e: u32) -> (bool, u64, (i16, u32)) {
    let m = quick(h, CALL_READ_EVENT, ctx, 0, &e.to_be_bytes());
    assert_eq!((m.kind, m.status), (KIND_REPLY, 0), "{:?}", m);
    let p = &m.payload;
    (
        p[0] == 1,
        be64(p, 1),
        (i16::from_be_bytes([p[9], p[10]]), u32::from_be_bytes(p[11..15].try_into().unwrap())),
    )
}

fn alloc(h: &mut Host, c: &Setup, s: u32, handle: u32) -> u32 {
    let r = h.call_request(c.ctx, s, c.call, "mem.alloc", handle, &64u32.to_le_bytes());
    h.step(r)
}

#[test]
fn bus_time_ends_the_statistics_reply() {
    let mut h = host();
    h.rt.add_bus_cycles(1234);
    h.rt.add_bus_cycles(66);
    let p = h.rt.statistics(None);
    assert_eq!(be64(&p, p.len() - 8), 1300);
    assert_eq!(be64(&p, p.len() - 16), 0);
}

#[test]
fn an_event_on_an_idle_stream_happens_at_once() {
    let mut h = host();
    let ctx = h.open();
    let s = h.first_stream(ctx);
    h.rt.set_now(1000);
    record(&mut h, ctx, s, 7);
    let (happened, t, error) = read(&mut h, ctx, 7);
    assert!(happened);
    assert_eq!(error, (NO_ERR, 0));
    assert_eq!(t, 1000 + u64::from(Timing::default().request_cycles));
}

#[test]
fn an_event_waits_for_the_steps_before_it_and_keeps_its_time() {
    let mut h = host();
    let c = setup(&mut h);
    h.rt.set_now(10_000);
    // A few allocations, then the event, then a later one that the event must not wait for.
    for n in 1..=3 {
        alloc(&mut h, &c, c.s, n);
    }
    record(&mut h, c.ctx, c.s, 7);
    alloc(&mut h, &c, c.s, 4);
    let (happened, _, _) = read(&mut h, c.ctx, 7);
    assert!(!happened, "the kernel hasn't finished the allocations in device time");
    h.rt.set_now(h.rt.kernel_clock() + 100_000);
    let (happened, t, error) = read(&mut h, c.ctx, 7);
    assert!(happened, "now {} kernel clock {}", h.rt.now(), h.rt.kernel_clock());
    assert_eq!(error, (NO_ERR, 0));
    // The event happened after the three allocations, each at least a built-in's fixed cost, which is over 1500 cycles,
    // and before the fourth one ended.
    assert!(t > 10_000 + 3 * 1500, "{}", t);
    assert!(t + 1500 < h.rt.kernel_clock(), "{} against {}", t, h.rt.kernel_clock());
    // Reading again later gives the same time.
    h.rt.set_now(h.rt.now() + 1_000_000);
    assert_eq!(read(&mut h, c.ctx, 7).1, t);
    // An event recorded now, with nothing queued behind it, happens after this one.
    record(&mut h, c.ctx, c.s, 8);
    let (happened, t2, _) = read(&mut h, c.ctx, 8);
    assert!(happened && t2 >= t);
}

#[test]
fn events_belong_to_their_context_and_close_with_it() {
    let mut h = host();
    let a = h.open();
    let b = h.open();
    let (sa, sb) = (h.first_stream(a), h.first_stream(b));
    record(&mut h, a, sa, 1);
    assert_eq!(h.ask(CALL_READ_EVENT, b, &1u32.to_be_bytes()).status, BAD_EVENT);
    assert_eq!(h.ask(CALL_FREE_EVENT, b, &1u32.to_be_bytes()).status, BAD_EVENT);
    assert_eq!(h.ask(CALL_FREE_EVENT, a, &1u32.to_be_bytes()).status, 0);
    assert_eq!(h.ask(CALL_READ_EVENT, a, &1u32.to_be_bytes()).status, BAD_EVENT);
    // The same number names an event in each context, and a freed number can be used again.
    record(&mut h, a, sa, 1);
    record(&mut h, b, sb, 1);
    assert!(read(&mut h, a, 1).0 && read(&mut h, b, 1).0);
    assert_eq!(h.ask(CALL_CLOSE_CONTEXT, a, &[]).status, 0);
}

#[test]
fn one_stream_waits_for_another_in_device_time() {
    let mut h = host();
    let c = setup(&mut h);
    let b = h.stream(c.ctx);
    assert_eq!(h.ask(CALL_TRACE_ON, c.ctx, &16u32.to_be_bytes()).status, 0);
    let count_down = h.function(c.ctx, c.selftest, "count_down");
    h.rt.set_now(100_000);
    // Stream a counts down for a while and records event 5. Stream b waits for it, and its
    // allocation can't start before then.
    let (_, long) = h.launch_request(c.ctx, c.s, count_down, 0, &20_000u32.to_be_bytes());
    let (_, event) = h.record_request(c.ctx, c.s, 5);
    h.send_pack(&[long, event]).unwrap();
    let (_, wait) = h.wait_request(c.ctx, b, 5);
    let (_, a) = h.call_request(c.ctx, b, c.call, "mem.alloc", 1, &8u32.to_le_bytes());
    h.send_pack(&[wait, a]).unwrap();
    h.rt.run(BUDGET);
    h.rt.set_now(h.rt.kernel_clock() + 1_000_000);
    let (happened, event_time, _) = read(&mut h, c.ctx, 5);
    assert!(happened);
    h.rt.set_now(h.rt.now() + 1_000_000);
    let m = quick(&mut h, CALL_TRACE_READ, c.ctx, 0, &[]);
    let p = &m.payload;
    assert_eq!(u32::from_be_bytes(p[4..8].try_into().unwrap()), 2);
    let record = |i: usize| {
        let r = &p[8 + i * 40..];
        (u32::from_be_bytes(r[0..4].try_into().unwrap()), be64(r, 8), be64(r, 16), be64(r, 24))
    };
    let (first, second) = (record(0), record(1));
    assert_eq!((first.0, second.0), (c.s, b));
    // The long step ran for a good while, the event came after it, and b's step began after
    // the event.
    assert!(first.3 > first.2 + 100_000, "{:?}", first);
    assert!(event_time >= first.3, "{} against {:?}", event_time, first);
    assert!(second.2 >= event_time, "{:?} against {}", second, event_time);
}

#[test]
fn the_trace_dates_each_step() {
    let mut h = host();
    let c = setup(&mut h);
    // Without a trace, there is nothing to read.
    assert_eq!(h.ask(CALL_TRACE_READ, c.ctx, &[]).status, BAD_PARAM);
    assert_eq!(h.ask(CALL_TRACE_ON, c.ctx, &0u32.to_be_bytes()).status, BAD_PARAM);
    let free = h.rt.memory_free();
    assert_eq!(h.ask(CALL_TRACE_ON, c.ctx, &16u32.to_be_bytes()).status, 0);
    assert_eq!(free - h.rt.memory_free(), 16 * 40, "the trace's memory counts against the context");
    h.rt.set_now(50_000);
    let req = alloc(&mut h, &c, c.s, 1);
    let (read_req, r) = h.copy_out_request(c.ctx, c.s, 1, 0, 8);
    h.step((read_req, r));
    // The alloc has no result to wait for. The read isn't complete until the Mac takes its data.
    // The data is ready, but the Mac hasn't read it.
    h.rt.set_now(h.rt.kernel_clock() + 1_000_000);
    let m = h.rt.trace_read(c.ctx).unwrap();
    assert_eq!(u32::from_be_bytes(m[4..8].try_into().unwrap()), 1);
    assert!(h.data.is_empty());
    let r = &m[8..48];
    assert_eq!(u32::from_be_bytes(r[0..4].try_into().unwrap()), c.s);
    assert_eq!(u32::from_be_bytes(r[4..8].try_into().unwrap()), req);
    let (arrived, started, ended, taken) = (be64(r, 8), be64(r, 16), be64(r, 24), be64(r, 32));
    assert!(arrived >= 50_000);
    assert!(started >= arrived);
    assert!(ended > started + 1500, "mem.alloc takes well over a thousand cycles: {} to {}", started, ended);
    assert_eq!(taken, 0, "a step with no result isn't taken");
    // Taking the data completes the read's record.
    h.drain();
    assert_eq!(h.data, vec![(read_req, vec![0; 8])]);
    h.rt.set_now(h.rt.now() + 100_000);
    let m = h.rt.trace_read(c.ctx).unwrap();
    assert_eq!(u32::from_be_bytes(m[4..8].try_into().unwrap()), 1);
    let r = &m[8..48];
    assert_eq!(u32::from_be_bytes(r[4..8].try_into().unwrap()), read_req);
    let (started, ended, taken) = (be64(r, 16), be64(r, 24), be64(r, 32));
    assert!(ended > started && taken >= ended, "{} {} {}", started, ended, taken);
    // Reading removes the records.
    let m = h.rt.trace_read(c.ctx).unwrap();
    assert_eq!(u32::from_be_bytes(m[4..8].try_into().unwrap()), 0);
    assert_eq!(h.ask(CALL_TRACE_OFF, c.ctx, &[]).status, 0);
    assert_eq!(h.rt.memory_free() + 64, free, "only the 64 allocated bytes remain");
}

#[test]
fn a_full_ring_drops_the_oldest() {
    let mut h = host();
    let c = setup(&mut h);
    assert_eq!(h.ask(CALL_TRACE_ON, c.ctx, &2u32.to_be_bytes()).status, 0);
    for n in 1..=5 {
        alloc(&mut h, &c, c.s, n);
    }
    h.drain();
    let m = quick(&mut h, CALL_TRACE_READ, c.ctx, 0, &[]);
    let dropped = u32::from_be_bytes(m.payload[0..4].try_into().unwrap());
    let n = u32::from_be_bytes(m.payload[4..8].try_into().unwrap());
    assert!(dropped >= 3, "{}", dropped);
    assert!(n <= 2);
    // A trace too big for the device's memory is refused.
    assert_eq!(h.ask(CALL_TRACE_ON, c.ctx, &1_000_000u32.to_be_bytes()).status, NO_MEMORY);
}
