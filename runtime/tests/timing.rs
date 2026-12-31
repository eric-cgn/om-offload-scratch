//! Tests of the device's timing model: an event, a stream query or read data is ready for the
//! host only once the device would have done the work.

mod common;

use common::u32_arg;
use om_runtime::builtins::{Cost, Profile};
use om_runtime::thumb::ThumbExecutor;
use om_runtime::wire::*;
use om_runtime::{Config, Registry, Timing};

type Host = common::Host<ThumbExecutor>;

const CALL: &[u8] = include_bytes!("../../kernels/build/call-tv6m.omm");

/// The bytes the update in these tests hashes
const UPDATE: usize = 4096;

fn host(profile: Profile) -> Host {
    let mut builtins = Registry::standard();
    builtins.set_profile(profile);
    let config = Config {
        timing: Some(Timing::default()),
        ..Config::default()
    };
    Host::with(config, builtins, ThumbExecutor::new(|| 0))
}

/// Reads one stream's device cycles and what it handled, and the context's total cycles, from
/// the statistics call.
fn stream_cycles(host: &mut Host, ctx: u32) -> (u64, u64, u64) {
    let p = host.rt.statistics(Some(ctx));
    let be64 = |i: usize| u64::from_be_bytes(p[i..i + 8].try_into().unwrap());
    // Total and free memory and one context, then its entry up to its first stream
    let context = 4 + 4 + 2;
    let total = be64(context + 18);
    let stream = context + 28;
    // The stream's number, the steps waiting and whether one runs come first.
    (be64(stream + 7), be64(stream + 15), total)
}

/// Runs a 4096-byte SHA-256 update at a known time, and gives how long it took from its arrival
/// to the event behind it, the stream's cycles for it, the built-in's part and its cost model.
fn update(profile: Profile) -> (u64, u64, u64, Cost) {
    let mut h = host(profile);
    let ctx = h.open();
    let s = h.first_stream(ctx);
    let m = h.load_ok(ctx, CALL);
    let call = h.function(ctx, m, "call");
    h.alloc(ctx, s, call, 1, UPDATE as u32);
    let r = h.call_request(ctx, s, call, "hash.sha256.init", 2, &[]);
    h.step(r);
    h.rt.set_now(h.rt.kernel_clock() + 1_000_000);
    let (c0, n0, _) = stream_cycles(&mut h, ctx);
    let index = h.rt.builtins().position(b"hash.sha256.update", 1).unwrap();
    let cost = h.rt.builtins().cost(index);

    // The device is idle now, so the step starts as soon as the firmware has handled it.
    let mut args = Vec::new();
    for v in [2, 1, 0, UPDATE as u32] {
        u32_arg(&mut args, v);
    }
    // Finding a built-in takes time too, so the requests are built before the clock is set.
    let (_, update) = h.call_request(ctx, s, call, "hash.sha256.update", 0, &args);
    let (_, record) = h.record_request(ctx, s, 9);
    let now = h.rt.now() + 10_000;
    h.rt.set_now(now);
    h.send_pack(&[update, record]).unwrap();
    h.rt.run(common::BUDGET);
    // Nothing is ready at the time of the request, and the event isn't ready until the device
    // has done the work.
    let request = u64::from(Timing::default().request_cycles);
    h.rt.set_now(now + request);
    let (happened, _, _) = h.read_event_at(ctx, 9);
    assert!(!happened, "the update is still running on the device");
    let (c1, n1, total) = stream_cycles(&mut h, ctx);
    assert_eq!(n1 - n0, 2, "the stream handled the update and the event record");
    assert_eq!(total, c1, "one stream, so the context's total is the stream's");
    h.rt.set_now(now + 10_000_000);
    let (happened, time, error) = h.read_event(ctx, 9);
    assert!(happened);
    assert_eq!(error.0, 0);
    // The stream's cycles are the call kernel's own and the built-in's.
    let builtin = cost.cycles(UPDATE);
    (time - (now + request), c1 - c0 - builtin, builtin, cost)
}

trait EventAt {
    fn read_event_at(&mut self, ctx: u32, event: u32) -> (bool, u64, (i16, u32));
}

impl EventAt for Host {
    /// Reads an event at the host's present time, taking no more time for the reply.
    fn read_event_at(&mut self, ctx: u32, event: u32) -> (bool, u64, (i16, u32)) {
        let id = self.number();
        let r = common::request(CALL_READ_EVENT, ctx, id, 0, &event.to_be_bytes());
        self.rt.submit(&r).unwrap();
        self.rt.set_now(self.rt.now() + u64::from(Timing::default().request_cycles));
        let m = self.rt.pop_message().expect("the reply");
        let p = &m.payload;
        (
            p[0] == 1,
            u64::from_be_bytes(p[1..9].try_into().unwrap()),
            (i16::from_be_bytes([p[9], p[10]]), 0),
        )
    }
}

#[test]
fn a_4096_byte_update_takes_its_modeled_time() {
    let (took, kernel, builtin, cost) = update(Profile::Software);
    // The built-in's part is its cost model for the update's bytes of work.
    assert_eq!(builtin, cost.cycles(UPDATE));
    // The event happens when the kernel is done, which is the call kernel's own cycles and
    // the built-in's.
    assert_eq!(took, kernel + builtin, "took {} of {} and {}", took, kernel, builtin);
    assert!(kernel > 50 && kernel < 2000, "the call kernel took {} cycles", kernel);
    let us = took as f64 / 150.0;
    println!("A 4096-byte update takes {:.0} us on the modeled device in software", us);
    assert!(us > 1000.0 && us < 2500.0, "{} us", us);
}

#[test]
fn the_hardware_profile_is_faster() {
    let (soft, _, _, _) = update(Profile::Software);
    let (hard, _, builtin, cost) = update(Profile::HardwareSha);
    assert_eq!(cost.per_byte_q8, 121 * 256 / 64);
    assert_eq!(builtin, cost.cycles(UPDATE));
    assert!(hard * 10 < soft, "{} against {}", hard, soft);
}
