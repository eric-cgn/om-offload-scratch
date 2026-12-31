//! Tests of the compiled kernels in kernels/build, run by the ARMv6-M interpreter through the
//! runtime's wire format

mod common;

use std::time::Instant;

use common::{be_arg, BUDGET};
use om_runtime::status::*;
use om_runtime::thumb::ThumbExecutor;
use om_runtime::wire::*;
use om_runtime::{Config, Registry};

type Host = common::Host<ThumbExecutor>;

const CALL: &[u8] = include_bytes!("../../kernels/build/call-tv6m.omm");
const FAULT: &[u8] = include_bytes!("../../kernels/build/fault-tv6m.omm");
const SELFTEST: &[u8] = include_bytes!("../../kernels/build/selftest-tv6m.omm");
const THRESHOLD: &[u8] = include_bytes!("../../kernels/build/threshold-tv6m.omm");

fn host_with(config: Config) -> Host {
    Host::with(config, Registry::standard(), ThumbExecutor::new(|| 0))
}

fn host() -> Host {
    host_with(Config::default())
}

/// A context with the call kernel and the self-test kernels, and a block of memory 1 that the
/// self-test kernels write their reports into
struct Setup {
    ctx: u32,
    s: u32,
    call: u32,
    selftest: u32,
}

fn setup(host: &mut Host) -> Setup {
    let ctx = host.open();
    let m = host.load_ok(ctx, CALL);
    let call = host.function(ctx, m, "call");
    let selftest = host.load_ok(ctx, SELFTEST);
    let s = host.first_stream(ctx);
    host.alloc(ctx, s, call, 1, 256);
    Setup { ctx, s, call, selftest }
}

fn run(host: &mut Host, c: &Setup, stream: u32, name: &str, created: u32, args: &[u8]) -> (u32, (Status, u32)) {
    let f = host.function(c.ctx, c.selftest, name);
    let (id, r) = host.launch_request(c.ctx, stream, f, created, args);
    host.step((id, r));
    (id, host.wait(c.ctx, stream))
}

#[test]
fn the_call_kernel_refuses_what_it_should() {
    let mut host = host();
    let c = setup(&mut host);
    // Arguments too short to hold a built-in's id
    let (id, r) = host.launch_request(c.ctx, c.s, c.call, 0, &[0, 0, 1]);
    host.step((id, r));
    assert_eq!(host.wait(c.ctx, c.s), (BAD_PARAM, id));
    // A built-in id the context hasn't found
    let (id, r) = host.launch_request(c.ctx, c.s, c.call, 0, &call_args(99, &[]));
    host.step((id, r));
    assert_eq!(host.wait(c.ctx, c.s), (NOT_FOUND, id));
    // Arguments that don't follow the built-in's schema
    let (mem_free, _) = host.find_builtin(c.ctx, "mem.free", 1);
    let (id, r) = host.launch_request(c.ctx, c.s, c.call, 0, &call_args(mem_free, &[0; 8]));
    host.step((id, r));
    assert_eq!(host.wait(c.ctx, c.s), (BAD_PARAM, id));
}

#[test]
fn the_fault_kernel_ends_only_its_step() {
    let mut host = host();
    let c = setup(&mut host);
    let m = host.load_ok(c.ctx, FAULT);
    let fault = host.function(c.ctx, m, "fault");
    let other = host.stream(c.ctx);
    for address in [None, Some(0x2000_1000u32), Some(0x1000_0004), Some(0xE000_ED00)] {
        let params = address.map(|a| a.to_be_bytes().to_vec()).unwrap_or_default();
        let (id, r) = host.launch_request(c.ctx, other, fault, 0, &params);
        host.step((id, r));
        let error = host.wait(c.ctx, other);
        if address == Some(0x1000_0004) {
            // Its own code is readable, so the read works, and the kernel returns the word.
            assert_ne!(error.0, KERNEL_FAULT);
        } else {
            assert_eq!(error, (KERNEL_FAULT, id));
        }
    }
    // The call kernel on the other stream goes on.
    host.write(c.ctx, c.s, c.call, 1, 0, b"still here");
    assert_eq!(host.read(c.ctx, c.s, c.call, 1, 0, 10).unwrap(), b"still here");
}

#[test]
fn a_stray_pointer_faults_the_launch() {
    let mut host = host();
    let c = setup(&mut host);
    let (id, error) = run(&mut host, &c, c.s, "stray_pointer", 0, &[]);
    assert_eq!(error, (KERNEL_FAULT, id));
}

#[test]
fn imports_relocations_and_module_data() {
    let mut host = host();
    let c = setup(&mut host);
    let report = words(&[1]);
    let tables = run(&mut host, &c, c.s, "tables", 0, &report);
    assert_eq!(tables.1, (NO_ERR, 0));
    assert_eq!(host.read(c.ctx, c.s, c.call, 1, 0, 22).unwrap(), b"alpha beta gamma hello");
    // The module's zeroed data starts at 0 and lasts between launches.
    for want in [1u32, 2] {
        assert_eq!(run(&mut host, &c, c.s, "counter", 0, &report).1, (NO_ERR, 0));
        assert_eq!(host.read(c.ctx, c.s, c.call, 1, 0, 4).unwrap(), want.to_be_bytes());
    }
    // Another load of the module has data of its own.
    let again = Setup { selftest: host.load_ok(c.ctx, SELFTEST), ..c };
    assert_eq!(run(&mut host, &again, again.s, "counter", 0, &report).1, (NO_ERR, 0));
    assert_eq!(host.read(c.ctx, c.s, c.call, 1, 0, 4).unwrap(), 1u32.to_be_bytes());

    assert_eq!(run(&mut host, &again, again.s, "env_info", 0, &report).1, (NO_ERR, 0));
    let info = host.read(c.ctx, c.s, c.call, 1, 0, 16).unwrap();
    let word = |i: usize| u32::from_be_bytes(info[i * 4..i * 4 + 4].try_into().unwrap());
    // The ABI version, the import count, that the import is what find_builtin gives, and that
    // a made-up name isn't found
    assert_eq!((word(0), word(1), word(2), word(3)), (5, 1, 1, 0));
}

fn words(vs: &[u32]) -> Vec<u8> {
    let mut a = Vec::new();
    for &v in vs {
        be_arg(&mut a, v);
    }
    a
}

#[test]
fn a_long_kernel_doesnt_stall_the_device_or_other_streams() {
    let mut host = host_with(Config {
        slice: 1000,
        ..Config::default()
    });
    let c = setup(&mut host);
    let busy = host.stream(c.ctx);
    let f = host.function(c.ctx, c.selftest, "count_down");
    let (_, r) = host.launch_request(c.ctx, busy, f, 0, &u32::MAX.to_be_bytes());
    host.send_pack(&[r]).unwrap();
    assert!(host.rt.run(10_000), "the long kernel still has work");
    assert_eq!(host.ask(CALL_DEVICE_INFO, 0, &[]).status, NO_ERR);
    // A step on another stream gets its turn between the long kernel's slices.
    host.write(c.ctx, c.s, c.call, 1, 0, b"hi");
    assert_eq!(host.read(c.ctx, c.s, c.call, 1, 0, 2).unwrap(), b"hi");
    assert_eq!(host.query(c.ctx, busy).0, false);
    // Closing the context ends the long kernel.
    host.send(CALL_CLOSE_CONTEXT, c.ctx, 0, &[]);
    host.drain();
    assert!(!host.rt.run(BUDGET));
}

#[test]
fn two_streams_run_in_turns_and_streams_can_go_away() {
    let mut host = host();
    let c = setup(&mut host);
    let b = host.stream(c.ctx);
    host.alloc(c.ctx, b, c.call, 2, 16);
    for i in 0..10u8 {
        host.write(c.ctx, c.s, c.call, 1, 0, &[i]);
        host.write(c.ctx, b, c.call, 2, 0, &[i + 100]);
        assert_eq!(host.read(c.ctx, c.s, c.call, 1, 0, 1).unwrap(), vec![i]);
        assert_eq!(host.read(c.ctx, b, c.call, 2, 0, 1).unwrap(), vec![i + 100]);
    }
    assert_eq!(host.ask_on(CALL_DESTROY_STREAM, c.ctx, b, &[]).status, NO_ERR);
    // Memory belongs to the context, so it outlives the stream that made it.
    assert_eq!(host.read(c.ctx, c.s, c.call, 2, 0, 1).unwrap(), vec![109]);
}

#[test]
fn contexts_are_separate() {
    let mut host = host();
    let a = setup(&mut host);
    let b = setup(&mut host);
    let report = words(&[1]);
    for _ in 0..3 {
        assert_eq!(run(&mut host, &a, a.s, "counter", 0, &report).1, (NO_ERR, 0));
    }
    assert_eq!(run(&mut host, &b, b.s, "counter", 0, &report).1, (NO_ERR, 0));
    assert_eq!(host.read(a.ctx, a.s, a.call, 1, 0, 4).unwrap(), 3u32.to_be_bytes());
    assert_eq!(host.read(b.ctx, b.s, b.call, 1, 0, 4).unwrap(), 1u32.to_be_bytes());
    // A handle from one context means nothing in another.
    assert_eq!(host.find(b.ctx, a.selftest + 100, "counter").status, NOT_FOUND);
}

#[test]
fn modules_are_checked_when_they_load() {
    let mut host = host();
    let ctx = host.open();
    // The selftest module imports mem.copy version 1. Change the import's version.
    let mut image = SELFTEST.to_vec();
    let at = image.windows(8).position(|w| w == b"mem.copy").unwrap();
    image[at + 28] = 7;
    let m = host.load(ctx, &image);
    assert_eq!(m.status, MISSING_IMPORT);
    let mut want = 7u32.to_be_bytes().to_vec();
    want.extend_from_slice(b"\x08mem.copy");
    assert_eq!(m.payload, want);

    // A section that isn't a good ARM image
    let mut bad = CALL.to_vec();
    bad[12 + 12 + 20] = 1; // the image's reserved field
    assert_eq!(host.load(ctx, &bad).status, BAD_MODULE);
    let mut short = CALL.to_vec();
    short.truncate(CALL.len() - 1);
    assert_eq!(host.load(ctx, &short).status, BAD_MODULE);
    // A module with only a tm33 build
    let mut tm33 = CALL.to_vec();
    tm33[12..16].copy_from_slice(b"tm33");
    assert_eq!(host.load(ctx, &tm33).status, WRONG_ARCH);
    // A module built for kernel ABI 2
    let mut old = CALL.to_vec();
    old[6] = 2;
    assert_eq!(host.load(ctx, &old).status, BAD_MODULE);

    let m = host.ask(CALL_DEVICE_INFO, 0, &[]);
    assert_eq!(&m.payload[4..10], b"\0\x01tv6m");
}

/// Measures how fast the interpreter runs and prints it. Run it with
/// `cargo test --release -- --ignored --nocapture speed`.
#[test]
#[ignore]
fn speed() {
    let mut host = host();
    let c = setup(&mut host);
    let f = host.function(c.ctx, c.selftest, "count_down");
    let start = Instant::now();
    let (_, r) = host.launch_request(c.ctx, c.s, f, 0, &20_000_000u32.to_be_bytes());
    host.send_pack(&[r]).unwrap();
    host.rt.run_until_idle();
    let secs = start.elapsed().as_secs_f64();
    let n = host.rt.executor().instructions();
    println!(
        "{} instructions in {:.3} s, {:.1} million a second",
        n,
        secs,
        n as f64 / secs / 1e6
    );
}

/// The parameter block of the threshold kernel, as ThresholdArgs in kernels/include/Threshold.h
/// lays it out, with every number big-endian.
fn threshold_args(pixels: u32, bits: u32, width: u32, height: u32, level: u16) -> Vec<u8> {
    let mut a = Vec::new();
    for v in [pixels, bits, width, height] {
        be_arg(&mut a, v);
    }
    a.extend_from_slice(&level.to_be_bytes());
    a.extend_from_slice(&0u16.to_be_bytes());
    a
}

#[test]
fn the_threshold_kernel_turns_gray_into_black_and_white() {
    let mut host = host();
    let c = setup(&mut host);
    let m = host.load_ok(c.ctx, THRESHOLD);
    let f = host.function(c.ctx, m, "threshold");
    // Two rows of 16 pixels. The first row ramps up by 16 and the second ramps down.
    let gray: Vec<u8> = (0..16u8).map(|i| i * 16).chain((0..16u8).map(|i| 255 - i * 16)).collect();
    host.alloc(c.ctx, c.s, c.call, 2, 32);
    host.alloc(c.ctx, c.s, c.call, 3, 4);
    host.write(c.ctx, c.s, c.call, 2, 0, &gray);
    let launch = |host: &mut Host, args: &[u8]| {
        let (id, r) = host.launch_request(c.ctx, c.s, f, 0, args);
        host.step((id, r));
        (id, host.wait(c.ctx, c.s))
    };
    let (_, error) = launch(&mut host, &threshold_args(2, 3, 16, 2, 128));
    assert_eq!(error, (NO_ERR, 0));
    // A pixel darker than 128 is a 1 bit. The first row is dark in its first byte, and the
    // second row is dark in its second byte.
    assert_eq!(host.read(c.ctx, c.s, c.call, 3, 0, 4).unwrap(), [0xFF, 0x00, 0x00, 0xFF]);
    // A width that isn't a multiple of 8, a block that is too small, a handle the context
    // doesn't have and a parameter block of the wrong length are all refused.
    for args in [
        threshold_args(2, 3, 12, 2, 128),
        threshold_args(2, 3, 16, 3, 128),
        threshold_args(2, 9, 16, 2, 128),
        threshold_args(2, 3, 16, 2, 128)[..19].to_vec(),
    ] {
        let (id, error) = launch(&mut host, &args);
        assert_eq!(error, (BAD_PARAM, id));
    }
}

#[test]
fn the_call_kernel_swaps_every_argument() {
    let mut host = host();
    let c = setup(&mut host);
    host.alloc(c.ctx, c.s, c.call, 2, 16);
    host.write(c.ctx, c.s, c.call, 2, 4, &[1, 2, 3, 4, 5]);
    // mem.copy takes five 32-bit arguments, and the kernel swaps every one of them.
    let r = host.call_request(c.ctx, c.s, c.call, "mem.copy", 0, &[2, 0, 0, 0, 4, 0, 0, 0, 2, 0, 0, 0, 8, 0, 0, 0, 5, 0, 0, 0]);
    host.step(r);
    assert_eq!(host.read(c.ctx, c.s, c.call, 2, 7, 7).unwrap(), [4, 1, 2, 3, 4, 5, 0]);
    // A block that isn't a whole number of 32-bit arguments is refused, and so is one without
    // the built-in's id.
    let (id, _) = host.find_builtin(c.ctx, "mem.free", 1);
    for args in [call_args(id, &[0; 4])[..7].to_vec(), vec![0, 0]] {
        let (rid, r) = host.launch_request(c.ctx, c.s, c.call, 0, &args);
        host.step((rid, r));
        assert_eq!(host.wait(c.ctx, c.s), (BAD_PARAM, rid));
    }
}
