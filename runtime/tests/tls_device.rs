//! Full TLS handshakes against real OpenSSL servers, with every cryptographic step done by the
//! runtime's built-ins.
//!
//! The test plays a Mac. It packs steps into SENDs the way the driver would, it waits only
//! where it needs bytes from the device, and it counts what it does. The runtime runs on the
//! thumbv6m interpreter with the call kernel and the device's timing model, so the device time
//! is the model's estimate. The TLS code here is test code and never goes into the runtime.
//! `run-handshakes.sh` starts the servers and sets the variables this file reads.

mod common;
mod tlsutil;

use std::collections::BTreeMap;
use std::io::Write;
use std::net::TcpStream;
use std::time::Duration;

use common::{request, BUDGET};
use om_runtime::crypto::builtins::set_random_source;
use om_runtime::thumb::ThumbExecutor;
use om_runtime::wire::*;
use om_runtime::{Config, Message, Registry, Runtime, Timing};
use rand::RngCore;
use tlsutil::*;

const CALL: &[u8] = include_bytes!("../../kernels/build/call-tv6m.omm");

fn os_random(out: &mut [u8]) {
    rand::rngs::OsRng.fill_bytes(out);
}

/// What the Mac did, and what the device spent
#[derive(Default, Clone, Debug)]
struct Counts {
    steps: u32,
    sends: u32,
    receives: u32,
    waits: u32,
    send_bytes: usize,
    receive_bytes: usize,
    setup_sends: u32,
    setup_receives: u32,
    teardown_sends: u32,
    teardown_receives: u32,
}

#[derive(Debug)]
struct Report {
    counts: Counts,
    device_cycles: u64,
    firmware_cycles: u64,
    elapsed_cycles: u64,
    waits: Vec<(String, u64)>,
    tally: BTreeMap<String, (u32, u64)>,
}

/// A Mac that talks to the runtime through its wire format
struct Mac {
    rt: Runtime<ThumbExecutor>,
    ctx: u32,
    stream: u32,
    call: u32,
    next_request: u32,
    next_handle: u32,
    pending: Vec<(u32, Vec<u8>)>,
    ids: BTreeMap<String, u32>,
    names: BTreeMap<u32, String>,
    /// The bytes each copy out asked for, by request number
    expect: BTreeMap<u32, usize>,
    inbox: Vec<Message>,
    c: Counts,
    wait_log: Vec<(String, u64)>,
    /// How many times each built-in ran, and the bytes of work it was asked for
    tally: BTreeMap<String, (u32, u64)>,
}

fn u32s(v: &[u32]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_le_bytes()).collect()
}

impl Mac {
    fn new() -> Mac {
        let config = Config { timing: Some(Timing::default()), ..Config::default() };
        let rt = Runtime::new(config, Registry::standard(), ThumbExecutor::new(|| 0));
        Mac {
            rt,
            ctx: 0,
            stream: 0,
            call: 0,
            next_request: 1,
            next_handle: 1,
            pending: vec![],
            ids: BTreeMap::new(),
            names: BTreeMap::new(),
            expect: BTreeMap::new(),
            inbox: vec![],
            c: Counts::default(),
            wait_log: vec![],
            tally: BTreeMap::new(),
        }
    }

    /// Lets the device run until nothing more is queued for it, and takes every message. The
    /// Mac comes back when the data is ready, so this is one wait.
    fn settle(&mut self) {
        loop {
            let more = self.rt.run(BUDGET);
            while let Some(m) = self.rt.pop_message() {
                self.inbox.push(m);
            }
            match (more, self.rt.next_ready()) {
                (_, Some(t)) => self.rt.set_now(self.rt.now().max(t)),
                (true, None) => self.rt.set_now(self.rt.now().max(self.rt.kernel_clock())),
                (false, None) => break,
            }
        }
    }

    /// How many RECEIVEs it takes to carry these messages
    fn receives_for(&mut self, sizes: &[usize]) -> u32 {
        let max = self.rt.config().max_receive as usize;
        let (mut n, mut used) = (0, 0);
        for s in sizes {
            if n == 0 || used + s > max - 4 {
                n += 1;
                used = 0;
            }
            used += s;
        }
        n
    }

    fn take_reply(&mut self, id: u32) -> Message {
        let at = self.inbox.iter().position(|m| m.kind == KIND_REPLY && m.request == id).expect("a reply");
        self.inbox.remove(at)
    }

    /// A management call in a SEND of its own, with one reply. Setup and teardown use it.
    fn manage(&mut self, requests: &[(u16, u32, u32, Vec<u8>)], setup: bool) -> Vec<Message> {
        let mut ids = vec![];
        let mut data = vec![];
        for (call, ctx, stream, payload) in requests {
            let id = self.next_request;
            self.next_request += 1;
            ids.push(id);
            data.extend(request(*call, *ctx, id, *stream, payload));
        }
        self.rt.submit(&data).unwrap();
        self.settle();
        let replies: Vec<Message> = ids.iter().map(|i| self.take_reply(*i)).collect();
        let sizes: Vec<usize> = replies.iter().map(|m| 12 + m.payload.len()).collect();
        let r = self.receives_for(&sizes);
        if setup {
            self.c.setup_sends += 1;
            self.c.setup_receives += r;
        } else {
            self.c.teardown_sends += 1;
            self.c.teardown_receives += r;
        }
        replies
    }

    fn setup(&mut self, builtins: &[&str]) {
        let r = self.manage(&[(CALL_OPEN_CONTEXT, 0, 0, vec![])], true);
        self.ctx = u32::from_be_bytes(r[0].payload[..4].try_into().unwrap());
        let mut reqs = vec![(CALL_CREATE_STREAM, self.ctx, 0, vec![]), (CALL_LOAD_MODULE, self.ctx, 0, CALL.to_vec())];
        for b in builtins {
            let mut p = 1u32.to_be_bytes().to_vec();
            p.push(b.len() as u8);
            p.extend_from_slice(b.as_bytes());
            reqs.push((CALL_FIND_BUILTIN, self.ctx, 0, p));
        }
        let r = self.manage(&reqs, true);
        self.stream = u32::from_be_bytes(r[0].payload[..4].try_into().unwrap());
        assert_eq!(r[0].status, 0);
        assert_eq!(r[1].status, 0, "load module");
        let module = u32::from_be_bytes(r[1].payload[..4].try_into().unwrap());
        for (b, m) in builtins.iter().zip(&r[2..]) {
            assert_eq!(m.status, 0, "find {b}");
            self.ids.insert(b.to_string(), u32::from_be_bytes(m.payload[..4].try_into().unwrap()));
        }
        let mut p = module.to_be_bytes().to_vec();
        p.push(4);
        p.extend_from_slice(b"call");
        let r = self.manage(&[(CALL_FIND_FUNCTION, self.ctx, 0, p)], true);
        self.call = u32::from_be_bytes(r[0].payload[..4].try_into().unwrap());
    }

    fn h(&mut self) -> u32 {
        self.next_handle += 1;
        self.next_handle - 1
    }

    /// Queues a step that calls a built-in. `created` names the memory it makes, or is 0.
    fn step(&mut self, builtin: &str, created: u32, args: &[u8]) -> u32 {
        let id = self.next_request;
        self.next_request += 1;
        let bid = *self.ids.get(builtin).unwrap_or_else(|| panic!("not found {builtin}"));
        let payload = launch_payload(self.call, created, &call_args(bid, args));
        self.pending.push((id, request(CALL_LAUNCH, self.ctx, id, self.stream, &payload)));
        self.names.insert(id, builtin.to_string());
        self.c.steps += 1;
        let size_arg = match builtin {
            "hash.sha256.update" | "hash.md5.update" | "hash.sha1.update" | "hmac.sha256" | "cipher.rc4.apply" => Some(3),
            "hmac.md5" => Some(5),
            "aead.chacha20poly1305.seal" | "aead.chacha20poly1305.open" => Some(9),
            "hkdf.sha256.expand" | "prf.tls10" => Some(4),
            "prf.tls10.out" => Some(6),
            "random.bytes" => Some(2),
            _ => None,
        };
        let e = self.tally.entry(builtin.to_string()).or_default();
        e.0 += 1;
        if let Some(i) = size_arg {
            e.1 += u64::from(u32::from_le_bytes(args[4 * i..4 * i + 4].try_into().unwrap()));
        }
        id
    }

    fn alloc(&mut self, size: u32) -> u32 {
        let h = self.h();
        self.step("mem.alloc", h, &size.to_le_bytes());
        h
    }

    /// Queues copies in, which are steps of their own
    fn write(&mut self, mem: u32, offset: u32, data: &[u8]) {
        for (i, chunk) in data.chunks(3900).enumerate() {
            let id = self.next_request;
            self.next_request += 1;
            let payload = copy_in_payload(mem, offset + (i * 3900) as u32, chunk);
            self.pending.push((id, request(CALL_COPY_IN, self.ctx, id, self.stream, &payload)));
            self.names.insert(id, "copy.in".to_string());
            self.c.steps += 1;
            let e = self.tally.entry("copy.in".to_string()).or_default();
            e.0 += 1;
            e.1 += chunk.len() as u64;
        }
    }

    /// Queues a copy out of a range. It gives the request number in a list of one.
    fn read(&mut self, mem: u32, offset: u32, len: u32) -> Vec<u32> {
        let id = self.next_request;
        self.next_request += 1;
        let payload = copy_out_payload(mem, offset, len);
        self.pending.push((id, request(CALL_COPY_OUT, self.ctx, id, self.stream, &payload)));
        self.names.insert(id, "copy.out".to_string());
        self.expect.insert(id, len as usize);
        self.c.steps += 1;
        let e = self.tally.entry("copy.out".to_string()).or_default();
        e.0 += 1;
        e.1 += u64::from(len);
        vec![id]
    }

    fn copy(&mut self, src: u32, so: u32, dst: u32, d_o: u32, len: u32) {
        self.step("mem.copy", 0, &u32s(&[src, so, dst, d_o, len]));
    }

    /// Sends the queued steps in as few SENDs as the device takes
    fn flush(&mut self) {
        let max = self.rt.config().max_send as usize;
        let mut pack: Vec<u8> = vec![];
        let queued = std::mem::take(&mut self.pending);
        for (_, r) in queued {
            if !pack.is_empty() && pack.len() + r.len() > max {
                self.send(std::mem::take(&mut pack));
            }
            pack.extend(r);
        }
        if !pack.is_empty() {
            self.send(pack);
        }
    }

    fn send(&mut self, pack: Vec<u8>) {
        self.c.sends += 1;
        self.c.send_bytes += pack.len();
        self.rt.submit(&pack).expect("the device took the SEND");
    }

    /// Sends what is queued and waits for the read data of the given steps. It gives the
    /// bytes of each read, or the status and request number of the step that failed.
    fn wait(&mut self, label: &str, reads: &[Vec<u32>]) -> Result<Vec<Vec<u8>>, (i16, u32, String)> {
        let start = self.rt.now();
        self.flush();
        self.settle();
        self.c.waits += 1;
        let all: Vec<u32> = reads.iter().flatten().copied().collect();
        let have = |m: &Mac, id: u32| {
            let got: usize = m
                .inbox
                .iter()
                .filter(|x| x.kind == KIND_READ_DATA && x.request == id)
                .map(|x| x.payload.len())
                .sum();
            got == m.expect[&id]
        };
        if !all.iter().all(|id| have(self, *id)) {
            // A step failed, so the stream dropped the rest. A stream query tells which.
            let id = self.next_request;
            self.next_request += 1;
            let data = request(CALL_STREAM_QUERY, self.ctx, id, self.stream, &[]);
            self.c.sends += 1;
            self.c.send_bytes += data.len();
            self.rt.submit(&data).unwrap();
            self.settle();
            let m = self.take_reply(id);
            self.c.receives += 1;
            let p = &m.payload;
            let (status, req) = (i16::from_be_bytes([p[1], p[2]]), u32::from_be_bytes(p[3..7].try_into().unwrap()));
            return Err((status, req, self.names.get(&req).cloned().unwrap_or_default()));
        }
        let mut sizes = vec![];
        let mut out = vec![];
        for group in reads {
            let mut bytes = vec![];
            for id in group {
                while let Some(at) = self.inbox.iter().position(|m| m.kind == KIND_READ_DATA && m.request == *id) {
                    let m = self.inbox.remove(at);
                    sizes.push(12 + m.payload.len());
                    bytes.extend(m.payload);
                }
            }
            out.push(bytes);
        }
        let r = self.receives_for(&sizes);
        self.c.receives += r;
        self.c.receive_bytes += sizes.iter().sum::<usize>() + 4 * r as usize;
        self.wait_log.push((label.to_string(), self.rt.now() - start));
        Ok(out)
    }

    fn finish(mut self) -> Report {
        let start_overhead = 0;
        let _ = start_overhead;
        let stats = self.rt.statistics(Some(self.ctx));
        let device_cycles = u64::from_be_bytes(stats[28..36].try_into().unwrap());
        let n = stats.len();
        let firmware_cycles = u64::from_be_bytes(stats[n - 16..n - 8].try_into().unwrap());
        let elapsed_cycles = self.rt.kernel_clock();
        // The ordinary end of a program, which frees everything on the device
        self.manage(&[(CALL_CLOSE_CONTEXT, self.ctx, 0, vec![])], false);
        Report { counts: self.c, device_cycles, firmware_cycles, elapsed_cycles, waits: self.wait_log, tally: self.tally }
    }
}

/// Reads records until the server stops sending for a moment
fn drain_records(s: &mut TcpStream) -> Vec<(u8, [u8; 5], Vec<u8>)> {
    let mut out = vec![];
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    loop {
        let mut hdr = [0u8; 5];
        match std::io::Read::read_exact(s, &mut hdr) {
            Ok(()) => {}
            Err(_) => break,
        }
        let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        let mut body = vec![0u8; len];
        std::io::Read::read_exact(s, &mut body).expect("a whole record");
        out.push((hdr[0], hdr, body));
        s.set_read_timeout(Some(Duration::from_millis(400))).unwrap();
    }
    out
}

fn offset_in(whole: &[u8], part: &[u8]) -> u32 {
    let at = (part.as_ptr() as usize).checked_sub(whole.as_ptr() as usize).unwrap();
    assert!(at + part.len() <= whole.len());
    at as u32
}

// ------------------------------------------------------------------ TLS 1.3

/// What to break, so a test can see the handshake fail with the right status
#[derive(Clone, Copy, PartialEq, Debug)]
enum Fault {
    None,
    /// Point the signature check at the wrong bytes
    Signature,
    /// Flip a bit in the first encrypted record
    Record,
}

struct Label {
    off: u32,
    len: u32,
    hole: u32,
}

/// Builds the HkdfLabel for TLS 1.3 and adds it to the label buffer
fn label(buf: &mut Vec<u8>, name: &str, context: &[u8], len: u16, hole: bool) -> Label {
    let full = format!("tls13 {name}");
    let off = buf.len() as u32;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.push(full.len() as u8);
    buf.extend_from_slice(full.as_bytes());
    buf.push(if hole { 32 } else { context.len() as u8 });
    let hole_off = buf.len() as u32;
    if hole {
        buf.extend_from_slice(&[0u8; 32]);
    } else {
        buf.extend_from_slice(context);
    }
    Label { off, len: buf.len() as u32 - off, hole: hole_off }
}

const IO: u32 = 16384;
const CH_AT: u32 = 0;
const SH_AT: u32 = 1536;
const FL_AT: u32 = 3072;
const AAD_AT: u32 = 11264;
const FIN_AT: u32 = 11520;
const REQ_AT: u32 = 11648;

fn run_tls13(fault: Fault) -> Result<Report, (i16, u32, String)> {
    set_random_source(os_random);
    let Some(mut s) = server("OM_TLS_MODERN") else { return Ok(Report {
        counts: Counts::default(), device_cycles: 0, firmware_cycles: 0, elapsed_cycles: 0, waits: vec![], tally: BTreeMap::new() }) };
    let anchor_key = spki_key(parse_cert(&anchor("OM_TLS_MODERN_CA")).spki);
    let mut m = Mac::new();
    m.setup(&[
        "mem.alloc", "mem.copy", "random.bytes", "kex.x25519mlkem768.keygen",
        "kex.x25519mlkem768.finish", "hash.sha256.init", "hash.sha256.update", "hash.sha256.final",
        "hash.sha256.copy", "hkdf.sha256.zero", "hkdf.sha256.extract", "hkdf.sha256.expand",
        "hmac.sha256", "sig.ecdsa.p256.verify", "aead.chacha20poly1305.seal",
        "aead.chacha20poly1305.open", "mem.free",
    ]);

    // The labels the key schedule needs, kept in device memory with holes for hashes
    let empty = h("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    let mut lab = vec![];
    let l_derived = label(&mut lab, "derived", &empty, 32, false);
    let l_chs = label(&mut lab, "c hs traffic", &[], 32, true);
    let l_shs = label(&mut lab, "s hs traffic", &[], 32, true);
    let l_cap = label(&mut lab, "c ap traffic", &[], 32, true);
    let l_sap = label(&mut lab, "s ap traffic", &[], 32, true);
    let l_key = label(&mut lab, "key", b"", 32, false);
    let l_iv = label(&mut lab, "iv", b"", 12, false);
    let l_fin = label(&mut lab, "finished", b"", 32, false);
    let mut cvc = vec![0x20u8; 64];
    cvc.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
    let cv_hole = cvc.len() as u32;
    cvc.extend_from_slice(&[0u8; 32]);

    let (rnd, share, labm, io, hsh, cvcm, anch) = (m.alloc(64), m.alloc(1216), m.alloc(lab.len() as u32), m.alloc(IO), m.alloc(256), m.alloc(130), m.alloc(65));
    m.write(labm, 0, &lab);
    m.write(cvcm, 0, &cvc);
    m.write(anch, 0, &anchor_key);
    // The client Finished message, with its type byte and room for the tag
    let mut fin = vec![0x14, 0, 0, 0x20];
    fin.extend_from_slice(&[0u8; 32]);
    fin.push(0x16);
    fin.extend_from_slice(&[0u8; 16]);
    m.write(io, FIN_AT, &fin);
    let t = m.h();
    m.step("hash.sha256.init", t, &[]);

    // W1: the random bytes and the key share for the ClientHello
    m.step("random.bytes", 0, &u32s(&[rnd, 0, 64]));
    let ks = m.h();
    m.step("kex.x25519mlkem768.keygen", ks, &u32s(&[share, 0]));
    let r1 = m.read(rnd, 0, 64);
    let r2 = m.read(share, 0, 1216);
    let got = m.wait("ClientHello values", &[r1, r2])?;
    let (rnd_b, share_b) = (&got[0], &got[1]);

    // ClientHello
    let mut ext = vec![];
    let mut add = |ty: u16, body: &[u8]| {
        ext.extend_from_slice(&ty.to_be_bytes());
        ext.extend_from_slice(&(body.len() as u16).to_be_bytes());
        ext.extend_from_slice(body);
    };
    add(0x002b, &[2, 3, 4]);
    add(0x000a, &[0, 2, 0x11, 0xec]);
    add(0x000d, &[0, 2, 4, 3]);
    let mut ks_ext = vec![0x11, 0xec];
    ks_ext.extend_from_slice(&(share_b.len() as u16).to_be_bytes());
    ks_ext.extend_from_slice(share_b);
    let mut body = (ks_ext.len() as u16).to_be_bytes().to_vec();
    body.extend_from_slice(&ks_ext);
    add(0x0033, &body);
    let mut b = vec![3, 3];
    b.extend_from_slice(&rnd_b[..32]);
    b.push(32);
    b.extend_from_slice(&rnd_b[32..64]);
    b.extend_from_slice(&[0, 2, 0x13, 0x03, 1, 0]);
    b.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    b.extend_from_slice(&ext);
    let ch = handshake_msg(1, &b);
    s.write_all(&record(22, [3, 1], &ch)).unwrap();

    // ServerHello
    let (ty, _, sh) = read_record(&mut s).expect("ServerHello");
    assert_eq!(ty, 22, "{sh:?}");
    let mut server_share = None;
    {
        let b = &sh[4..];
        assert_eq!(&b[..2], &[3, 3]);
        let sid = b[34] as usize;
        let rest = &b[35 + sid..];
        assert_eq!(&rest[..2], &[0x13, 0x03]);
        let mut ext = &rest[3..];
        ext = &ext[2..];
        while !ext.is_empty() {
            let ty = u16::from_be_bytes([ext[0], ext[1]]);
            let n = u16::from_be_bytes([ext[2], ext[3]]) as usize;
            if ty == 0x0033 {
                assert_eq!(&ext[4..6], &[0x11, 0xec]);
                server_share = Some(offset_in(&sh, &ext[8..8 + 1120]));
            }
            ext = &ext[4 + n..];
        }
    }
    let share_at = server_share.expect("a key share");
    // Everything the server sent at once
    let flight = drain_records(&mut s);
    assert!(!flight.is_empty());
    let mut recs: Vec<([u8; 5], Vec<u8>)> = vec![];
    for (ty, hdr, body) in flight {
        if ty == 23 {
            recs.push((hdr, body));
        }
    }

    // Transcript, the key exchange and the key schedule, then the server's flight
    m.write(io, CH_AT, &ch);
    m.write(io, SH_AT, &sh);
    m.step("hash.sha256.update", 0, &u32s(&[t, io, CH_AT, ch.len() as u32]));
    m.step("hash.sha256.update", 0, &u32s(&[t, io, SH_AT, sh.len() as u32]));
    let (z, early, derived_e, e, hs, derived_h, master) = (m.h(), m.h(), m.h(), m.h(), m.h(), m.h(), m.h());
    m.step("kex.x25519mlkem768.finish", e, &u32s(&[ks, io, SH_AT + share_at]));
    m.step("hkdf.sha256.zero", z, &[]);
    m.step("hkdf.sha256.extract", early, &u32s(&[z, z]));
    m.step("hkdf.sha256.expand", derived_e, &u32s(&[early, labm, l_derived.off, l_derived.len, 32]));
    m.step("hkdf.sha256.extract", hs, &u32s(&[derived_e, e]));
    // H(ClientHello..ServerHello) goes into both traffic labels
    let t1 = m.h();
    m.step("hash.sha256.copy", t1, &u32s(&[t]));
    m.step("hash.sha256.final", 0, &u32s(&[t1, labm, l_chs.hole]));
    m.copy(labm, l_chs.hole, labm, l_shs.hole, 32);
    let (c_hs, s_hs) = (m.h(), m.h());
    m.step("hkdf.sha256.expand", c_hs, &u32s(&[hs, labm, l_chs.off, l_chs.len, 32]));
    m.step("hkdf.sha256.expand", s_hs, &u32s(&[hs, labm, l_shs.off, l_shs.len, 32]));
    let derive = |m: &mut Mac, secret: u32| -> (u32, u32) {
        let (k, v) = (m.h(), m.h());
        m.step("hkdf.sha256.expand", k, &u32s(&[secret, labm, l_key.off, l_key.len, 32]));
        m.step("hkdf.sha256.expand", v, &u32s(&[secret, labm, l_iv.off, l_iv.len, 12]));
        (k, v)
    };
    let (ck, civ) = derive(&mut m, c_hs);
    let (sk, siv) = derive(&mut m, s_hs);
    let (cfk, sfk) = (m.h(), m.h());
    m.step("hkdf.sha256.expand", cfk, &u32s(&[c_hs, labm, l_fin.off, l_fin.len, 32]));
    m.step("hkdf.sha256.expand", sfk, &u32s(&[s_hs, labm, l_fin.off, l_fin.len, 32]));
    m.step("hkdf.sha256.expand", derived_h, &u32s(&[hs, labm, l_derived.off, l_derived.len, 32]));
    m.step("hkdf.sha256.extract", master, &u32s(&[derived_h, z]));
    for x in [e, early, derived_e, derived_h, hs, c_hs, s_hs] {
        m.step("mem.free", 0, &x.to_le_bytes());
    }
    // The server's records go in whole, and each opens in place
    let mut headers = vec![];
    let mut at = FL_AT;
    let mut spans = vec![];
    for (i, (hdr, body)) in recs.iter().enumerate() {
        headers.extend_from_slice(hdr);
        let mut body = body.clone();
        if i == 0 && fault == Fault::Record {
            body[10] ^= 1;
        }
        m.write(io, at, &body);
        spans.push((at, body.len() as u32));
        at += body.len() as u32;
    }
    m.write(io, AAD_AT, &headers);
    for (i, (off, len)) in spans.iter().enumerate() {
        m.step(
            "aead.chacha20poly1305.open",
            0,
            &u32s(&[sk, siv, 0, i as u32, io, AAD_AT + 5 * i as u32, 5, io, *off, *len]),
        );
    }
    let flight_len = at - FL_AT;
    let r = m.read(io, FL_AT, flight_len);
    let plain = m.wait("server flight", &[r])?.remove(0);

    // Parse the flight: messages, the key, the signatures
    let mut msgs: Vec<(u8, u32, u32)> = vec![]; // type, offset in the io buffer, length
    for (i, (off, len)) in spans.iter().enumerate() {
        let rec = &plain[(off - FL_AT) as usize..(off - FL_AT + len - 16) as usize];
        let mut end = rec.len();
        while rec[end - 1] == 0 {
            end -= 1;
        }
        assert_eq!(rec[end - 1], 22, "record {i} is not a handshake record");
        let mut body = &rec[..end - 1];
        let mut pos = off - FL_AT;
        while !body.is_empty() {
            let n = 4 + (((body[1] as usize) << 16) | ((body[2] as usize) << 8) | body[3] as usize);
            msgs.push((body[0], FL_AT + pos, n as u32));
            body = &body[n..];
            pos += n as u32;
        }
    }
    let types: Vec<u8> = msgs.iter().map(|x| x.0).collect();
    assert_eq!(types, vec![8, 11, 15, 20], "the server flight");
    let slice = |mm: &(u8, u32, u32)| &plain[(mm.1 - FL_AT) as usize..(mm.1 - FL_AT + mm.2) as usize];
    let cert_msg = slice(&msgs[1]);
    let chain = cert_chain(&cert_msg[4..], true);
    let leaf = &chain[0];
    let leaf_off = cert_msg.windows(leaf.len()).position(|w| w == &leaf[..]).unwrap() as u32;
    let c = parse_cert(leaf);
    let cert_io = msgs[1].1 + leaf_off;
    let tbs_off = cert_io + offset_in(leaf, c.tbs);
    let key_off = cert_io + offset_in(leaf, c.spki) + c.spki.len() as u32 - 65;
    let csig_off = cert_io + offset_in(leaf, c.sig);
    let cv = slice(&msgs[2]);
    let sig_len = u16::from_be_bytes([cv[6], cv[7]]) as u32;
    let mut sig_off = msgs[2].1 + 8;
    assert_eq!(&cv[4..6], &[4, 3]);
    let server_fin = slice(&msgs[3])[4..36].to_vec();

    // W3: verify the server, then answer it and send the request
    for mm in &msgs[..2] {
        m.step("hash.sha256.update", 0, &u32s(&[t, io, mm.1, mm.2]));
    }
    let (tcv, sc) = (m.h(), m.h());
    m.step("hash.sha256.copy", tcv, &u32s(&[t]));
    m.step("hash.sha256.final", 0, &u32s(&[tcv, cvcm, cv_hole]));
    m.step("hash.sha256.init", sc, &[]);
    m.step("hash.sha256.update", 0, &u32s(&[sc, cvcm, 0, 130]));
    m.step("hash.sha256.final", 0, &u32s(&[sc, hsh, 0]));
    if fault == Fault::Signature {
        sig_off += 1;
    }
    m.step("sig.ecdsa.p256.verify", 0, &u32s(&[io, key_off, 65, io, sig_off, sig_len, hsh, 0]));
    let st = m.h();
    m.step("hash.sha256.init", st, &[]);
    m.step("hash.sha256.update", 0, &u32s(&[st, io, tbs_off, c.tbs.len() as u32]));
    m.step("hash.sha256.final", 0, &u32s(&[st, hsh, 32]));
    m.step("sig.ecdsa.p256.verify", 0, &u32s(&[anch, 0, 65, io, csig_off, c.sig.len() as u32, hsh, 32]));
    m.step("hash.sha256.update", 0, &u32s(&[t, io, msgs[2].1, msgs[2].2]));
    let tf = m.h();
    m.step("hash.sha256.copy", tf, &u32s(&[t]));
    m.step("hash.sha256.final", 0, &u32s(&[tf, hsh, 64]));
    m.step("hmac.sha256", 0, &u32s(&[sfk, hsh, 64, 32, hsh, 128]));
    let r_expected = m.read(hsh, 128, 32);
    m.step("hash.sha256.update", 0, &u32s(&[t, io, msgs[3].1, msgs[3].2]));
    let ta = m.h();
    m.step("hash.sha256.copy", ta, &u32s(&[t]));
    m.step("hash.sha256.final", 0, &u32s(&[ta, hsh, 96]));
    m.copy(hsh, 96, labm, l_cap.hole, 32);
    m.copy(hsh, 96, labm, l_sap.hole, 32);
    let (c_ap, s_ap) = (m.h(), m.h());
    m.step("hkdf.sha256.expand", c_ap, &u32s(&[master, labm, l_cap.off, l_cap.len, 32]));
    m.step("hkdf.sha256.expand", s_ap, &u32s(&[master, labm, l_sap.off, l_sap.len, 32]));
    let (cak, caiv) = derive(&mut m, c_ap);
    let (sak, saiv) = derive(&mut m, s_ap);
    for x in [master, z, c_ap, s_ap] {
        m.step("mem.free", 0, &x.to_le_bytes());
    }
    // Client Finished
    m.step("hmac.sha256", 0, &u32s(&[cfk, hsh, 96, 32, io, FIN_AT + 4]));
    m.write(io, AAD_AT + 64, &[23, 3, 3, 0, 53]);
    m.step("aead.chacha20poly1305.seal", 0, &u32s(&[ck, civ, 0, 0, io, AAD_AT + 64, 5, io, FIN_AT, 37]));
    let r_fin = m.read(io, FIN_AT, 53);
    // The request
    let request_len = REQUEST.len() as u32;
    let mut req = REQUEST.to_vec();
    req.push(0x17);
    req.extend_from_slice(&[0u8; 16]);
    m.write(io, REQ_AT, &req);
    let sealed_len = request_len + 1 + 16;
    m.write(io, AAD_AT + 80, &[23, 3, 3, (sealed_len >> 8) as u8, sealed_len as u8]);
    m.step("aead.chacha20poly1305.seal", 0, &u32s(&[cak, caiv, 0, 0, io, AAD_AT + 80, 5, io, REQ_AT, request_len + 1]));
    let r_req = m.read(io, REQ_AT, sealed_len);
    let mut got = m.wait("verify and answer", &[r_expected, r_fin, r_req])?;
    let (sealed_req, sealed_fin, expected) = (got.remove(2), got.remove(1), got.remove(0));
    assert_eq!(expected, server_fin, "server Finished");
    s.write_all(&record(23, [3, 3], &sealed_fin)).unwrap();
    s.write_all(&record(23, [3, 3], &sealed_req)).unwrap();

    // W4: the response
    let resp = drain_records(&mut s);
    let mut at = FL_AT;
    let mut headers = vec![];
    let mut spans = vec![];
    let mut seq = 0;
    for (ty, hdr, body) in &resp {
        if *ty != 23 {
            continue;
        }
        headers.extend_from_slice(hdr);
        m.write(io, at, body);
        spans.push((at, body.len() as u32));
        at += body.len() as u32;
        seq += 1;
    }
    m.write(io, AAD_AT + 100, &headers);
    for (i, (off, len)) in spans.iter().enumerate() {
        m.step(
            "aead.chacha20poly1305.open",
            0,
            &u32s(&[sak, saiv, 0, i as u32, io, AAD_AT + 100 + 5 * i as u32, 5, io, *off, *len]),
        );
    }
    let _ = seq;
    for x in [ck, civ, cfk, sfk, cak, caiv, sk, siv] {
        m.step("mem.free", 0, &x.to_le_bytes());
    }
    let r = m.read(io, FL_AT, at - FL_AT);
    let plain = m.wait("response", &[r])?.remove(0);
    let mut page = vec![];
    for (off, len) in &spans {
        let rec = &plain[(off - FL_AT) as usize..(off - FL_AT + len - 16) as usize];
        let mut end = rec.len();
        while rec[end - 1] == 0 {
            end -= 1;
        }
        match rec[end - 1] {
            23 => page.extend_from_slice(&rec[..end - 1]),
            22 | 21 => {}
            t => panic!("inner type {t}"),
        }
    }
    expect_page(&page);
    Ok(m.finish())
}

#[test]
fn tls13_through_the_runtime() {
    if std::env::var("OM_TLS_MODERN").is_err() {
        eprintln!("skipped: OM_TLS_MODERN is not set, run tests/run-handshakes.sh");
        return;
    }
    let r = run_tls13(Fault::None).unwrap();
    print_report("TLS 1.3, X25519MLKEM768, ChaCha20-Poly1305, ECDSA P-256", &r);
    assert_eq!(r.counts.waits, 4, "the protocol needs four waits");
}

#[test]
fn tls13_refuses_a_damaged_record_and_a_bad_signature() {
    if std::env::var("OM_TLS_MODERN").is_err() {
        return;
    }
    let (status, _, name) = run_tls13(Fault::Record).unwrap_err();
    assert_eq!((status, name.as_str()), (-20, "aead.chacha20poly1305.open"));
    let (status, _, name) = run_tls13(Fault::Signature).unwrap_err();
    assert_eq!((status, name.as_str()), (-19, "sig.ecdsa.p256.verify"));
}

// ------------------------------------------------------------------ TLS 1.0

const P_CH: u32 = 0;
const P_SRV: u32 = 512;
const P_CKE: u32 = 2800;
const P_SEED: u32 = 3000;
const P_KSEED: u32 = 3100;
const P_FSEED: u32 = 3200;
const P_SSEED: u32 = 3300;
const P_MAC: u32 = 3400;
const P_SFIN: u32 = 3500;
const P_APP: u32 = 3600;
const P_RESP: u32 = 5000;

fn mac_header(seq: u64, ty: u8, len: usize) -> Vec<u8> {
    let mut h = seq.to_be_bytes().to_vec();
    h.extend_from_slice(&[ty, 3, 1, (len >> 8) as u8, len as u8]);
    h
}

fn run_tls10(fault: Fault) -> Result<Report, (i16, u32, String)> {
    set_random_source(os_random);
    let Some(mut s) = server("OM_TLS_PERIOD") else { return Ok(Report {
        counts: Counts::default(), device_cycles: 0, firmware_cycles: 0, elapsed_cycles: 0, waits: vec![], tally: BTreeMap::new() }) };
    let anchor_key = spki_key(parse_cert(&anchor("OM_TLS_PERIOD_CA")).spki);
    let mut m = Mac::new();
    m.setup(&[
        "mem.alloc", "mem.copy", "random.bytes", "hash.md5.init", "hash.md5.update",
        "hash.md5.final", "hash.md5.copy", "hash.sha1.init", "hash.sha1.update", "hash.sha1.final",
        "hash.sha1.copy", "kex.rsa.wrap", "sig.rsa.sha1.verify", "prf.tls10", "prf.tls10.out", "hmac.md5",
        "cipher.rc4.init", "cipher.rc4.apply", "mem.free",
    ]);
    let (rnd, io, hsh, anch) = (m.alloc(32), m.alloc(IO), m.alloc(512), m.alloc(anchor_key.len() as u32));
    m.write(anch, 0, &anchor_key);
    let (ms, ss) = (m.h(), m.h());
    m.step("hash.md5.init", ms, &[]);
    m.step("hash.sha1.init", ss, &[]);

    // W1: the client random
    m.step("random.bytes", 0, &u32s(&[rnd, 0, 32]));
    let r = m.read(rnd, 0, 32);
    let cr = m.wait("ClientHello values", &[r])?.remove(0);
    let mut b = vec![3, 1];
    b.extend_from_slice(&cr);
    b.extend_from_slice(&[0, 0, 2, 0, 4, 1, 0]);
    let ch = handshake_msg(1, &b);
    s.write_all(&record(22, [3, 1], &ch)).unwrap();

    // ServerHello, Certificate and ServerHelloDone
    let mut srv = vec![];
    let mut msgs = vec![];
    let mut buf = vec![];
    loop {
        let (ty, _, body) = read_record(&mut s).expect("the server's hello");
        assert_eq!(ty, 22, "{body:?}");
        srv.extend_from_slice(&body);
        buf.extend_from_slice(&body);
        let mut at = srv.len() - buf.len();
        for msg in take_messages(&mut buf) {
            msgs.push((msg[0], at as u32, msg.len() as u32));
            at += msg.len();
        }
        if msgs.iter().any(|x| x.0 == 14) {
            break;
        }
    }
    let types: Vec<u8> = msgs.iter().map(|x| x.0).collect();
    assert_eq!(types, vec![2, 11, 14]);
    let sh = &srv[msgs[0].1 as usize..(msgs[0].1 + msgs[0].2) as usize];
    assert_eq!(&sh[4..6], &[3, 1]);
    let sr = sh[6..38].to_vec();
    assert_eq!(&sh[sh.len() - 3..sh.len() - 1], &[0x00, 0x04], "cipher suite");
    let cert_msg = &srv[msgs[1].1 as usize..(msgs[1].1 + msgs[1].2) as usize];
    let leaf = cert_chain(&cert_msg[4..], false).remove(0);
    let leaf_at = cert_msg.windows(leaf.len()).position(|w| w == &leaf[..]).unwrap() as u32;
    let c = parse_cert(&leaf);
    let cert_io = P_SRV + msgs[1].1 + leaf_at;
    let tbs_off = cert_io + offset_in(&leaf, c.tbs);
    let tbs_len = c.tbs.len() as u32;
    let sig_off = cert_io + offset_in(&leaf, c.sig) + u32::from(fault == Fault::Signature);
    let sig_len = c.sig.len() as u32;
    let key = spki_key(c.spki);
    let key_off = cert_io + offset_in(&leaf, c.spki) + c.spki.len() as u32 - key.len() as u32;

    // W2: check the certificate, make the premaster secret, keys and Finished
    m.write(io, P_CH, &ch);
    m.write(io, P_SRV, &srv);
    for (u, ty) in [("md5", ms), ("sha1", ss)] {
        m.step(&format!("hash.{u}.update"), 0, &u32s(&[ty, io, P_CH, ch.len() as u32]));
        m.step(&format!("hash.{u}.update"), 0, &u32s(&[ty, io, P_SRV, srv.len() as u32]));
    }
    let t = m.h();
    m.step("hash.sha1.init", t, &[]);
    m.step("hash.sha1.update", 0, &u32s(&[t, io, tbs_off, tbs_len]));
    m.step("hash.sha1.final", 0, &u32s(&[t, hsh, 0]));
    m.step("sig.rsa.sha1.verify", 0, &u32s(&[anch, 0, anchor_key.len() as u32, io, sig_off, sig_len, hsh, 0]));
    let mut cke = vec![0x10, 0, 0, 0x82, 0, 0x80];
    cke.extend_from_slice(&[0u8; 128]);
    m.write(io, P_CKE, &cke[..6]);
    let pms = m.h();
    m.step("kex.rsa.wrap", pms, &u32s(&[io, key_off, key.len() as u32, io, P_CKE + 6]));
    m.step("hash.md5.update", 0, &u32s(&[ms, io, P_CKE, 134]));
    m.step("hash.sha1.update", 0, &u32s(&[ss, io, P_CKE, 134]));
    let mut seed = b"master secret".to_vec();
    seed.extend_from_slice(&cr);
    seed.extend_from_slice(&sr);
    m.write(io, P_SEED, &seed);
    let mut kseed = b"key expansion".to_vec();
    kseed.extend_from_slice(&sr);
    kseed.extend_from_slice(&cr);
    m.write(io, P_KSEED, &kseed);
    let (master, kb, cs, ss_) = (m.h(), m.h(), m.h(), m.h());
    m.step("prf.tls10", master, &u32s(&[pms, io, P_SEED, 77, 48]));
    m.step("mem.free", 0, &pms.to_le_bytes());
    m.step("prf.tls10", kb, &u32s(&[master, io, P_KSEED, 77, 64]));
    m.step("cipher.rc4.init", cs, &u32s(&[kb, 32, 16]));
    m.step("cipher.rc4.init", ss_, &u32s(&[kb, 48, 16]));
    // The client's Finished, with its record MAC
    m.write(io, P_FSEED, b"client finished");
    let (m2, s2) = (m.h(), m.h());
    m.step("hash.md5.copy", m2, &u32s(&[ms]));
    m.step("hash.md5.final", 0, &u32s(&[m2, io, P_FSEED + 15]));
    m.step("hash.sha1.copy", s2, &u32s(&[ss]));
    m.step("hash.sha1.final", 0, &u32s(&[s2, io, P_FSEED + 31]));
    let mut macin = mac_header(0, 22, 16);
    macin.extend_from_slice(&[0x14, 0, 0, 12]);
    m.write(io, P_MAC, &macin);
    m.step("prf.tls10.out", 0, &u32s(&[master, io, P_FSEED, 51, io, P_MAC + 17, 12]));
    m.step("hash.md5.update", 0, &u32s(&[ms, io, P_MAC + 13, 16]));
    m.step("hash.sha1.update", 0, &u32s(&[ss, io, P_MAC + 13, 16]));
    m.step("hmac.md5", 0, &u32s(&[kb, 0, 16, io, P_MAC, 29, io, P_MAC + 29]));
    m.step("cipher.rc4.apply", 0, &u32s(&[cs, io, P_MAC + 13, 32]));
    let r_cke = m.read(io, P_CKE, 134);
    let r_fin = m.read(io, P_MAC + 13, 32);
    let mut got = m.wait("key exchange and Finished", &[r_cke, r_fin])?;
    let (fin_ct, cke_b) = (got.remove(1), got.remove(0));
    s.write_all(&record(22, [3, 1], &cke_b)).unwrap();
    s.write_all(&record(20, [3, 1], &[1])).unwrap();
    s.write_all(&record(22, [3, 1], &fin_ct)).unwrap();

    // The server's ChangeCipherSpec and Finished
    let (ty, _, body) = read_record(&mut s).expect("ChangeCipherSpec");
    assert_eq!((ty, &body[..]), (20, &[1u8][..]));
    let (ty, _, sfin) = read_record(&mut s).expect("server Finished");
    assert_eq!(ty, 22);
    assert_eq!(sfin.len(), 32);

    // W3: check it, and seal the request
    let mut slot = mac_header(0, 22, 16);
    slot.extend_from_slice(&sfin);
    m.write(io, P_SFIN, &slot);
    m.step("cipher.rc4.apply", 0, &u32s(&[ss_, io, P_SFIN + 13, 32]));
    m.step("hmac.md5", 0, &u32s(&[kb, 16, 16, io, P_SFIN, 29, hsh, 64]));
    m.write(io, P_SSEED, b"server finished");
    let (m3, s3) = (m.h(), m.h());
    m.step("hash.md5.copy", m3, &u32s(&[ms]));
    m.step("hash.md5.final", 0, &u32s(&[m3, io, P_SSEED + 15]));
    m.step("hash.sha1.copy", s3, &u32s(&[ss]));
    m.step("hash.sha1.final", 0, &u32s(&[s3, io, P_SSEED + 31]));
    m.step("prf.tls10.out", 0, &u32s(&[master, io, P_SSEED, 51, hsh, 32, 12]));
    let n = REQUEST.len();
    let mut app = mac_header(1, 23, n);
    app.extend_from_slice(REQUEST);
    app.extend_from_slice(&[0u8; 16]);
    m.write(io, P_APP, &app);
    m.step("hmac.md5", 0, &u32s(&[kb, 0, 16, io, P_APP, 13 + n as u32, io, P_APP + 13 + n as u32]));
    m.step("cipher.rc4.apply", 0, &u32s(&[cs, io, P_APP + 13, n as u32 + 16]));
    let (r_plain, r_verify, r_mac, r_app) = (
        m.read(io, P_SFIN + 13, 32),
        m.read(hsh, 32, 12),
        m.read(hsh, 64, 16),
        m.read(io, P_APP + 13, n as u32 + 16),
    );
    let mut got = m.wait("check Finished, seal request", &[r_plain, r_verify, r_mac, r_app])?;
    let (app_ct, mac, verify, plain) = (got.remove(3), got.remove(2), got.remove(1), got.remove(0));
    assert_eq!(&plain[..4], &[0x14, 0, 0, 12]);
    assert_eq!(&plain[4..16], &verify[..], "server Finished");
    assert_eq!(&plain[16..], &mac[..], "server Finished MAC");
    s.write_all(&record(23, [3, 1], &app_ct)).unwrap();

    // W4: the response
    let resp = drain_records(&mut s);
    let mut at = P_RESP;
    let mut spans = vec![];
    for (i, (ty, _, body)) in resp.iter().enumerate() {
        let seq = 1 + i as u64;
        let mut slot = mac_header(seq, *ty, body.len() - 16);
        slot.extend_from_slice(body);
        m.write(io, at, &slot);
        let n = body.len() as u32;
        m.step("cipher.rc4.apply", 0, &u32s(&[ss_, io, at + 13, n]));
        m.step("hmac.md5", 0, &u32s(&[kb, 16, 16, io, at, 13 + n - 16, hsh, 128 + 16 * i as u32]));
        spans.push((*ty, at + 13, n));
        at += 13 + n;
    }
    for x in [kb, master] {
        m.step("mem.free", 0, &x.to_le_bytes());
    }
    m.step("mem.free", 0, &cs.to_le_bytes());
    m.step("mem.free", 0, &ss_.to_le_bytes());
    let r_data = m.read(io, P_RESP, at - P_RESP);
    let r_macs = m.read(hsh, 128, 16 * resp.len() as u32);
    let mut got = m.wait("response", &[r_data, r_macs])?;
    let (macs, data) = (got.remove(1), got.remove(0));
    let mut page = vec![];
    for (i, (ty, off, n)) in spans.iter().enumerate() {
        let rec = &data[(off - P_RESP) as usize..(off - P_RESP + n) as usize];
        assert_eq!(&rec[*n as usize - 16..], &macs[16 * i..16 * i + 16], "record {i} MAC");
        if *ty == 23 {
            page.extend_from_slice(&rec[..*n as usize - 16]);
        }
    }
    expect_page(&page);
    Ok(m.finish())
}

#[test]
fn tls10_through_the_runtime() {
    if std::env::var("OM_TLS_PERIOD").is_err() {
        eprintln!("skipped: OM_TLS_PERIOD is not set, run tests/run-handshakes.sh");
        return;
    }
    let r = run_tls10(Fault::None).unwrap();
    print_report("TLS 1.0, TLS_RSA_WITH_RC4_128_MD5, RSA-1024 certificate signed with SHA-1", &r);
    assert_eq!(r.counts.waits, 4, "the protocol needs four waits");
}

#[test]
fn tls10_refuses_a_bad_certificate_signature() {
    if std::env::var("OM_TLS_PERIOD").is_err() {
        return;
    }
    let (status, _, name) = run_tls10(Fault::Signature).unwrap_err();
    assert_eq!((status, name.as_str()), (-19, "sig.rsa.sha1.verify"));
}

fn print_report(title: &str, r: &Report) {
    let ms = |c: u64| c as f64 / 150_000.0;
    let c = &r.counts;
    println!("\n{title}");
    println!("  steps {}, SENDs {}, RECEIVEs {}, waits {}", c.steps, c.sends, c.receives, c.waits);
    println!("  bytes sent {}, bytes received {}", c.send_bytes, c.receive_bytes);
    println!(
        "  setup: {} SENDs and {} RECEIVEs. Teardown: {} SEND and {} RECEIVE.",
        c.setup_sends, c.setup_receives, c.teardown_sends, c.teardown_receives
    );
    println!(
        "  device time (estimate): {} cycles = {:.1} ms in kernels and built-ins, {:.1} ms of command handling",
        r.device_cycles,
        ms(r.device_cycles),
        ms(r.firmware_cycles)
    );
    println!("  device clock from first SEND to last data: {:.1} ms", ms(r.elapsed_cycles));
    for (name, (n, bytes)) in &r.tally {
        if !name.starts_with("mem.") {
            println!("    ran {:<30} {:>3} times, {:>6} bytes of work", name, n, bytes);
        }
    }
    for (w, c) in &r.waits {
        println!("    wait {:<22} {:>8.1} ms", w, ms(*c));
    }
}
