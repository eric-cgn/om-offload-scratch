//! Measures what om-runtime's crypto functions cost on the RP2350, from instruction counts.
//!
//! It loads the crypto firmware, which is the functions built for thumbv8m.main-none-eabihf in
//! release, into Unicorn's Cortex-M33 and calls each operation. It counts every instruction and
//! turns the counts into cycles with the timing table in om-runtime's `thumb::timing`, the same
//! way tools/calibrate does for SHA-256. It also reads how deep the stack went and how many
//! heap bytes the call held at once.
//!
//! The figures are estimates from instruction counts and a Cortex-M4 timing table, not
//! measurements from hardware. They leave out flash wait states, bus contention and dual
//! issue. The times use a 150 MHz clock.
//!
//! Usage: om-calibrate-crypto FIRMWARE.elf [CSV]

use std::fmt::Write as _;

use object::{Object, ObjectSection, ObjectSymbol, SectionKind};
use om_runtime::thumb::timing;
use p256::ecdsa::signature::hazmat::PrehashSigner;
use rand::{rngs::StdRng, SeedableRng};
use sha2::Digest as _;
use unicorn_engine::{Arch, Mode, Prot, RegisterARM, Unicorn};

const RAM: u64 = 0x2000_0000;
const RAM_SIZE: u64 = 8 << 20;
const STACK_TOP: u64 = RAM + RAM_SIZE - 0x1000;
const STACK_PAINT: u64 = 512 << 10;
const RETURN: u64 = RAM + RAM_SIZE - 0x800;
const CLOCK_HZ: f64 = 150e6;

#[derive(Default, Clone, Copy)]
struct Counts {
    counting: bool,
    cycles: u64,
    instructions: u64,
    previous: Option<(u64, u32)>,
    after_load: bool,
}

struct Result {
    status: i32,
    counts: Counts,
    stack: u64,
    heap: u32,
}

struct Firmware {
    uc: Unicorn<'static, Counts>,
    syms: Vec<(String, u64)>,
    input: u64,
    output: u64,
    heap_peak: u64,
}

impl Firmware {
    fn load(path: &str) -> Firmware {
        let raw = std::fs::read(path).expect("the firmware ELF");
        let elf = object::File::parse(&*raw).expect("an ELF");
        let mut uc = Unicorn::new_with_data(Arch::ARM, Mode::THUMB | Mode::MCLASS, Counts::default())
            .expect("Unicorn");
        uc.ctl_set_cpu_model(unicorn_engine::ArmCpuModel::CORTEX_M33 as i32)
            .expect("a Cortex-M33");
        uc.mem_map(RAM, RAM_SIZE, Prot::ALL).expect("RAM");
        for s in elf.sections() {
            if s.address() == 0 || s.size() == 0 || s.kind() == SectionKind::UninitializedData {
                continue;
            }
            if let Ok(data) = s.data() {
                uc.mem_write(s.address(), data).expect("a section in RAM");
            }
        }
        let syms: Vec<(String, u64)> = elf
            .symbols()
            .filter_map(|s| s.name().ok().map(|n| (n.to_string(), s.address())))
            .collect();
        let find = |n: &str| syms.iter().find(|s| s.0 == n).unwrap_or_else(|| panic!("symbol {n}")).1;
        let (input, output, heap_peak) = (find("OM_INPUT"), find("OM_OUTPUT"), find("OM_HEAP_PEAK"));
        let mut fw = Firmware { uc, syms, input, output, heap_peak };
        fw.uc
            .add_code_hook(RAM, RAM + RAM_SIZE, |uc, address, size| {
                let c = uc.get_data_mut();
                if !c.counting {
                    return;
                }
                if let Some((prev, prev_size)) = c.previous {
                    if address != prev + u64::from(prev_size) {
                        c.cycles += u64::from(timing::REFILL);
                    }
                }
                let mut b = [0u8; 4];
                let _ = uc.mem_read(address, &mut b[..size as usize]);
                let hw1 = u16::from_le_bytes([b[0], b[1]]);
                let hw2 = u16::from_le_bytes([b[2], b[3]]);
                let c = uc.get_data_mut();
                let cost = timing::cost(hw1, hw2, c.after_load);
                c.cycles += u64::from(cost.cycles);
                c.instructions += 1;
                c.after_load = cost.load;
                c.previous = Some((address, size));
            })
            .expect("a code hook");
        fw.run("om_setup", &[], false);
        fw
    }

    fn run(&mut self, name: &str, args: &[u32], count: bool) -> Result {
        let f = self.syms.iter().find(|s| s.0 == name).unwrap_or_else(|| panic!("symbol {name}")).1;
        let regs = [RegisterARM::R0, RegisterARM::R1, RegisterARM::R2, RegisterARM::R3];
        for (r, &v) in regs.iter().zip(args) {
            self.uc.reg_write(*r, u64::from(v)).unwrap();
        }
        self.uc.reg_write(RegisterARM::SP, STACK_TOP).unwrap();
        self.uc.reg_write(RegisterARM::LR, RETURN | 1).unwrap();
        let paint = vec![0xA5u8; STACK_PAINT as usize];
        self.uc.mem_write(STACK_TOP - STACK_PAINT, &paint).unwrap();
        if count {
            self.run_only("om_heap_reset");
        }
        for (r, &v) in regs.iter().zip(args) {
            self.uc.reg_write(*r, u64::from(v)).unwrap();
        }
        self.uc.reg_write(RegisterARM::SP, STACK_TOP).unwrap();
        self.uc.reg_write(RegisterARM::LR, RETURN | 1).unwrap();
        *self.uc.get_data_mut() = Counts { counting: count, ..Counts::default() };
        if let Err(e) = self.uc.emu_start(f | 1, RETURN, 0, 0) {
            let pc = self.uc.reg_read(RegisterARM::PC).unwrap_or(0);
            panic!("{name} stopped at {pc:#x}: {e:?}");
        }
        let mut counts = *self.uc.get_data();
        counts.cycles += u64::from(timing::REFILL);
        let mut stack_mem = vec![0u8; STACK_PAINT as usize];
        self.uc.mem_read(STACK_TOP - STACK_PAINT, &mut stack_mem).unwrap();
        let untouched = stack_mem.iter().take_while(|b| **b == 0xA5).count() as u64;
        let mut hp = [0u8; 4];
        self.uc.mem_read(self.heap_peak, &mut hp).unwrap();
        Result {
            status: self.uc.reg_read(RegisterARM::R0).unwrap() as u32 as i32,
            counts,
            stack: STACK_PAINT - untouched,
            heap: u32::from_le_bytes(hp),
        }
    }

    fn run_only(&mut self, name: &str) {
        let f = self.syms.iter().find(|s| s.0 == name).unwrap().1;
        self.uc.reg_write(RegisterARM::SP, STACK_TOP).unwrap();
        self.uc.reg_write(RegisterARM::LR, RETURN | 1).unwrap();
        *self.uc.get_data_mut() = Counts::default();
        self.uc.emu_start(f | 1, RETURN, 0, 0).unwrap();
    }

    fn put(&mut self, data: &[u8]) {
        self.uc.mem_write(self.input, data).unwrap();
    }

    fn get(&mut self, n: usize) -> Vec<u8> {
        let mut v = vec![0u8; n];
        self.uc.mem_read(self.output, &mut v).unwrap();
        v
    }
}

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 31 + 7) as u8).collect()
}

struct Row {
    name: String,
    r: Result,
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: om-calibrate-crypto FIRMWARE.elf [CSV]");
        std::process::exit(2);
    }
    let mut fw = Firmware::load(&args[1]);
    let mut rows: Vec<Row> = Vec::new();
    let mut add = |name: &str, r: Result| {
        assert_eq!(r.status, 0, "{name} failed");
        rows.push(Row { name: name.to_string(), r });
    };

    // random.bytes
    for n in [32usize, 1024] {
        add(&format!("random.bytes {n} bytes"), fw.run("om_op_random", &[n as u32], true));
    }

    // The hybrid key exchange
    let keygen = fw.run("om_op_kex_keygen", &[], true);
    let share = fw.get(1216);
    add("kex.x25519mlkem768.keygen", keygen);
    let server = {
        use ml_kem::kem::{Encapsulate, EncapsulationKey};
        use ml_kem::{EncodedSizeUser, MlKem768Params};
        let ek = EncapsulationKey::<MlKem768Params>::from_bytes(share[..1184].try_into().unwrap());
        let (ct, _) = ek.encapsulate(&mut StdRng::seed_from_u64(1)).unwrap();
        let sk = x25519_dalek::StaticSecret::from([9u8; 32]);
        let mut s = ct.to_vec();
        s.extend_from_slice(x25519_dalek::PublicKey::from(&sk).as_bytes());
        s
    };
    fw.put(&server);
    add("kex.x25519mlkem768.finish", fw.run("om_op_kex_finish", &[], true));

    // Hashing and key derivation
    fw.put(&pattern(100));
    add("hash.sha256 (100 bytes, one block of work)", fw.run("om_op_sha256_hash", &[100], true));
    add("hash.sha256.copy", fw.run("om_op_sha256_copy", &[], true));
    add("hkdf.sha256.zero", fw.run("om_op_hkdf_zero", &[], true));
    fw.put(&pattern(32 + 64));
    add("hkdf.sha256.extract (64-byte key)", fw.run("om_op_hkdf_extract", &[64], true));
    fw.put(&pattern(32 + 54));
    add("hkdf.sha256.expand (54-byte info, 32 bytes)", fw.run("om_op_hkdf_expand", &[54, 32], true));
    fw.put(&pattern(32 + 32));
    add("hmac.sha256 (32 bytes)", fw.run("om_op_hmac_sha256", &[32], true));
    fw.put(&pattern(32 + 1024));
    add("hmac.sha256 (1024 bytes)", fw.run("om_op_hmac_sha256", &[1024], true));

    // ECDSA P-256
    {
        let sk = p256::ecdsa::SigningKey::from_bytes(&[0x42u8; 32].into()).unwrap();
        let key = sk.verifying_key().to_encoded_point(false);
        let hash = sha2::Sha256::digest(b"calibration");
        let sig: p256::ecdsa::Signature = sk.sign_prehash(&hash).unwrap();
        let der = sig.to_der();
        let mut input = key.as_bytes().to_vec();
        input.extend_from_slice(&hash);
        input.extend_from_slice(der.as_bytes());
        fw.put(&input);
        add("sig.ecdsa.p256.verify", fw.run("om_op_ecdsa_verify", &[der.as_bytes().len() as u32], true));
    }

    // RSA with SHA-256 and a 2048-bit key
    {
        use rsa::pkcs1::EncodeRsaPublicKey;
        use rsa::{Pkcs1v15Sign, RsaPrivateKey, RsaPublicKey};
        let private = RsaPrivateKey::new(&mut StdRng::seed_from_u64(11), 2048).unwrap();
        let key = RsaPublicKey::from(&private).to_pkcs1_der().unwrap().as_bytes().to_vec();
        let hash = sha2::Sha256::digest(b"calibration");
        let sig = private.sign(Pkcs1v15Sign::new::<sha2::Sha256>(), &hash).unwrap();
        let mut input = hash.to_vec();
        input.extend_from_slice(&sig);
        input.extend_from_slice(&key);
        fw.put(&input);
        add(
            "sig.rsa.sha256.verify (2048-bit key)",
            fw.run("om_op_rsa_sha256_verify", &[key.len() as u32, sig.len() as u32], true),
        );
    }

    // ChaCha20-Poly1305
    for n in [64usize, 1024, 4000] {
        let mut input = pattern(44);
        input.extend_from_slice(&pattern(n));
        fw.put(&input);
        add(&format!("aead.chacha20poly1305.seal {n} bytes"), fw.run("om_op_chacha_seal", &[n as u32], true));
        let sealed = fw.get(n + 16);
        let mut input = pattern(44);
        input.extend_from_slice(&sealed);
        fw.put(&input);
        add(&format!("aead.chacha20poly1305.open {n} bytes"), fw.run("om_op_chacha_open", &[n as u32 + 16], true));
    }

    // The period set, when the firmware has it
    if fw.syms.iter().any(|s| s.0 == "om_op_md5") {
        for n in [64usize, 1024] {
            fw.put(&pattern(n));
            add(&format!("hash.md5 {n} bytes"), fw.run("om_op_md5", &[n as u32], true));
            add(&format!("hash.sha1 {n} bytes"), fw.run("om_op_sha1", &[n as u32], true));
        }
        fw.put(&pattern(16 + 1024));
        add("hmac.md5 (1024 bytes)", fw.run("om_op_hmac_md5", &[1024], true));
        fw.put(&pattern(16 + 43));
        add("hmac.md5 (43 bytes)", fw.run("om_op_hmac_md5", &[43], true));
        fw.put(&pattern(48 + 13 + 64));
        add("prf.tls10 (48-byte secret, 64 bytes out)", fw.run("om_op_prf_tls10", &[48, 77, 64], true));
        fw.put(&pattern(48 + 15 + 32 + 32));
        add("prf.tls10 (48-byte secret, 12 bytes out)", fw.run("om_op_prf_tls10", &[48, 15 + 36, 12], true));
        fw.put(&pattern(16));
        add("cipher.rc4.init", fw.run("om_op_rc4_init", &[], true));
        for n in [64usize, 1024] {
            fw.put(&pattern(n));
            add(&format!("cipher.rc4.apply {n} bytes"), fw.run("om_op_rc4_apply", &[n as u32], true));
        }
        {
            use rsa::pkcs1::EncodeRsaPublicKey;
            use rsa::{Pkcs1v15Sign, RsaPrivateKey, RsaPublicKey};
            let private = RsaPrivateKey::new(&mut StdRng::seed_from_u64(7), 1024).unwrap();
            let public = RsaPublicKey::from(&private);
            let key = public.to_pkcs1_der().unwrap().as_bytes().to_vec();
            fw.put(&key);
            add("kex.rsa.wrap (1024-bit key)", fw.run("om_op_rsa_wrap", &[key.len() as u32, 128], true));
            let hash = sha1::Sha1::digest(b"calibration");
            let sig = private.sign(Pkcs1v15Sign::new::<sha1::Sha1>(), &hash).unwrap();
            let mut input = hash.to_vec();
            input.extend_from_slice(&sig);
            input.extend_from_slice(&key);
            fw.put(&input);
            add(
                "sig.rsa.sha1.verify (1024-bit key)",
                fw.run("om_op_rsa_sha1_verify", &[key.len() as u32, sig.len() as u32], true),
            );
        }
    }

    println!("Estimates from instruction counts and a Cortex-M4 timing table, not measurements.");
    println!("They leave out flash wait states, bus contention and dual issue. Time uses 150 MHz.\n");
    println!(
        "{:<48} {:>12} {:>10} {:>12} {:>9} {:>9}",
        "operation", "cycles", "ms", "instructions", "stack B", "heap B"
    );
    let mut csv = String::from("operation,cycles,ms_at_150mhz,instructions,stack_bytes,heap_peak_bytes\n");
    for r in &rows {
        let ms = r.r.counts.cycles as f64 / CLOCK_HZ * 1000.0;
        println!(
            "{:<48} {:>12} {:>10.3} {:>12} {:>9} {:>9}",
            r.name, r.r.counts.cycles, ms, r.r.counts.instructions, r.r.stack, r.r.heap
        );
        writeln!(
            csv,
            "\"{}\",{},{:.3},{},{},{}",
            r.name, r.r.counts.cycles, ms, r.r.counts.instructions, r.r.stack, r.r.heap
        )
        .unwrap();
    }
    if let Some(p) = args.get(2) {
        std::fs::write(p, csv).expect("the CSV");
        println!("\nWrote {p}");
    }
}
