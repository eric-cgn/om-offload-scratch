//! Measures what om-runtime's built-ins cost on the RP2350, and writes the cost model that the
//! emulated device reads.
//!
//! It loads the calibration firmware, which is the built-ins built for thumbv8m.main-none-eabihf
//! in release, into Unicorn's Cortex-M33. It calls each built-in at several sizes, counts every
//! instruction the call runs and turns the counts into cycles with the timing table in
//! om-runtime's `thumb::timing`, which comes from the Cortex-M4 Technical Reference Manual
//! (ARM DDI 0439B, Table 3-1). Then it fits a fixed cost and a cost per byte of work to each
//! built-in, and writes them to runtime/src/costs.rs.
//!
//! The figures come from instruction counts and a timing table, not from hardware. They leave
//! out flash wait states and bus contention. A real RP2350's DWT cycle counter can check them.
//!
//! Usage: om-calibrate FIRMWARE.elf COSTS.rs

use std::fmt::Write as _;

mod crypto_series;

use object::{Object, ObjectSection, ObjectSymbol, SectionKind};
use om_runtime::thumb::timing;
use unicorn_engine::{Arch, Mode, Prot, RegisterARM, Unicorn};

const RAM: u64 = 0x2000_0000;
const RAM_SIZE: u64 = 8 << 20;
const STACK_TOP: u64 = RAM + RAM_SIZE - 0x1000;
/// Where a called function returns to. The emulator stops when it gets there.
const RETURN: u64 = RAM + RAM_SIZE - 0x800;

/// What the counting hook gathers during one call
#[derive(Default, Clone, Copy)]
struct Counts {
    counting: bool,
    cycles: u64,
    instructions: u64,
    loads: u64,
    stores: u64,
    refills: u64,
    previous: Option<(u64, u32)>,
    after_load: bool,
}

struct Firmware {
    uc: Unicorn<'static, Counts>,
    setup: u64,
    find: u64,
    call: u64,
    poke: u64,
    peek: u64,
    input: u64,
    output: u64,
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
        let symbol = |name: &str| {
            elf.symbols()
                .find(|s| s.name() == Ok(name))
                .unwrap_or_else(|| panic!("the symbol {}", name))
                .address()
        };
        let fw = Firmware {
            setup: symbol("om_setup"),
            find: symbol("om_find"),
            call: symbol("om_call"),
            poke: symbol("om_poke"),
            peek: symbol("om_peek"),
            input: symbol("OM_INPUT"),
            output: symbol("OM_OUTPUT"),
            uc,
        };
        let mut fw = fw;
        fw.uc
            .add_code_hook(RAM, RAM + RAM_SIZE, |uc, address, size| {
                let c = uc.get_data_mut();
                if !c.counting {
                    return;
                }
                if let Some((prev, prev_size)) = c.previous {
                    if address != prev + u64::from(prev_size) {
                        c.cycles += u64::from(timing::REFILL);
                        c.refills += 1;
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
                if cost.load {
                    c.loads += 1;
                }
                c.after_load = cost.load;
                c.previous = Some((address, size));
                let _ = c.stores;
            })
            .expect("a code hook");
        fw.run(fw.setup, &[], false);
        fw
    }

    /// Calls a firmware function and gives r0 and the counts.
    fn run(&mut self, function: u64, args: &[u32], count: bool) -> (u32, Counts) {
        let regs = [RegisterARM::R0, RegisterARM::R1, RegisterARM::R2, RegisterARM::R3];
        for (r, &v) in regs.iter().zip(args) {
            self.uc.reg_write(*r, u64::from(v)).unwrap();
        }
        self.uc.reg_write(RegisterARM::SP, STACK_TOP).unwrap();
        self.uc.reg_write(RegisterARM::LR, RETURN | 1).unwrap();
        *self.uc.get_data_mut() = Counts {
            counting: count,
            ..Counts::default()
        };
        if let Err(e) = self.uc.emu_start(function | 1, RETURN, 0, 0) {
            let pc = self.uc.reg_read(RegisterARM::PC).unwrap_or(0);
            panic!("the firmware stopped at {:#x}: {:?}", pc, e);
        }
        let mut counts = *self.uc.get_data();
        // The return to the caller refills the pipeline too.
        counts.cycles += u64::from(timing::REFILL);
        counts.refills += 1;
        let r0 = self.uc.reg_read(RegisterARM::R0).unwrap() as u32;
        (r0, counts)
    }

    /// Finds a built-in's id, or None when the firmware doesn't have it
    fn try_find(&mut self, name: &str) -> Option<u32> {
        self.uc.mem_write(self.input, name.as_bytes()).unwrap();
        let (id, _) = self.run(self.find, &[name.len() as u32, 1], false);
        (id != 0).then_some(id)
    }

    fn find(&mut self, name: &str) -> u32 {
        self.uc.mem_write(self.input, name.as_bytes()).unwrap();
        let (id, _) = self.run(self.find, &[name.len() as u32, 1], false);
        assert_ne!(id, 0, "the built-in {}", name);
        id
    }

    /// Calls a built-in and gives its status, its output, its work bytes and the counts.
    /// `created` is the handle the call binds to the memory it makes, or 0.
    fn call(&mut self, id: u32, created: u32, args: &[u8]) -> (i32, Vec<u8>, u32, Counts) {
        self.uc.mem_write(self.input, args).unwrap();
        let (_, counts) = self.run(self.call, &[id, args.len() as u32, 0, created], true);
        let mut head = [0u8; 12];
        self.uc.mem_read(self.output, &mut head).unwrap();
        let le = |i: usize| u32::from_le_bytes(head[i..i + 4].try_into().unwrap());
        let status = le(0) as i32;
        let len = le(4) as usize;
        let mut out = vec![0; len];
        self.uc.mem_read(self.output + 12, &mut out).unwrap();
        (status, out, le(8), counts)
    }

    /// Puts bytes in plain memory, as a copy in does, without counting.
    fn poke(&mut self, handle: u32, offset: u32, data: &[u8]) {
        self.uc.mem_write(self.input, data).unwrap();
        let (status, _) = self.run(self.poke, &[handle, offset, data.len() as u32], false);
        assert_eq!(status, 0, "poke");
    }

    /// Reads plain memory, as a copy out does, without counting.
    fn peek(&mut self, handle: u32, offset: u32, len: u32) -> Vec<u8> {
        let (status, _) = self.run(self.peek, &[handle, offset, len], false);
        assert_eq!(status, 0, "peek");
        let mut out = vec![0; len as usize];
        self.uc.mem_read(self.output, &mut out).unwrap();
        out
    }
}

fn u32s(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_le_bytes()).collect()
}

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 31 + 7) as u8).collect()
}

/// One built-in's measurements: work bytes and cycles
struct Series {
    name: &'static str,
    points: Vec<(u32, Counts)>,
}

impl Series {
    fn new(name: &'static str) -> Series {
        Series {
            name,
            points: Vec::new(),
        }
    }

    fn add(&mut self, (status, _, work, counts): (i32, Vec<u8>, u32, Counts)) {
        assert_eq!(status, 0, "{} failed", self.name);
        self.points.push((work, counts));
    }

    /// A least-squares fit of cycles to a fixed cost and a cost per byte
    fn fit(&self) -> (f64, f64) {
        let n = self.points.len() as f64;
        let mx = self.points.iter().map(|p| f64::from(p.0)).sum::<f64>() / n;
        let my = self.points.iter().map(|p| p.1.cycles as f64).sum::<f64>() / n;
        let sxx: f64 = self.points.iter().map(|p| (f64::from(p.0) - mx).powi(2)).sum();
        if sxx == 0.0 {
            return (my, 0.0);
        }
        let sxy: f64 = self
            .points
            .iter()
            .map(|p| (f64::from(p.0) - mx) * (p.1.cycles as f64 - my))
            .sum();
        let b = sxy / sxx;
        (my - b * mx, b)
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!("usage: om-calibrate FIRMWARE.elf COSTS.rs");
        std::process::exit(2);
    }
    let mut fw = Firmware::load(&args[1]);
    let ids: Vec<(&str, u32)> = [
        "hash.sha256.init",
        "hash.sha256.update",
        "hash.sha256.final",
        "mem.alloc",
        "mem.free",
        "mem.copy",
    ]
    .iter()
    .map(|&n| (n, fw.find(n)))
    .collect();
    let id = |name: &str| ids.iter().find(|i| i.0 == name).unwrap().1;
    let sizes = [64usize, 256, 1024, 4096];

    // The Mac names new memory, so each call that makes some gets a handle from here.
    let mut next = 1u32;
    let mut handle = move || {
        next += 1;
        next - 1
    };

    let mut series = Vec::new();

    let new_state = |fw: &mut Firmware, h: u32| {
        let (st, _, _, _) = fw.call(id("hash.sha256.init"), h, &[]);
        assert_eq!(st, 0);
    };
    let mut s = Series::new("hash.sha256.init");
    for _ in 0..4 {
        let r = fw.call(id("hash.sha256.init"), handle(), &[]);
        s.add(r);
    }
    series.push(s);

    // A block of data to hash, and a place for digests
    let (data, out) = (handle(), handle());
    fw.call(id("mem.alloc"), data, &8192u32.to_le_bytes());
    fw.call(id("mem.alloc"), out, &64u32.to_le_bytes());
    fw.poke(data, 0, &pattern(4000));

    let state = handle();
    new_state(&mut fw, state);
    let mut s = Series::new("hash.sha256.update");
    for &n in &sizes {
        s.add(fw.call(id("hash.sha256.update"), 0, &u32s(&[state, data, 0, n as u32])));
    }
    series.push(s);

    let mut s = Series::new("hash.sha256.final");
    for waiting in [0u32, 20, 60, 100] {
        let state = handle();
        new_state(&mut fw, state);
        fw.call(id("hash.sha256.update"), 0, &u32s(&[state, data, 0, waiting]));
        s.add(fw.call(id("hash.sha256.final"), 0, &u32s(&[state, out, 0])));
    }
    series.push(s);

    let mut alloc = Series::new("mem.alloc");
    let mut free = Series::new("mem.free");
    for &n in &sizes {
        let h = handle();
        alloc.add(fw.call(id("mem.alloc"), h, &(n as u32).to_le_bytes()));
        free.add(fw.call(id("mem.free"), 0, &h.to_le_bytes()));
    }
    series.push(alloc);
    series.push(free);

    let (a, b) = (handle(), handle());
    fw.call(id("mem.alloc"), a, &8192u32.to_le_bytes());
    fw.call(id("mem.alloc"), b, &8192u32.to_le_bytes());
    // The copies between the Mac and device memory are steps of the runtime, so they have no
    // series here. Their costs are the constants in `builtins.rs`.
    fw.poke(a, 0, &pattern(4096));
    let mut copy = Series::new("mem.copy");
    for &n in &sizes {
        copy.add(fw.call(id("mem.copy"), 0, &u32s(&[a, 0, b, 0, n as u32])));
    }
    series.push(copy);
    series.extend(crypto_series::measure(&mut fw));

    let mut file = String::new();
    file.push_str(
        "//! The measured costs of the built-ins. tools/calibrate wrote this file, so don't edit it.\n\
         //!\n\
         //! Each entry is a built-in's name, its version, its fixed cost in device clock cycles and\n\
         //! its cost per byte of work in 1/256 of a cycle. The figures come from counting the\n\
         //! instructions that each built-in, built for thumbv8m.main-none-eabihf in release, runs in\n\
         //! an emulated Cortex-M33, with the timing table in `thumb::timing`. They are not from\n\
         //! hardware, and they leave out flash wait states and bus contention. A real RP2350's DWT\n\
         //! cycle counter can check them. The crypto built-ins' figures are estimates in the same way.\n\
         //!\n\
         //! The measurements, as work bytes and cycles:\n",
    );
    println!("These figures come from instruction counts and a timing table, not from hardware.");
    println!("They leave out flash wait states and bus contention.\n");
    println!("{:<20} {:>10} {:>12}   points (bytes: cycles)", "built-in", "fixed", "per byte");
    let mut entries = String::new();
    for s in &series {
        let (fixed, per_byte) = s.fit();
        let points: Vec<String> = s
            .points
            .iter()
            .map(|(w, c)| format!("{}: {}", w, c.cycles))
            .collect();
        println!("{:<20} {:>10.0} {:>12.3}   {}", s.name, fixed, per_byte, points.join(", "));
        let detail: Vec<String> = s
            .points
            .iter()
            .map(|(w, c)| {
                format!(
                    "{} bytes, {} cycles, {} instructions, {} loads, {} refills",
                    w, c.cycles, c.instructions, c.loads, c.refills
                )
            })
            .collect();
        writeln!(file, "//! - `{}`: {}", s.name, detail.join("; ")).unwrap();
        writeln!(
            entries,
            "    (\"{}\", 1, {}, {}),",
            s.name,
            fixed.round().max(0.0) as u32,
            (per_byte * 256.0).round().max(0.0) as u32
        )
        .unwrap();
    }
    file.push_str("\npub const MEASURED: &[(&str, u32, u32, u32)] = &[\n");
    file.push_str(&entries);
    file.push_str("];\n");
    std::fs::write(&args[2], file).expect("the costs file");
    println!("\nWrote {}", args[2]);
}
