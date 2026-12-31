//! Instruction tests of the ARMv6-M interpreter. Each test assembles a few instructions by
//! hand, runs them and checks the registers, the flags and memory.

use om_runtime::executor::Fault;
use om_runtime::thumb::cpu::{Cpu, Memory, Region, Stop, LR, PC, SP};

const CODE: u32 = 0x1000_0000;
const DATA: u32 = 0x2000_0000;
const RO: u32 = 0x3000_0000;
const STACK_TOP: u32 = 0x4000_0000;

struct Run {
    cpu: Cpu,
    stop: Option<Stop>,
    data: Vec<u8>,
}

/// Runs `code` from its start until the program counter reaches its end, and gives what
/// stopped it before then.
fn run_with(code: &[u16], setup: impl FnOnce(&mut Cpu, &mut [u8])) -> Run {
    let mut bytes: Vec<u8> = code.iter().flat_map(|h| h.to_le_bytes()).collect();
    let end = CODE + bytes.len() as u32;
    // Literal data after the code
    bytes.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
    let mut data = vec![0u8; 256];
    let mut ro = vec![0xAAu8; 16];
    let mut stack = vec![0u8; 256];
    let mut cpu = Cpu::default();
    cpu.r[SP] = STACK_TOP;
    cpu.r[PC] = CODE;
    setup(&mut cpu, &mut data);
    let mut regions = [
        Region { base: CODE, bytes: &mut bytes, writable: false, executable: true },
        Region { base: DATA, bytes: &mut data, writable: true, executable: false },
        Region { base: RO, bytes: &mut ro, writable: false, executable: false },
        Region { base: STACK_TOP - 256, bytes: &mut stack, writable: true, executable: false },
    ];
    let mut mem = Memory { regions: &mut regions, mapped: None };
    let mut stop = None;
    for _ in 0..1000 {
        if cpu.r[PC] == end {
            break;
        }
        if let Err(s) = cpu.step(&mut mem) {
            stop = Some(s);
            break;
        }
    }
    Run { cpu, stop, data }
}

fn run(code: &[u16]) -> Run {
    let r = run_with(code, |_, _| {});
    assert_eq!(r.stop, None, "the code stopped early");
    r
}

fn flags(c: &Cpu) -> (bool, bool, bool, bool) {
    (c.n, c.z, c.c, c.v)
}

fn movs(rd: u16, imm: u16) -> u16 {
    0x2000 | rd << 8 | imm
}
fn dp(op: u16, rdn: u16, rm: u16) -> u16 {
    0x4000 | op << 6 | rm << 3 | rdn
}
fn adds(rd: u16, rn: u16, rm: u16) -> u16 {
    0x1800 | rm << 6 | rn << 3 | rd
}
fn subs(rd: u16, rn: u16, rm: u16) -> u16 {
    0x1A00 | rm << 6 | rn << 3 | rd
}
fn ldr_lit(rt: u16, imm8: u16) -> u16 {
    0x4800 | rt << 8 | imm8
}
/// MOV between any two registers, flags unchanged
fn mov(rd: u16, rm: u16) -> u16 {
    0x4600 | (rd & 8) << 4 | rm << 3 | (rd & 7)
}
fn bl(from: u32, to: u32) -> [u16; 2] {
    let off = to.wrapping_sub(from + 4) as i32;
    let imm = (off >> 1) as u32;
    let s = (imm >> 23) & 1;
    let i1 = (imm >> 22) & 1;
    let i2 = (imm >> 21) & 1;
    let j1 = (!(i1 ^ s)) & 1;
    let j2 = (!(i2 ^ s)) & 1;
    [
        (0xF000 | s << 10 | (imm >> 11) & 0x3FF) as u16,
        (0xD000 | j1 << 13 | j2 << 11 | imm & 0x7FF) as u16,
    ]
}

/// Loads a 32-bit value into a register from a literal after the code. The literals are
/// 0x44332211 at offset 0 and 0x88776655 at offset 4.
#[test]
fn ldr_literal_aligns_the_pc_down() {
    // At offset 0 the PC reads as 4, and the literal pool is at 4. At offset 2 the PC reads as
    // 6, which aligns down to 4 too.
    let r = run(&[ldr_lit(0, 0), ldr_lit(1, 0)]);
    assert_eq!(r.cpu.r[0], 0x4433_2211);
    assert_eq!(r.cpu.r[1], 0x4433_2211);
    let r = run(&[0xBF00, ldr_lit(2, 1), 0xBF00, 0xBF00]);
    // At offset 2 the PC reads 6, aligned to 4, plus 4 is 8, which is the first literal.
    assert_eq!(r.cpu.r[2], 0x4433_2211);
}

#[test]
fn adds_and_subs_set_all_four_flags() {
    let cases: &[(u32, u32, bool, u32, (bool, bool, bool, bool))] = &[
        (0x7FFF_FFFF, 1, false, 0x8000_0000, (true, false, false, true)),
        (0xFFFF_FFFF, 1, false, 0, (false, true, true, false)),
        (0x8000_0000, 0x8000_0000, false, 0, (false, true, true, true)),
        (1, 2, false, 3, (false, false, false, false)),
        (0, 1, true, 0xFFFF_FFFF, (true, false, false, false)),
        (5, 5, true, 0, (false, true, true, false)),
        (0x8000_0000, 1, true, 0x7FFF_FFFF, (false, false, true, true)),
        (0x7FFF_FFFF, 0xFFFF_FFFF, true, 0x8000_0000, (true, false, false, true)),
    ];
    for &(a, b, sub, want, f) in cases {
        let op = if sub { subs(2, 0, 1) } else { adds(2, 0, 1) };
        let r = run_with(&[op], |c, _| {
            c.r[0] = a;
            c.r[1] = b;
        });
        assert_eq!(r.cpu.r[2], want, "{:x} {} {:x}", a, if sub { '-' } else { '+' }, b);
        assert_eq!(flags(&r.cpu), f, "{:x} {} {:x}", a, if sub { '-' } else { '+' }, b);
    }
}

#[test]
fn immediate_forms_of_add_sub_mov_and_cmp() {
    let r = run(&[movs(0, 200), 0x3000 | 100, 0x1C00 | 7 << 6, 0x1E40 | 1 << 3 | 1]);
    // MOVS r0,#200; ADDS r0,#100; ADDS r0,r0,#7; SUBS r1,r1... r1 = r1 - 1
    assert_eq!(r.cpu.r[0], 307);
    assert_eq!(r.cpu.r[1], 0xFFFF_FFFF);
    assert_eq!(flags(&r.cpu), (true, false, false, false));
    // MOVS sets N and Z and leaves C and V alone.
    let r = run_with(&[movs(3, 0)], |c, _| {
        c.c = true;
        c.v = true;
    });
    assert_eq!(flags(&r.cpu), (false, true, true, true));
    // CMP r0,#5 with r0 = 3
    let r = run_with(&[0x2805], |c, _| c.r[0] = 3);
    assert_eq!(flags(&r.cpu), (true, false, false, false));
    let r = run(&[movs(0, 0xFF), 0x3800 | 0xFF]);
    assert_eq!(flags(&r.cpu), (false, true, true, false));
}

#[test]
fn adc_and_sbc_use_the_carry() {
    let r = run_with(&[dp(5, 0, 1)], |c, _| {
        c.r[0] = 0xFFFF_FFFF;
        c.r[1] = 0;
        c.c = true;
    });
    assert_eq!(r.cpu.r[0], 0);
    assert_eq!(flags(&r.cpu), (false, true, true, false));
    // SBC with the carry clear subtracts one more.
    let r = run_with(&[dp(6, 0, 1)], |c, _| {
        c.r[0] = 10;
        c.r[1] = 3;
        c.c = false;
    });
    assert_eq!(r.cpu.r[0], 6);
    assert!(r.cpu.c);
    // A 64-bit add of 0x00000001_FFFFFFFF and 1
    let r = run_with(&[adds(0, 0, 2), dp(5, 1, 3)], |c, _| {
        c.r[0] = 0xFFFF_FFFF;
        c.r[1] = 1;
        c.r[2] = 1;
        c.r[3] = 0;
    });
    assert_eq!((r.cpu.r[1], r.cpu.r[0]), (2, 0));
}

#[test]
fn shifts_by_an_immediate() {
    // LSLS r1, r0, #0 is a MOVS that keeps the carry.
    let r = run_with(&[0x0001], |c, _| {
        c.r[0] = 0x8000_0001;
        c.c = true;
    });
    assert_eq!((r.cpu.r[1], r.cpu.c, r.cpu.n), (0x8000_0001, true, true));
    // LSLS #1 shifts bit 31 into the carry.
    let r = run_with(&[0x0041], |c, _| c.r[0] = 0x8000_0001);
    assert_eq!((r.cpu.r[1], r.cpu.c), (2, true));
    // LSRS #0 means a shift by 32.
    let r = run_with(&[0x0801], |c, _| c.r[0] = 0x8000_0000);
    assert_eq!((r.cpu.r[1], r.cpu.c, r.cpu.z), (0, true, true));
    // LSRS #4
    let r = run_with(&[0x0901], |c, _| c.r[0] = 0x0000_00F8);
    assert_eq!((r.cpu.r[1], r.cpu.c), (0xF, true));
    // ASRS #0 means a shift by 32, which fills with the sign.
    let r = run_with(&[0x1001], |c, _| c.r[0] = 0x8000_0000);
    assert_eq!((r.cpu.r[1], r.cpu.c, r.cpu.n), (0xFFFF_FFFF, true, true));
    // ASRS #1 of a negative number
    let r = run_with(&[0x1041], |c, _| c.r[0] = 0xFFFF_FFFC);
    assert_eq!((r.cpu.r[1], r.cpu.c), (0xFFFF_FFFE, false));
}

#[test]
fn shifts_by_a_register() {
    // (op, value, amount, result, carry), with the carry set beforehand
    let cases: &[(u16, u32, u32, u32, bool)] = &[
        (2, 0x8000_0001, 0, 0x8000_0001, true),
        (2, 0x8000_0001, 1, 2, true),
        (2, 0x0000_0001, 31, 0x8000_0000, false),
        (2, 0x0000_0001, 32, 0, true),
        (2, 0x0000_0001, 33, 0, false),
        (2, 0x0000_0001, 0x120, 0, true), // only the low byte counts, 0x20 is 32
        (3, 0x8000_0000, 31, 1, false),
        (3, 0x8000_0000, 32, 0, true),
        (3, 0x8000_0000, 200, 0, false),
        (4, 0x8000_0000, 31, 0xFFFF_FFFF, false),
        (4, 0x8000_0000, 255, 0xFFFF_FFFF, true),
        (4, 0x4000_0000, 40, 0, false),
        (7, 0x0000_0001, 1, 0x8000_0000, true),
        (7, 0x0000_0002, 33, 1, false),
        (7, 0x8000_0000, 32, 0x8000_0000, true),
        (7, 0x1234_5678, 0, 0x1234_5678, true),
    ];
    for &(op, value, amount, want, carry) in cases {
        let r = run_with(&[dp(op, 0, 1)], |c, _| {
            c.r[0] = value;
            c.r[1] = amount;
            c.c = true;
        });
        assert_eq!((r.cpu.r[0], r.cpu.c), (want, carry), "op {} {:x} by {}", op, value, amount);
        assert_eq!(r.cpu.z, want == 0);
    }
}

#[test]
fn logic_multiply_and_compare() {
    let set = |c: &mut Cpu, _: &mut [u8]| {
        c.r[0] = 0xF0F0_1234;
        c.r[1] = 0x0FF0_FF00;
        c.v = true;
    };
    let want: &[(u16, u32)] = &[
        (0, 0x00F0_1200),
        (1, 0xFF00_ED34),
        (12, 0xFFF0_FF34),
        (14, 0xF000_0034),
        (15, 0xF00F_00FF),
        (13, 0xF0F0_1234u32.wrapping_mul(0x0FF0_FF00)),
    ];
    for &(op, v) in want {
        let r = run_with(&[dp(op, 0, 1)], set);
        assert_eq!(r.cpu.r[0], v, "op {}", op);
        assert!(r.cpu.v, "op {} keeps V", op);
    }
    // TST sets flags without writing.
    let r = run_with(&[dp(8, 0, 1)], |c, _| {
        c.r[0] = 0xF0;
        c.r[1] = 0x0F;
    });
    assert_eq!((r.cpu.r[0], r.cpu.z), (0xF0, true));
    // NEG, which is RSBS rd, rm, #0
    let r = run_with(&[dp(9, 2, 0)], |c, _| c.r[0] = 5);
    assert_eq!((r.cpu.r[2], r.cpu.c, r.cpu.n), (0xFFFF_FFFB, false, true));
    let r = run_with(&[dp(9, 2, 0)], |c, _| c.r[0] = 0);
    assert_eq!((r.cpu.r[2], r.cpu.c, r.cpu.z), (0, true, true));
    let r = run_with(&[dp(9, 2, 0)], |c, _| c.r[0] = 0x8000_0000);
    assert_eq!((r.cpu.r[2], r.cpu.v), (0x8000_0000, true));
    // CMP and CMN with registers
    let r = run_with(&[dp(10, 0, 1)], |c, _| {
        c.r[0] = 1;
        c.r[1] = 2;
    });
    assert_eq!(flags(&r.cpu), (true, false, false, false));
    let r = run_with(&[dp(11, 0, 1)], |c, _| {
        c.r[0] = 1;
        c.r[1] = 0xFFFF_FFFF;
    });
    assert_eq!(flags(&r.cpu), (false, true, true, false));
}

#[test]
fn conditional_branches() {
    // For each condition, a flag setting that takes it and one that doesn't
    // (cond, N, Z, C, V, taken)
    let cases: &[(u16, [bool; 4], bool)] = &[
        (0, [false, true, false, false], true),
        (0, [false, false, false, false], false),
        (1, [false, false, false, false], true),
        (2, [false, false, true, false], true),
        (3, [false, false, true, false], false),
        (4, [true, false, false, false], true),
        (5, [true, false, false, false], false),
        (6, [false, false, false, true], true),
        (7, [false, false, false, true], false),
        (8, [false, false, true, false], true),
        (8, [false, true, true, false], false),
        (9, [false, true, true, false], true),
        (9, [false, false, true, false], false),
        (10, [true, false, false, true], true),
        (10, [true, false, false, false], false),
        (11, [true, false, false, false], true),
        (12, [false, false, false, false], true),
        (12, [false, true, false, false], false),
        (13, [false, true, false, false], true),
        (13, [true, false, false, true], false),
    ];
    for &(cond, [n, z, c, v], taken) in cases {
        // Bcond +2 skips the MOVS r0,#1.
        let r = run_with(&[0xD000 | cond << 8, movs(0, 1), movs(1, 1)], |cpu, _| {
            cpu.n = n;
            cpu.z = z;
            cpu.c = c;
            cpu.v = v;
        });
        assert_eq!(r.cpu.r[0] == 0, taken, "condition {}", cond);
        assert_eq!(r.cpu.r[1], 1);
    }
    // A backward branch: count r0 down from 3.
    let r = run(&[movs(0, 3), 0x3801, 0xD1FD]);
    assert_eq!(r.cpu.r[0], 0);
    // B forward over one instruction
    let r = run(&[0xE000, movs(0, 1), movs(1, 1)]);
    assert_eq!((r.cpu.r[0], r.cpu.r[1]), (0, 1));
}

#[test]
fn loads_and_stores_of_each_size() {
    let r = run_with(
        &[
            0x6008, // STR r0, [r1]
            0x7108, // STRB r0, [r1, #4]
            0x8108, // STRH r0, [r1, #8]
            0x680A, // LDR r2, [r1]
            0x790B, // LDRB r3, [r1, #4]
            0x890C, // LDRH r4, [r1, #8]
            0x5E4D, // LDRSH r5, [r1, r1]... uses r1 as offset, see below
        ],
        |c, _| {
            c.r[0] = 0x8899_AABB;
            c.r[1] = DATA;
        },
    );
    // The last load reads DATA + DATA, which is outside memory.
    assert_eq!(
        r.stop,
        Some(Stop::Fault(Fault { kind: Fault::MEMORY, address: DATA.wrapping_add(DATA) }))
    );
    assert_eq!(&r.data[0..4], &[0xBB, 0xAA, 0x99, 0x88]);
    assert_eq!(r.data[4], 0xBB);
    assert_eq!(&r.data[8..10], &[0xBB, 0xAA]);
    assert_eq!((r.cpu.r[2], r.cpu.r[3], r.cpu.r[4]), (0x8899_AABB, 0xBB, 0xAABB));
    // The program counter points at the instruction that faulted.
    assert_eq!(r.cpu.r[PC], CODE + 12);

    // Sign-extending loads with a register offset
    let r = run_with(&[0x5E8B, 0x568C, 0x5C8D, 0x5A8E], |c, d| {
        c.r[1] = DATA;
        c.r[2] = 4;
        d[4..8].copy_from_slice(&[0x80, 0xFF, 0x7F, 0x00]);
    });
    assert_eq!(r.stop, None);
    // LDRSH r3,[r1,r2]  LDRSB r4,[r1,r2]  LDRB r5,[r1,r2]  LDRH r6,[r1,r2]
    assert_eq!(r.cpu.r[3], 0xFFFF_FF80);
    assert_eq!(r.cpu.r[4], 0xFFFF_FF80);
    assert_eq!(r.cpu.r[5], 0x80);
    assert_eq!(r.cpu.r[6], 0xFF80);
    // STR, STRH and STRB with a register offset
    let r = run_with(&[0x508B, 0x528B, 0x548B], |c, _| {
        c.r[1] = DATA;
        c.r[2] = 16;
        c.r[3] = 0x1234_5678;
    });
    assert_eq!(&r.data[16..20], &[0x78, 0x56, 0x34, 0x12]);
}

#[test]
fn memory_is_checked() {
    let fault = |address| Some(Stop::Fault(Fault { kind: Fault::MEMORY, address }));
    // A read past the end of a region
    let r = run_with(&[0x6808], |c, _| c.r[1] = DATA + 256);
    assert_eq!(r.stop, fault(DATA + 256));
    // A word that starts inside and ends outside
    let r = run_with(&[0x6808], |c, _| c.r[1] = DATA + 252 + 4);
    assert_eq!(r.stop, fault(DATA + 256));
    // A store to read-only memory, and a store to the code
    let r = run_with(&[0x6008], |c, _| c.r[1] = RO);
    assert_eq!(r.stop, fault(RO));
    let r = run_with(&[0x6008], |c, _| c.r[1] = CODE);
    assert_eq!(r.stop, fault(CODE));
    // A read of read-only memory works.
    let r = run_with(&[0x6808], |c, _| c.r[1] = RO);
    assert_eq!((r.stop, r.cpu.r[0]), (None, 0xAAAA_AAAA));
    // Address 0
    let r = run_with(&[0x6808], |c, _| c.r[1] = 0);
    assert_eq!(r.stop, fault(0));
    // Accesses that aren't aligned
    let align = |address| Some(Stop::Fault(Fault { kind: Fault::ALIGNMENT, address }));
    let r = run_with(&[0x6808], |c, _| c.r[1] = DATA + 2);
    assert_eq!(r.stop, align(DATA + 2));
    let r = run_with(&[0x8808], |c, _| c.r[1] = DATA + 1);
    assert_eq!(r.stop, align(DATA + 1));
    // Running code outside the code region
    let r = run_with(&[0x4700], |c, _| c.r[0] = DATA | 1);
    assert_eq!(r.stop, fault(DATA));
    assert_eq!(r.cpu.r[PC], DATA);
}

#[test]
fn sp_relative_adr_and_stack_adjustments() {
    let r = run(&[
        0xB082, // SUB SP, #8
        0x9001, // STR r0, [SP, #4]
        0x9901, // LDR r1, [SP, #4]
        0xAA01, // ADD r2, SP, #4
        0xB002, // ADD SP, #8
        0xA301, // ADR r3, +4
    ]);
    assert_eq!(r.cpu.r[SP], STACK_TOP);
    assert_eq!(r.cpu.r[2], STACK_TOP - 4);
    // The ADR is at offset 10, so the PC reads 14, which aligns to 12, plus 4.
    assert_eq!(r.cpu.r[3], CODE + 16);
}

#[test]
fn push_pop_and_calls() {
    // BL to a function that pushes r4 and LR, sets r4, and pops into PC.
    let mut code = vec![movs(4, 9)];
    code.extend_from_slice(&bl(CODE + 2, CODE + 10));
    code.push(movs(5, 1)); // offset 6
    code.push(0xE002); // offset 8: B to the end, offset 16
    code.push(0xB510); // offset 10: PUSH {r4, LR}
    code.push(movs(4, 7));
    code.push(0xBD10); // POP {r4, PC}
    let r = run(&code);
    assert_eq!((r.cpu.r[4], r.cpu.r[5]), (9, 1));
    assert_eq!(r.cpu.r[SP], STACK_TOP);
    assert_eq!(r.cpu.r[LR], (CODE + 6) | 1);

    // A BL backward
    let mut code = vec![0xE001, movs(0, 5), 0x4770]; // B +2; func: MOVS r0,#5; BX LR
    code.extend_from_slice(&bl(CODE + 6, CODE + 2));
    let r = run(&code);
    assert_eq!(r.cpu.r[0], 5);

    // BLX r1 sets LR to the next instruction with the Thumb bit.
    let r = run_with(&[0x4788, movs(0, 1), 0xE001, movs(2, 2), 0x4770], |c, _| c.r[1] = (CODE + 6) | 1);
    assert_eq!((r.cpu.r[0], r.cpu.r[2]), (1, 2));

    // PUSH and POP of several registers keep their order.
    let r = run_with(&[0xB40F, 0xBCF0], |c, _| {
        c.r[0] = 10;
        c.r[1] = 11;
        c.r[2] = 12;
        c.r[3] = 13;
    });
    assert_eq!(&r.cpu.r[4..8], &[10, 11, 12, 13]);

    // POP into PC of an address without the Thumb bit faults.
    let r = run_with(&[0xB401, 0xBD00], |c, _| c.r[0] = CODE + 4);
    assert!(matches!(r.stop, Some(Stop::Fault(Fault { kind: Fault::INSTRUCTION, .. }))));
    assert_eq!(r.cpu.r[PC], CODE + 2);
    // So does BX to one.
    let r = run_with(&[0x4700], |c, _| c.r[0] = CODE + 2);
    assert!(matches!(r.stop, Some(Stop::Fault(Fault { kind: Fault::INSTRUCTION, .. }))));
}

#[test]
fn ldm_and_stm() {
    let r = run_with(&[0xC10E, 0xC870], |c, _| {
        // STM r1!, {r1, r2, r3}, then LDM r0!, {r4, r5, r6}
        c.r[0] = DATA;
        c.r[1] = DATA;
        c.r[2] = 22;
        c.r[3] = 33;
    });
    assert_eq!(r.cpu.r[1], DATA + 12);
    assert_eq!(&r.data[0..4], &DATA.to_le_bytes());
    assert_eq!(&r.cpu.r[4..7], &[DATA, 22, 33]);
    assert_eq!(r.cpu.r[0], DATA + 12);
    // LDM with its base in the list loads the base and doesn't write it back.
    let r = run_with(&[0xC803], |c, d| {
        c.r[0] = DATA;
        d[0..8].copy_from_slice(&[7, 0, 0, 0, 8, 0, 0, 0]);
    });
    assert_eq!((r.cpu.r[0], r.cpu.r[1]), (7, 8));
}

#[test]
fn high_registers() {
    // MOV r8, r0; ADD r8, r1; MOV r2, r8; CMP r8, r0 (high form)
    let r = run_with(&[mov(8, 0), 0x4488, mov(2, 8), 0x4580], |c, _| {
        c.r[0] = 5;
        c.r[1] = 6;
    });
    assert_eq!((r.cpu.r[8], r.cpu.r[2]), (11, 11));
    assert_eq!(flags(&r.cpu), (false, false, true, false));
    // ADD r0, PC reads the PC as the instruction's address plus 4.
    let r = run_with(&[0x4478], |c, _| c.r[0] = 0);
    assert_eq!(r.cpu.r[0], CODE + 4);
    // MOV PC, r0 branches, and bit 0 doesn't matter.
    let r = run_with(&[0x4687, movs(1, 1), movs(2, 2)], |c, _| c.r[0] = CODE + 4);
    assert_eq!((r.cpu.r[1], r.cpu.r[2]), (0, 2));
    // ADD to SP
    let r = run_with(&[0x4485], |c, _| c.r[0] = 0xFFFF_FFF8);
    assert_eq!(r.cpu.r[SP], STACK_TOP - 8);
}

#[test]
fn extend_and_reverse() {
    let set = |c: &mut Cpu, _: &mut [u8]| c.r[1] = 0x1234_8681;
    let cases: &[(u16, u32)] = &[
        (0xB208, 0xFFFF_8681), // SXTH
        (0xB248, 0xFFFF_FF81), // SXTB
        (0xB288, 0x0000_8681), // UXTH
        (0xB2C8, 0x0000_0081), // UXTB
        (0xBA08, 0x8186_3412), // REV
        (0xBA48, 0x3412_8186), // REV16
        (0xBAC8, 0xFFFF_8186), // REVSH
    ];
    for &(op, want) in cases {
        let r = run_with(&[op], set);
        assert_eq!(r.cpu.r[0], want, "{:04x}", op);
    }
}

#[test]
fn system_instructions() {
    // MSR APSR_nzcvq, r0, then MRS r1, APSR
    let r = run_with(&[0xF380, 0x8800, 0xF3EF, 0x8100], |c, _| c.r[0] = 0xA000_0000);
    assert_eq!(flags(&r.cpu), (true, false, true, false));
    assert_eq!(r.cpu.r[1], 0xA000_0000);
    // DMB, DSB, ISB, NOP and SEV do nothing here.
    let r = run(&[0xF3BF, 0x8F5F, 0xF3BF, 0x8F4F, 0xF3BF, 0x8F6F, 0xBF00, 0xBF40]);
    assert_eq!(r.cpu.r[PC], CODE + 16);
    // CPSID i and CPSIE i
    let r = run(&[0xB672]);
    assert!(r.cpu.primask);
    // MRS r2, MSP reads the stack pointer, and MRS r3, PRIMASK the mask.
    let r = run(&[0xB672, 0xF3EF, 0x8208, 0xF3EF, 0x8310]);
    assert_eq!((r.cpu.r[2], r.cpu.r[3]), (STACK_TOP, 1));
    // WFI stops the CPU after it runs, so the kernel gives up its slice.
    let r = run_with(&[0xBF30, movs(0, 1)], |_, _| {});
    assert_eq!(r.stop, Some(Stop::Idle));
}

#[test]
fn undefined_instructions_fault() {
    for code in [
        &[0xDE00u16][..], // UDF
        &[0xDF00],        // SVC
        &[0xBE00],        // BKPT
        &[0xB100],        // CBZ, which ARMv6-M lacks
        &[0xBF08],        // IT, which ARMv6-M lacks
        &[0xE800, 0x0000],
        &[0xF000, 0x0000],         // a 32-bit encoding other than BL
        &[0xF3EF, 0x8D00],         // MRS into SP
        &[0xC000],                 // STM with an empty list
        &[0xBC00],                 // POP with an empty list
        &[0x4500],                 // CMP of two low registers in the high form
    ] {
        let r = run_with(code, |_, _| {});
        assert_eq!(
            r.stop,
            Some(Stop::Fault(Fault { kind: Fault::INSTRUCTION, address: CODE })),
            "{:04x?}",
            code
        );
        assert_eq!(r.cpu.r[PC], CODE);
    }
}

#[test]
fn trampolines_stop_the_cpu() {
    let r = run_with(&[0x4700], |c, _| c.r[0] = 0xF000_0011);
    assert_eq!(r.stop, Some(Stop::Trampoline(0xF000_0010)));
    assert_eq!(r.cpu.r[PC], 0xF000_0010);
}

/// The cycles a sequence takes, from the timing table in thumb::timing
fn cycles(code: &[u16], setup: impl FnOnce(&mut Cpu, &mut [u8])) -> u64 {
    let r = run_with(code, setup);
    assert_eq!(r.stop, None);
    r.cpu.cycles
}

#[test]
fn instructions_cost_their_cycles() {
    let data = |c: &mut Cpu, _: &mut [u8]| {
        c.r[0] = DATA;
        c.r[1] = 4;
    };
    // Data processing takes 1 cycle each.
    assert_eq!(cycles(&[movs(0, 1), 0x3001, dp(13, 0, 0)], |_, _| {}), 3);
    // A load takes 2, and a load right after a load 1.
    assert_eq!(cycles(&[0x6802], data), 2);
    assert_eq!(cycles(&[0x6802, 0x6843], data), 3);
    // A load after a data processing instruction takes 2 again.
    assert_eq!(cycles(&[0x6802, movs(5, 0), 0x6843], data), 5);
    // A store with an immediate offset takes 1, and with a register offset 2.
    assert_eq!(cycles(&[0x6002], data), 1);
    assert_eq!(cycles(&[0x5042], data), 2);
    // LDM and STM take 1 plus 1 a register.
    assert_eq!(cycles(&[0xC00E], data), 4);
    // A taken branch takes 1 plus the refill of 2, and one not taken takes 1.
    assert_eq!(cycles(&[0xE000, movs(0, 1), movs(1, 1)], |_, _| {}), 3 + 1);
    assert_eq!(cycles(&[0xD000, movs(0, 1)], |c, _| c.z = false), 1 + 1);
    assert_eq!(cycles(&[0xD000, movs(0, 1), movs(1, 1)], |c, _| c.z = true), 3 + 1);
    // BL takes 1 plus the refill, and the BX LR back does too.
    let mut code = bl(CODE, CODE + 6).to_vec();
    code.push(0xE000); // offset 4: B to the end
    code.push(0x4770); // offset 6: BX LR
    assert_eq!(cycles(&code, |_, _| {}), 3 + 3 + 3);
    // A call that pushes and pops into PC
    let mut code = bl(CODE, CODE + 6).to_vec();
    code.push(0xE002); // offset 4: B to the end, offset 10
    code.push(0xB510); // offset 6: PUSH {r4, LR}
    code.push(movs(4, 7));
    code.push(0xBD10); // POP {r4, PC}
    assert_eq!(cycles(&code, |_, _| {}), 3 + 3 + 1 + (3 + 2) + 3);
}
