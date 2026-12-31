//! Instruction timings for the device's CPU, a Cortex-M33 as on the RP2350.
//!
//! ARM's Cortex-M33 Technical Reference Manual publishes no table of cycles per instruction.
//! These figures come from the Cortex-M4 Technical Reference Manual, r0p1 (ARM DDI 0439B),
//! section 3.3, "Instruction set summary", Table 3-1, and its load and store notes in section
//! 3.3.3. The M4 and the M33 both have a three-stage pipeline with the same integer timings for
//! the instructions kernels and built-ins use, so the M4 table stands in for the M33's. It is
//! an estimate of the M33, not a measurement.
//!
//! - Most instructions take 1 cycle.
//! - A load takes 2 cycles. A load or store right after a load takes 1 cycle less, because
//!   the M4 pipelines them.
//! - A store with an immediate offset takes 1 cycle, and with a register offset 2 cycles.
//! - LDM, STM, PUSH and POP take 1 cycle plus 1 for each register.
//! - LDRD and STRD take 3 cycles.
//! - MLA and MLS take 2 cycles, and SDIV and UDIV take 2 to 12, which this takes as 7.
//! - Anything that changes the program counter other than by moving to the next instruction
//!   adds P cycles for the pipeline refill. The TRM gives P as 1 to 3, and this takes 2.
//!
//! The model leaves out flash wait states, bus contention and the M33's dual issue of some
//! pairs of 16-bit instructions. A real RP2350's DWT cycle counter can check it.

/// The cycles a pipeline refill adds to a taken branch or any other write to the program
/// counter
pub const REFILL: u32 = 2;

/// What one instruction costs before any pipeline refill
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cost {
    pub cycles: u32,
    /// The instruction is a load, so a load or store after it is pipelined.
    pub load: bool,
}

/// Whether a halfword starts a 32-bit instruction
pub fn is_wide(hw1: u16) -> bool {
    hw1 >> 11 >= 0b11101
}

/// The cost of the instruction `hw1`, followed by `hw2` when it is 32 bits wide. `after_load`
/// says that the instruction before it was a load.
pub fn cost(hw1: u16, hw2: u16, after_load: bool) -> Cost {
    let (cycles, load, store) = if is_wide(hw1) {
        wide(hw1, hw2)
    } else {
        narrow(hw1)
    };
    let cycles = if after_load && (load || store) && cycles > 1 {
        cycles - 1
    } else {
        cycles
    };
    Cost { cycles, load }
}

/// The cycles of a 16-bit instruction, and whether it is a single load or a single store
fn narrow(op: u16) -> (u32, bool, bool) {
    let regs = |mask: u16| 1 + mask.count_ones();
    match op >> 11 {
        // LDR from a literal
        0b01001 => (2, true, false),
        // Loads and stores with a register offset
        0b01010 | 0b01011 => match (op >> 9) & 7 {
            0..=2 => (2, false, true),
            _ => (2, true, false),
        },
        // Loads and stores with an immediate offset, and relative to SP
        0b01100 | 0b01110 | 0b10000 | 0b10010 => (1, false, true),
        0b01101 | 0b01111 | 0b10001 | 0b10011 => (2, true, false),
        // STM and LDM
        0b11000 | 0b11001 => (regs(op & 0xFF), false, false),
        _ => match op >> 9 {
            // PUSH and POP, with LR or PC in bit 8
            0b1011010 | 0b1011110 => (regs(op & 0x1FF), false, false),
            _ => (1, false, false),
        },
    }
}

/// The cycles of a 32-bit instruction, and whether it is a single load or a single store
fn wide(hw1: u16, hw2: u16) -> (u32, bool, bool) {
    if hw1 & 0xFE00 == 0xF800 {
        // Loads and stores of one register
        if hw1 & 0x0010 != 0 {
            return (2, true, false);
        }
        let register_offset = hw1 & 0x0080 == 0 && hw2 & 0x0FC0 == 0;
        return (if register_offset { 2 } else { 1 }, false, true);
    }
    if hw1 & 0xFE40 == 0xE840 {
        // LDRD, STRD, the exclusive loads and stores, and TBB and TBH
        if hw1 & 0xFFF0 == 0xE8D0 && hw2 & 0xFFE0 == 0xF000 {
            return (3, false, false);
        }
        if hw1 & 0xFFE0 == 0xE840 {
            return (2, true, false);
        }
        return (3, false, false);
    }
    if hw1 & 0xFE40 == 0xE800 {
        // LDM and STM, which include the wide PUSH and POP
        return (1 + hw2.count_ones(), false, false);
    }
    match hw1 & 0xFFF0 {
        // MUL, MLA and MLS
        0xFB00 => {
            let mul = hw2 & 0xF000 == 0xF000 && hw2 & 0x00F0 == 0;
            (if mul { 1 } else { 2 }, false, false)
        }
        // SDIV and UDIV
        0xFB90 | 0xFBB0 => (7, false, false),
        _ => (1, false, false),
    }
}
