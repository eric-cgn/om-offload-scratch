//! An interpreter for ARMv6-M Thumb, the instruction set of the Cortex-M0 and M0+.
//!
//! It runs every 16-bit Thumb instruction that ARMv6-M has, and the 32-bit BL, DMB, DSB, ISB,
//! MRS and MSR. Every load, store and instruction fetch goes through [`Memory`], which checks
//! it against the regions the kernel was given, so a stray access stops the CPU with a fault.
//! An access that isn't aligned to its size faults too, as it does on a Cortex-M0+.
//!
//! Addresses from [`TRAMPOLINE_BASE`] up are trampolines. A branch to one stops the CPU before
//! it fetches anything there, so that the executor can run native code in its place.

use alloc::vec::Vec;

use crate::executor::{Fault, KernelHost};

/// The first trampoline address. Nothing is mapped from here up.
pub const TRAMPOLINE_BASE: u32 = 0xF000_0000;

/// Why the CPU stopped before an instruction finished
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// The CPU branched to a trampoline at this address. The program counter holds it.
    Trampoline(u32),
    /// The CPU ran WFI, WFE or YIELD, so it has nothing to do for now.
    Idle,
    /// The instruction faulted. The program counter holds its address.
    Fault(Fault),
}

/// A region of memory the kernel can reach
pub struct Region<'a> {
    pub base: u32,
    pub bytes: &'a mut [u8],
    pub writable: bool,
    pub executable: bool,
}

/// Device memory a kernel mapped. Each block it mapped has a window of [`WINDOW`] bytes from
/// `base`, in the order it mapped them.
pub struct Mapped<'b> {
    pub base: u32,
    pub handles: &'b mut Vec<u32>,
    pub host: &'b mut dyn KernelHost,
}

/// The size of the window each mapped block of device memory gets
pub const WINDOW: u32 = 1 << 20;

/// The memory a kernel can reach, as a list of regions and the device memory it mapped
pub struct Memory<'a, 'b> {
    pub regions: &'b mut [Region<'a>],
    pub mapped: Option<Mapped<'b>>,
}

fn memory_fault(address: u32) -> Stop {
    Stop::Fault(Fault {
        kind: Fault::MEMORY,
        address,
    })
}

impl Memory<'_, '_> {
    /// Finds the bytes of `len` bytes at `address`, if one region holds all of them.
    #[inline]
    fn find(&mut self, address: u32, len: u32, write: bool, exec: bool) -> Option<&mut [u8]> {
        for r in self.regions.iter_mut() {
            let off = address.wrapping_sub(r.base);
            if (off as usize) < r.bytes.len() {
                let end = off as usize + len as usize;
                if end > r.bytes.len() || (write && !r.writable) || (exec && !r.executable) {
                    return None;
                }
                return Some(&mut r.bytes[off as usize..end]);
            }
        }
        if exec {
            return None;
        }
        let m = self.mapped.as_mut()?;
        let off = address.checked_sub(m.base)?;
        let handle = *m.handles.get((off / WINDOW) as usize)?;
        let bytes = m.host.mem(handle)?;
        let start = (off % WINDOW) as usize;
        let end = start.checked_add(len as usize)?;
        bytes.get_mut(start..end)
    }

    /// The kernel host, while the CPU runs for a launch
    pub fn host(&mut self) -> Option<&mut dyn KernelHost> {
        self.mapped.as_mut().map(|m| &mut *m.host as &mut dyn KernelHost)
    }

    /// Reads `len` bytes, 1, 2 or 4, little-endian.
    #[inline]
    pub fn load(&mut self, address: u32, len: u32) -> Result<u32, Stop> {
        if address & (len - 1) != 0 {
            return Err(Stop::Fault(Fault {
                kind: Fault::ALIGNMENT,
                address,
            }));
        }
        let b = self.find(address, len, false, false).ok_or(memory_fault(address))?;
        Ok(match len {
            1 => u32::from(b[0]),
            2 => u32::from(u16::from_le_bytes([b[0], b[1]])),
            _ => u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        })
    }

    /// Writes the low `len` bytes of `value`, little-endian.
    #[inline]
    pub fn store(&mut self, address: u32, len: u32, value: u32) -> Result<(), Stop> {
        if address & (len - 1) != 0 {
            return Err(Stop::Fault(Fault {
                kind: Fault::ALIGNMENT,
                address,
            }));
        }
        let b = self.find(address, len, true, false).ok_or(memory_fault(address))?;
        b.copy_from_slice(&value.to_le_bytes()[..len as usize]);
        Ok(())
    }

    #[inline]
    fn fetch(&mut self, address: u32) -> Result<u16, Stop> {
        let b = self.find(address, 2, false, true).ok_or(memory_fault(address))?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    /// Reads bytes for native code. It gives None when any of them is outside the regions.
    pub fn read(&mut self, address: u32, out: &mut [u8]) -> Option<()> {
        if out.is_empty() {
            return Some(());
        }
        let b = self.find(address, out.len() as u32, false, false)?;
        out.copy_from_slice(b);
        Some(())
    }

    /// Writes bytes for native code. It gives None when any of them is outside the writable
    /// regions.
    pub fn write(&mut self, address: u32, data: &[u8]) -> Option<()> {
        if data.is_empty() {
            return Some(());
        }
        self.find(address, data.len() as u32, true, false)?
            .copy_from_slice(data);
        Some(())
    }

    /// Checks that `len` bytes at `address` can be written.
    pub fn writable(&mut self, address: u32, len: u32) -> bool {
        len == 0 || self.find(address, len, true, false).is_some()
    }
}

/// The registers of the CPU
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cpu {
    /// r0 to r15. r13 is the stack pointer, r14 the link register and r15 the address of the
    /// next instruction.
    pub r: [u32; 16],
    pub n: bool,
    pub z: bool,
    pub c: bool,
    pub v: bool,
    pub primask: bool,
    /// The clock cycles the instructions have taken, from the timing table in
    /// [`super::timing`]
    pub cycles: u64,
    /// The last instruction was a load.
    pub after_load: bool,
}

pub const SP: usize = 13;
pub const LR: usize = 14;
pub const PC: usize = 15;

#[inline]
fn add_with_carry(x: u32, y: u32, carry: bool) -> (u32, bool, bool) {
    let unsigned = u64::from(x) + u64::from(y) + u64::from(carry);
    let result = unsigned as u32;
    let signed = i64::from(x as i32) + i64::from(y as i32) + i64::from(carry);
    (result, unsigned >> 32 != 0, signed != i64::from(result as i32))
}

fn undefined(pc: u32) -> Stop {
    Stop::Fault(Fault {
        kind: Fault::INSTRUCTION,
        address: pc,
    })
}

impl Cpu {
    #[inline]
    fn nz(&mut self, v: u32) {
        self.n = v >> 31 != 0;
        self.z = v == 0;
    }

    #[inline]
    fn add_flags(&mut self, x: u32, y: u32, carry: bool) -> u32 {
        let (r, c, v) = add_with_carry(x, y, carry);
        self.nz(r);
        self.c = c;
        self.v = v;
        r
    }

    /// The APSR as MRS reads it
    pub fn apsr(&self) -> u32 {
        u32::from(self.n) << 31 | u32::from(self.z) << 30 | u32::from(self.c) << 29 | u32::from(self.v) << 28
    }

    /// Branches to an address as BX does. Bit 0 must be set, since ARMv6-M has no ARM state.
    #[inline]
    fn bx(&mut self, target: u32, pc: u32) -> Result<(), Stop> {
        if target & 1 == 0 {
            return Err(undefined(pc));
        }
        self.r[PC] = target & !1;
        Ok(())
    }

    /// Runs one instruction. When it stops, the program counter holds the address of the
    /// instruction that stopped it, or of the trampoline it reached.
    pub fn step(&mut self, mem: &mut Memory) -> Result<(), Stop> {
        let pc = self.r[PC];
        if pc >= TRAMPOLINE_BASE {
            return Err(Stop::Trampoline(pc));
        }
        let op = u32::from(mem.fetch(pc)?);
        self.r[PC] = pc.wrapping_add(2);
        let result = self.execute(op, pc, mem);
        match result {
            Err(Stop::Fault(_)) => self.r[PC] = pc,
            _ => {
                let wide = super::timing::is_wide(op as u16);
                let op2 = if wide {
                    mem.fetch(pc.wrapping_add(2)).unwrap_or(0)
                } else {
                    0
                };
                let cost = super::timing::cost(op as u16, op2, self.after_load);
                let next = pc.wrapping_add(if wide { 4 } else { 2 });
                let refill = if self.r[PC] != next { super::timing::REFILL } else { 0 };
                self.cycles += u64::from(cost.cycles + refill);
                self.after_load = cost.load;
                if let Err(Stop::Idle) = result {
                    self.r[PC] = next;
                }
            }
        }
        result
    }

    /// The value an instruction at `pc` reads for the program counter
    #[inline]
    fn read(&self, reg: usize, pc: u32) -> u32 {
        if reg == PC {
            pc.wrapping_add(4)
        } else {
            self.r[reg]
        }
    }

    fn execute(&mut self, op: u32, pc: u32, mem: &mut Memory) -> Result<(), Stop> {
        let lo = |shift: u32| ((op >> shift) & 7) as usize;
        let pcv = pc.wrapping_add(4);
        match op >> 11 {
            // LSLS, LSRS and ASRS by an immediate
            0b00000 => {
                let (rd, m, imm) = (lo(0), self.r[lo(3)], (op >> 6) & 31);
                let v = if imm == 0 {
                    m
                } else {
                    self.c = (m >> (32 - imm)) & 1 != 0;
                    m << imm
                };
                self.r[rd] = v;
                self.nz(v);
            }
            0b00001 => {
                let (rd, m, imm) = (lo(0), self.r[lo(3)], (op >> 6) & 31);
                let v = if imm == 0 {
                    self.c = m >> 31 != 0;
                    0
                } else {
                    self.c = (m >> (imm - 1)) & 1 != 0;
                    m >> imm
                };
                self.r[rd] = v;
                self.nz(v);
            }
            0b00010 => {
                let (rd, m, imm) = (lo(0), self.r[lo(3)], (op >> 6) & 31);
                let v = if imm == 0 {
                    self.c = m >> 31 != 0;
                    ((m as i32) >> 31) as u32
                } else {
                    self.c = (m >> (imm - 1)) & 1 != 0;
                    ((m as i32) >> imm) as u32
                };
                self.r[rd] = v;
                self.nz(v);
            }
            // ADDS and SUBS with a register or a 3-bit immediate
            0b00011 => {
                let (rd, n) = (lo(0), self.r[lo(3)]);
                let y = if op & (1 << 10) != 0 {
                    (op >> 6) & 7
                } else {
                    self.r[lo(6)]
                };
                self.r[rd] = if op & (1 << 9) != 0 {
                    self.add_flags(n, !y, true)
                } else {
                    self.add_flags(n, y, false)
                };
            }
            // MOVS, CMP, ADDS and SUBS with an 8-bit immediate
            0b00100 => {
                let (rd, imm) = (lo(8), op & 0xFF);
                self.r[rd] = imm;
                self.nz(imm);
            }
            0b00101 => {
                let (n, imm) = (self.r[lo(8)], op & 0xFF);
                self.add_flags(n, !imm, true);
            }
            0b00110 => {
                let (rd, imm) = (lo(8), op & 0xFF);
                self.r[rd] = self.add_flags(self.r[rd], imm, false);
            }
            0b00111 => {
                let (rd, imm) = (lo(8), op & 0xFF);
                self.r[rd] = self.add_flags(self.r[rd], !imm, true);
            }
            0b01000 => {
                if op & (1 << 10) == 0 {
                    self.data_processing(op);
                } else {
                    return self.special(op, pc);
                }
            }
            // LDR from a literal
            0b01001 => {
                let address = (pcv & !3).wrapping_add((op & 0xFF) * 4);
                self.r[lo(8)] = mem.load(address, 4)?;
            }
            // Loads and stores with a register offset
            0b01010 | 0b01011 => {
                let (rt, address) = (lo(0), self.r[lo(3)].wrapping_add(self.r[lo(6)]));
                match (op >> 9) & 7 {
                    0 => mem.store(address, 4, self.r[rt])?,
                    1 => mem.store(address, 2, self.r[rt])?,
                    2 => mem.store(address, 1, self.r[rt])?,
                    3 => self.r[rt] = mem.load(address, 1)? as u8 as i8 as i32 as u32,
                    4 => self.r[rt] = mem.load(address, 4)?,
                    5 => self.r[rt] = mem.load(address, 2)?,
                    6 => self.r[rt] = mem.load(address, 1)?,
                    _ => self.r[rt] = mem.load(address, 2)? as u16 as i16 as i32 as u32,
                }
            }
            // Loads and stores with an immediate offset
            0b01100..=0b10001 => {
                let (rt, n, imm) = (lo(0), self.r[lo(3)], (op >> 6) & 31);
                let (len, load) = match op >> 11 {
                    0b01100 => (4, false),
                    0b01101 => (4, true),
                    0b01110 => (1, false),
                    0b01111 => (1, true),
                    0b10000 => (2, false),
                    _ => (2, true),
                };
                let address = n.wrapping_add(imm * len);
                if load {
                    self.r[rt] = mem.load(address, len)?;
                } else {
                    mem.store(address, len, self.r[rt])?;
                }
            }
            // STR and LDR relative to SP
            0b10010 => mem.store(self.r[SP].wrapping_add((op & 0xFF) * 4), 4, self.r[lo(8)])?,
            0b10011 => self.r[lo(8)] = mem.load(self.r[SP].wrapping_add((op & 0xFF) * 4), 4)?,
            // ADR, and ADD to SP
            0b10100 => self.r[lo(8)] = (pcv & !3).wrapping_add((op & 0xFF) * 4),
            0b10101 => self.r[lo(8)] = self.r[SP].wrapping_add((op & 0xFF) * 4),
            0b10110 | 0b10111 => return self.misc(op, pc, mem),
            // STM and LDM
            0b11000 => {
                let rn = lo(8);
                let list = op & 0xFF;
                if list == 0 {
                    return Err(undefined(pc));
                }
                let mut address = self.r[rn];
                for i in 0..8 {
                    if list & (1 << i) != 0 {
                        mem.store(address, 4, self.r[i])?;
                        address = address.wrapping_add(4);
                    }
                }
                self.r[rn] = address;
            }
            0b11001 => {
                let rn = lo(8);
                let list = op & 0xFF;
                if list == 0 {
                    return Err(undefined(pc));
                }
                let mut address = self.r[rn];
                let mut values = [0u32; 8];
                for (i, v) in values.iter_mut().enumerate() {
                    if list & (1 << i) != 0 {
                        *v = mem.load(address, 4)?;
                        address = address.wrapping_add(4);
                    }
                }
                for (i, v) in values.iter().enumerate() {
                    if list & (1 << i) != 0 {
                        self.r[i] = *v;
                    }
                }
                if list & (1 << rn) == 0 {
                    self.r[rn] = address;
                }
            }
            // B with a condition, UDF and SVC
            0b11010 | 0b11011 => {
                let cond = (op >> 8) & 15;
                if cond >= 14 {
                    // UDF and SVC. Kernels reach the device through the environment, not
                    // through SVC, so both fault.
                    return Err(undefined(pc));
                }
                if self.condition(cond) {
                    let offset = ((op & 0xFF) as u8 as i8 as i32) << 1;
                    self.r[PC] = pcv.wrapping_add(offset as u32);
                }
            }
            // B
            0b11100 => {
                let offset = (((op & 0x7FF) << 21) as i32) >> 20;
                self.r[PC] = pcv.wrapping_add(offset as u32);
            }
            0b11110 | 0b11111 | 0b11101 => {
                let op2 = u32::from(mem.fetch(pc.wrapping_add(2))?);
                self.r[PC] = pc.wrapping_add(4);
                return self.wide(op, op2, pc);
            }
            _ => return Err(undefined(pc)),
        }
        Ok(())
    }

    fn condition(&self, cond: u32) -> bool {
        let r = match cond >> 1 {
            0 => self.z,
            1 => self.c,
            2 => self.n,
            3 => self.v,
            4 => self.c && !self.z,
            5 => self.n == self.v,
            6 => !self.z && self.n == self.v,
            _ => true,
        };
        if cond & 1 != 0 && cond != 15 {
            !r
        } else {
            r
        }
    }

    fn data_processing(&mut self, op: u32) {
        let (rd, rm) = ((op & 7) as usize, ((op >> 3) & 7) as usize);
        let (d, m) = (self.r[rd], self.r[rm]);
        let v = match (op >> 6) & 15 {
            0 => d & m,
            1 => d ^ m,
            2 => {
                let n = m & 0xFF;
                match n {
                    0 => d,
                    1..=31 => {
                        self.c = (d >> (32 - n)) & 1 != 0;
                        d << n
                    }
                    32 => {
                        self.c = d & 1 != 0;
                        0
                    }
                    _ => {
                        self.c = false;
                        0
                    }
                }
            }
            3 => {
                let n = m & 0xFF;
                match n {
                    0 => d,
                    1..=31 => {
                        self.c = (d >> (n - 1)) & 1 != 0;
                        d >> n
                    }
                    32 => {
                        self.c = d >> 31 != 0;
                        0
                    }
                    _ => {
                        self.c = false;
                        0
                    }
                }
            }
            4 => {
                let n = m & 0xFF;
                match n {
                    0 => d,
                    1..=31 => {
                        self.c = (d >> (n - 1)) & 1 != 0;
                        ((d as i32) >> n) as u32
                    }
                    _ => {
                        self.c = d >> 31 != 0;
                        ((d as i32) >> 31) as u32
                    }
                }
            }
            5 => {
                self.r[rd] = self.add_flags(d, m, self.c);
                return;
            }
            6 => {
                self.r[rd] = self.add_flags(d, !m, self.c);
                return;
            }
            7 => {
                let n = m & 0xFF;
                if n == 0 {
                    d
                } else {
                    let v = d.rotate_right(n & 31);
                    self.c = v >> 31 != 0;
                    v
                }
            }
            8 => {
                self.nz(d & m);
                return;
            }
            9 => {
                self.r[rd] = self.add_flags(!m, 0, true);
                return;
            }
            10 => {
                self.add_flags(d, !m, true);
                return;
            }
            11 => {
                self.add_flags(d, m, false);
                return;
            }
            12 => d | m,
            13 => d.wrapping_mul(m),
            14 => d & !m,
            _ => !m,
        };
        self.r[rd] = v;
        self.nz(v);
    }

    /// ADD, CMP and MOV with high registers, BX and BLX
    fn special(&mut self, op: u32, pc: u32) -> Result<(), Stop> {
        let rm = ((op >> 3) & 15) as usize;
        let rd = ((op & 7) | ((op >> 4) & 8)) as usize;
        match (op >> 8) & 3 {
            0 => {
                let v = self.read(rd, pc).wrapping_add(self.read(rm, pc));
                if rd == PC {
                    self.r[PC] = v & !1;
                } else {
                    self.r[rd] = v;
                }
            }
            1 => {
                if rd < 8 && rm < 8 || rd == PC || rm == PC {
                    return Err(undefined(pc));
                }
                let (d, m) = (self.r[rd], self.r[rm]);
                self.add_flags(d, !m, true);
            }
            2 => {
                let v = self.read(rm, pc);
                if rd == PC {
                    self.r[PC] = v & !1;
                } else {
                    self.r[rd] = v;
                }
            }
            _ => {
                if op & 7 != 0 || (op & 0x80 != 0 && rm == PC) {
                    return Err(undefined(pc));
                }
                let target = self.read(rm, pc);
                if op & 0x80 != 0 {
                    self.r[LR] = pc.wrapping_add(2) | 1;
                }
                return self.bx(target, pc);
            }
        }
        Ok(())
    }

    /// The miscellaneous 16-bit instructions
    fn misc(&mut self, op: u32, pc: u32, mem: &mut Memory) -> Result<(), Stop> {
        let (rd, rm) = ((op & 7) as usize, ((op >> 3) & 7) as usize);
        match (op >> 8) & 15 {
            0b0000 => {
                let imm = (op & 0x7F) * 4;
                self.r[SP] = if op & 0x80 == 0 {
                    self.r[SP].wrapping_add(imm)
                } else {
                    self.r[SP].wrapping_sub(imm)
                };
            }
            0b0010 => {
                let m = self.r[rm];
                self.r[rd] = match (op >> 6) & 3 {
                    0 => m as u16 as i16 as i32 as u32,
                    1 => m as u8 as i8 as i32 as u32,
                    2 => m & 0xFFFF,
                    _ => m & 0xFF,
                };
            }
            0b0100 | 0b0101 => {
                // PUSH
                let list = (op & 0xFF) | ((op & 0x100) << 6);
                if list == 0 {
                    return Err(undefined(pc));
                }
                let mut address = self.r[SP].wrapping_sub(4 * list.count_ones());
                let start = address;
                for i in 0..15 {
                    if list & (1 << i) != 0 {
                        mem.store(address, 4, self.r[i])?;
                        address = address.wrapping_add(4);
                    }
                }
                self.r[SP] = start;
            }
            0b1100 | 0b1101 => {
                // POP
                let list = (op & 0xFF) | ((op & 0x100) << 7);
                if list == 0 {
                    return Err(undefined(pc));
                }
                let mut address = self.r[SP];
                let mut values = [0u32; 16];
                for (i, v) in values.iter_mut().enumerate() {
                    if list & (1 << i) != 0 {
                        *v = mem.load(address, 4)?;
                        address = address.wrapping_add(4);
                    }
                }
                if list & (1 << PC) != 0 && values[PC] & 1 == 0 {
                    return Err(undefined(pc));
                }
                for (i, v) in values.iter().enumerate().take(8) {
                    if list & (1 << i) != 0 {
                        self.r[i] = *v;
                    }
                }
                self.r[SP] = address;
                if list & (1 << PC) != 0 {
                    self.r[PC] = values[PC] & !1;
                }
            }
            0b0110 => {
                // CPSIE i and CPSID i
                if op & 0xFFEF != 0xB662 {
                    return Err(undefined(pc));
                }
                self.primask = op & 0x10 != 0;
            }
            0b1010 => {
                let m = self.r[rm];
                self.r[rd] = match (op >> 6) & 3 {
                    0 => m.swap_bytes(),
                    1 => ((m & 0x00FF_00FF) << 8) | ((m >> 8) & 0x00FF_00FF),
                    3 => (m as u16).swap_bytes() as i16 as i32 as u32,
                    _ => return Err(undefined(pc)),
                };
            }
            0b1110 => {
                // BKPT
                return Err(undefined(pc));
            }
            0b1111 => {
                if op & 0xF != 0 {
                    return Err(undefined(pc));
                }
                match (op >> 4) & 15 {
                    0 | 4 => {}                    // NOP and SEV
                    1..=3 => return Err(Stop::Idle), // YIELD, WFE and WFI
                    _ => return Err(undefined(pc)),
                }
            }
            _ => return Err(undefined(pc)),
        }
        Ok(())
    }

    /// The 32-bit instructions: BL, MSR, MRS, DMB, DSB and ISB
    fn wide(&mut self, op: u32, op2: u32, pc: u32) -> Result<(), Stop> {
        if op >> 11 == 0b11110 && op2 & 0xD000 == 0xD000 {
            let s = (op >> 10) & 1;
            let i1 = !((op2 >> 13) & 1 ^ s) & 1;
            let i2 = !((op2 >> 11) & 1 ^ s) & 1;
            let imm = (s << 24) | (i1 << 23) | (i2 << 22) | ((op & 0x3FF) << 12) | ((op2 & 0x7FF) << 1);
            let offset = ((imm << 7) as i32) >> 7;
            let next = pc.wrapping_add(4);
            self.r[LR] = next | 1;
            self.r[PC] = next.wrapping_add(offset as u32);
            return Ok(());
        }
        if op & 0xFFF0 == 0xF380 && op2 & 0xFF00 == 0x8800 {
            // MSR
            let v = self.r[(op & 15) as usize];
            match op2 & 0xFF {
                0..=3 => {
                    self.n = v >> 31 != 0;
                    self.z = (v >> 30) & 1 != 0;
                    self.c = (v >> 29) & 1 != 0;
                    self.v = (v >> 28) & 1 != 0;
                }
                5..=7 => {}
                8 | 9 => self.r[SP] = v & !3,
                16 => self.primask = v & 1 != 0,
                20 => {}
                _ => return Err(undefined(pc)),
            }
            return Ok(());
        }
        if op == 0xF3EF && op2 & 0xF000 == 0x8000 {
            // MRS
            let rd = ((op2 >> 8) & 15) as usize;
            if rd >= SP {
                return Err(undefined(pc));
            }
            self.r[rd] = match op2 & 0xFF {
                0..=3 => self.apsr(),
                5..=7 => 0,
                8 | 9 => self.r[SP],
                16 => u32::from(self.primask),
                20 => 0,
                _ => return Err(undefined(pc)),
            };
            return Ok(());
        }
        if op == 0xF3BF && matches!(op2 & 0xFFF0, 0x8F40 | 0x8F50 | 0x8F60) {
            // DSB, DMB and ISB. Nothing runs beside the kernel, so they have nothing to wait for.
            return Ok(());
        }
        Err(undefined(pc))
    }
}
