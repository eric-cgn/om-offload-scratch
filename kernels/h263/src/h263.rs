//! An H.263 video decoder for the baseline format: I and P pictures of 128 by 96, 176 by 144 or
//! 352 by 288, with none of the optional modes.
//!
//! The caller gives it one picture at a time. The decoder keeps two frames: the last picture and
//! the one before it, which the next picture is drawn over. Everything it keeps between calls is
//! in one block of memory that the caller gives it.

use crate::codec::{code, copy, lookup, transform, Bits, Frame, Res, ZIGZAG};
pub use crate::codec::Error;

/// The kinds of macroblock, times 4. The low two bits say which chroma blocks have coefficients.
const INTER: i16 = 0;
const INTER_QUANT: i16 = 4;
const INTRA: i16 = 12;
const INTRA_QUANT: i16 = 16;
const STUFFING: i16 = 20;

static KIND_I: [i16; 512] = lookup(
    &[
        (0b1, 1, INTRA), (0b001, 3, INTRA + 1), (0b010, 3, INTRA + 2), (0b011, 3, INTRA + 3), (0b0001, 4, INTRA_QUANT),
        (0b000001, 6, INTRA_QUANT + 1), (0b000010, 6, INTRA_QUANT + 2), (0b000011, 6, INTRA_QUANT + 3),
        (0b000000001, 9, STUFFING),
    ],
    9,
);
/// The kind with four vectors is left out. It needs an optional mode.
static KIND_P: [i16; 512] = lookup(
    &[
        (0b1, 1, INTER), (0b0011, 4, INTER + 1), (0b0010, 4, INTER + 2), (0b000101, 6, INTER + 3), (0b011, 3, INTER_QUANT),
        (0b0000111, 7, INTER_QUANT + 1), (0b0000110, 7, INTER_QUANT + 2), (0b000000101, 9, INTER_QUANT + 3),
        (0b00011, 5, INTRA), (0b00000100, 8, INTRA + 1), (0b00000011, 8, INTRA + 2), (0b0000011, 7, INTRA + 3),
        (0b000100, 6, INTRA_QUANT), (0b000000100, 9, INTRA_QUANT + 1), (0b000000011, 9, INTRA_QUANT + 2),
        (0b000000010, 9, INTRA_QUANT + 3), (0b000000001, 9, STUFFING),
    ],
    9,
);
/// The luma blocks with coefficients in an intra macroblock. The others use the opposite bits.
static LUMA: [i16; 64] = lookup(
    &[
        (0b0011, 4, 0), (0b00101, 5, 1), (0b00100, 5, 2), (0b1001, 4, 3), (0b00011, 5, 4), (0b0111, 4, 5), (0b000010, 6, 6),
        (0b1011, 4, 7), (0b00010, 5, 8), (0b000011, 6, 9), (0b0101, 4, 10), (0b1010, 4, 11), (0b0100, 4, 12),
        (0b1000, 4, 13), (0b0110, 4, 14), (0b11, 2, 15),
    ],
    6,
);
/// Motion codes without their sign bit
static MOTION: [i16; 4096] = lookup(
    &[
        (1, 1, 0), (1, 2, 1), (1, 3, 2), (1, 4, 3), (3, 6, 4), (5, 7, 5), (4, 7, 6), (3, 7, 7), (11, 9, 8), (10, 9, 9),
        (9, 9, 10), (17, 10, 11), (16, 10, 12), (15, 10, 13), (14, 10, 14), (13, 10, 15), (12, 10, 16), (11, 10, 17),
        (10, 10, 18), (9, 10, 19), (8, 10, 20), (7, 10, 21), (6, 10, 22), (5, 10, 23), (4, 10, 24), (7, 11, 25),
        (6, 11, 26), (5, 11, 27), (4, 11, 28), (3, 11, 29), (2, 11, 30), (3, 12, 31), (2, 12, 32),
    ],
    12,
);

/// The coefficient codes without their sign bit, as (bits, length). They are in the order of the
/// runs in `RUNS`, and of the level within a run.
const CODES: [(u16, u8); 102] = [
    (0x02, 2), (0x0F, 4), (0x15, 6), (0x17, 7), (0x1F, 8), (0x25, 9), (0x24, 9), (0x21, 10), (0x20, 10), (0x07, 11),
    (0x06, 11), (0x20, 11), (0x06, 3), (0x14, 6), (0x1E, 8), (0x0F, 10), (0x21, 11), (0x50, 12), (0x0E, 4), (0x1D, 8),
    (0x0E, 10), (0x51, 12), (0x0D, 5), (0x23, 9), (0x0D, 10), (0x0C, 5), (0x22, 9), (0x52, 12), (0x0B, 5), (0x0C, 10),
    (0x53, 12), (0x13, 6), (0x0B, 10), (0x54, 12), (0x12, 6), (0x0A, 10), (0x11, 6), (0x09, 10), (0x10, 6), (0x08, 10),
    (0x16, 7), (0x55, 12), (0x15, 7), (0x14, 7), (0x1C, 8), (0x1B, 8), (0x21, 9), (0x20, 9), (0x1F, 9), (0x1E, 9),
    (0x1D, 9), (0x1C, 9), (0x1B, 9), (0x1A, 9), (0x22, 11), (0x23, 11), (0x56, 12), (0x57, 12), (0x07, 4), (0x19, 9),
    (0x05, 11), (0x0F, 6), (0x04, 11), (0x0E, 6), (0x0D, 6), (0x0C, 6), (0x13, 7), (0x12, 7), (0x11, 7), (0x10, 7),
    (0x1A, 8), (0x19, 8), (0x18, 8), (0x17, 8), (0x16, 8), (0x15, 8), (0x14, 8), (0x13, 8), (0x18, 9), (0x17, 9),
    (0x16, 9), (0x15, 9), (0x14, 9), (0x13, 9), (0x12, 9), (0x11, 9), (0x07, 10), (0x06, 10), (0x05, 10), (0x04, 10),
    (0x24, 11), (0x25, 11), (0x26, 11), (0x27, 11), (0x58, 12), (0x59, 12), (0x5A, 12), (0x5B, 12), (0x5C, 12),
    (0x5D, 12), (0x5E, 12), (0x5F, 12),
];
/// How many levels each run has codes for. The last 41 are for a block's last coefficient.
const RUNS: [u8; 68] = {
    let mut t = [1; 68];
    let some = [12, 6, 4, 3, 3, 3, 3, 2, 2, 2, 2];
    let mut i = 0;
    while i < some.len() {
        t[i] = some[i];
        i += 1;
    }
    t[27] = 3;
    t[28] = 2;
    t
};
const LAST: u32 = 1 << 15;
const ESCAPE: u32 = 63;
/// Entries hold the level in the low byte, the run and `LAST` in the next, and the length above.
/// The table takes the next `bits` bits, and leaves out longer codes and codes past its end.
const fn coefficients<const SIZE: usize>(bits: u8) -> [u32; SIZE] {
    let mut t = [0u32; SIZE];
    let (mut n, mut run) = (0, 0);
    while run < RUNS.len() {
        let mut level = 1;
        while level <= RUNS[run] as u32 {
            let (code, len) = CODES[n];
            let r = if run < 27 { run as u32 } else { run as u32 - 27 };
            let last = if run < 27 { 0 } else { LAST };
            t = put(t, bits, code, len, last | r << 8 | level);
            n += 1;
            level += 1;
        }
        run += 1;
    }
    assert!(n == CODES.len());
    put(t, bits, 0b0000011, 7, ESCAPE << 8)
}
const fn put<const SIZE: usize>(mut t: [u32; SIZE], bits: u8, code: u16, len: u8, value: u32) -> [u32; SIZE] {
    if len <= bits {
        let mut i = (code as usize) << (bits - len);
        let end = i + (1 << (bits - len));
        while i < end && end <= SIZE {
            assert!(t[i] == 0, "two codes overlap");
            t[i] = (len as u32) << 16 | value;
            i += 1;
        }
    }
    t
}
/// For the next 9 bits, and for the next 12 when they are below 0x88
static SHORT: [u32; 512] = coefficients(9);
static LONG: [u32; 0x88] = coefficients(12);

/// What one row of macroblocks hands to the next
struct Above {
    quant: i32,
    /// The vectors of the row above, with a zero past its right end
    vectors: [(i32, i32); 352 / 16 + 1],
}

pub struct Decoder<'a> {
    pub width: usize,
    pub height: usize,
    frames: [Frame<'a>; 2],
    head: &'a mut [u8],
    /// The frame with the last picture
    newer: usize,
    ready: bool,
    block: [i32; 64],
}

/// The bytes before the frames: four numbers
const HEAD: usize = 16;

impl<'a> Decoder<'a> {
    /// The memory for pictures of this size, or None when the format doesn't have the size
    pub fn size(width: usize, height: usize) -> Option<usize> {
        matches!((width, height), (128, 96) | (176, 144) | (352, 288)).then_some(HEAD + width * height * 3)
    }

    /// Prepares memory for a new stream.
    pub fn create(memory: &mut [u8], width: usize, height: usize) {
        memory.fill(0);
        memory[..4].copy_from_slice(&(width as u32).to_le_bytes());
        memory[4..8].copy_from_slice(&(height as u32).to_le_bytes());
    }

    /// Opens memory that `create` prepared. `close` keeps what a call changed.
    pub fn open(memory: &'a mut [u8]) -> Res<Self> {
        let (head, mut rest) = memory.split_at_mut_checked(HEAD).ok_or(Error::Bad)?;
        let n: [usize; 4] = core::array::from_fn(|i| u32::from_le_bytes([head[i * 4], head[i * 4 + 1], head[i * 4 + 2], head[i * 4 + 3]]) as usize);
        if Self::size(n[0], n[1]) != Some(HEAD + rest.len()) || n[2] > 1 || n[3] > 1 {
            return Err(Error::Bad);
        }
        let mut plane = |n: usize| {
            let (a, b) = core::mem::take(&mut rest).split_at_mut(n);
            rest = b;
            a
        };
        let size = n[0] * n[1] / 4;
        let frames = core::array::from_fn(|_| Frame { planes: [plane(size * 4), plane(size), plane(size)] });
        Ok(Decoder { width: n[0], height: n[1], frames, head, newer: n[2], ready: n[3] == 1, block: [0; 64] })
    }

    pub fn close(self) {
        self.head[8..12].copy_from_slice(&(self.newer as u32).to_le_bytes());
        self.head[12..16].copy_from_slice(&u32::from(self.ready).to_le_bytes());
    }

    /// The last picture's luma and two chroma planes, once there is a picture
    pub fn planes(&self) -> Option<[&[u8]; 3]> {
        let p = &self.frames[self.newer].planes;
        self.ready.then_some([&*p[0], &*p[1], &*p[2]])
    }

    /// Turns the last picture into the Mac's 256 system colors, if there is one.
    pub fn to_colors(&self, out: &mut [u8]) {
        if self.ready {
            self.frames[self.newer].to_colors(self.width, self.height, out);
        }
    }

    /// Decodes one picture.
    pub fn picture(&mut self, data: &[u8]) -> Res<()> {
        let mut b = Bits::new(data, 0);
        // The start code and the time, then two fixed bits and three that don't affect decoding
        if b.get(16) != 0 || b.get(6) != 0b100000 {
            return Err(Error::Bad);
        }
        b.skip(8);
        if b.get(2) != 0b10 {
            return Err(Error::Bad);
        }
        b.skip(3);
        let size = match b.get(3) {
            1 => (128, 96),
            2 => (176, 144),
            3 => (352, 288),
            _ => return Err(Error::Bad),
        };
        let inter = b.get(1) == 1;
        // The four optional modes
        if size != (self.width, self.height) || b.get(4) != 0 {
            return Err(Error::Bad);
        }
        let quant = b.get(5) as i32;
        if b.get(1) == 1 || quant == 0 {
            return Err(Error::Bad);
        }
        while b.get(1) == 1 {
            b.skip(8);
            if b.past_end() {
                return Err(Error::Bad);
            }
        }
        if inter && !self.ready {
            return Err(Error::Missing);
        }
        self.newer ^= 1;
        self.ready = true;
        let mut above = Above { quant, vectors: [(0, 0); 352 / 16 + 1] };
        for row in 0..self.height / 16 {
            self.row(&mut b, row, inter, &mut above)?;
        }
        Ok(())
    }

    fn row(&mut self, b: &mut Bits, row: usize, inter: bool, n: &mut Above) -> Res<()> {
        // No macroblock begins with 16 zero bits, so these belong to a group's header.
        let header = row > 0 && b.peek(16) == 0;
        if header {
            while b.get(1) == 0 {
                if b.past_end() {
                    return Err(Error::Bad);
                }
            }
            let group = b.get(5) as usize;
            b.skip(2);
            n.quant = b.get(5) as i32;
            if group != row || n.quant == 0 {
                return Err(Error::Bad);
            }
        }
        let first = row == 0 || header;
        let mut left = (0, 0);
        for column in 0..self.width / 16 {
            if b.past_end() {
                return Err(Error::Bad);
            }
            let kind = loop {
                if inter && b.get(1) == 1 {
                    break -1;
                }
                let k = code(b, if inter { &KIND_P } else { &KIND_I })?;
                if k != i32::from(STUFFING) {
                    break k;
                }
                if b.past_end() {
                    return Err(Error::Bad);
                }
            };
            if kind < 0 {
                left = (0, 0);
                n.vectors[column] = (0, 0);
                self.predict(row, column, left)?;
                continue;
            }
            let intra = kind >= i32::from(INTRA);
            let luma = code(b, &LUMA)?;
            let blocks = (if intra { luma } else { 15 - luma }) << 2 | (kind & 3);
            if kind & !3 == i32::from(INTER_QUANT) || kind & !3 == i32::from(INTRA_QUANT) {
                n.quant = (n.quant + [-1, -2, 1, 2][b.get(2) as usize & 3]).clamp(1, 31);
            }
            if intra {
                left = (0, 0);
            } else {
                let (up, right) = if first { (left, left) } else { (n.vectors[column], n.vectors[column + 1]) };
                left = (vector(b, median(left.0, up.0, right.0))?, vector(b, median(left.1, up.1, right.1))?);
                self.predict(row, column, left)?;
            }
            // The vector above and to the left is written over here, but nothing uses it.
            n.vectors[column] = left;
            let stride = self.width;
            for i in 0..6 {
                let (plane, to, stride) = match i {
                    0..=3 => (0, (row * 2 + (i >> 1)) * 8 * stride + (column * 2 + (i & 1)) * 8, stride),
                    _ => (i - 3, row * 8 * stride / 2 + column * 8, stride / 2),
                };
                let coded = blocks & 32 >> i != 0;
                let out = &mut self.frames[self.newer].planes[plane][to..];
                if intra {
                    let dc = b.get(8) as i32;
                    let end = if coded { coefficients_of(b, &mut self.block, 1, n.quant)? } else { 1 };
                    self.block[0] = if dc == 255 { 1024 } else { dc * 8 };
                    transform::<false>(&mut self.block, end, out, stride);
                } else if coded {
                    let end = coefficients_of(b, &mut self.block, 0, n.quant)?;
                    transform::<true>(&mut self.block, end, out, stride);
                }
            }
        }
        Ok(())
    }

    /// Fills a macroblock from the picture before, at a distance in half samples
    fn predict(&mut self, row: usize, column: usize, (x, y): (i32, i32)) -> Res<()> {
        let [to, from] = self.frames.get_disjoint_mut([self.newer, self.newer ^ 1]).map_err(|_| Error::Bad)?;
        for plane in 0..3 {
            let size = if plane == 0 { 16 } else { 8 };
            // Chroma has half the samples. A quarter of a sample becomes a half.
            let (x, y) = if plane == 0 { (x, y) } else { (x >> 1 | x & 1, y >> 1 | y & 1) };
            let (stride, height) = (self.width / 16 * size, self.height / 16 * size);
            let (left, top) = ((column * size) as i32 + (x >> 1), (row * size) as i32 + (y >> 1));
            let (hx, hy) = (x & 1, y & 1);
            if left < 0 || top < 0 || left + size as i32 + hx > stride as i32 || top + size as i32 + hy > height as i32 {
                return Err(Error::Bad);
            }
            let source = &from.planes[plane][top as usize * stride + left as usize..];
            let out = &mut to.planes[plane][row * size * stride + column * size..];
            if plane == 0 {
                copy::<16>(source, out, stride, hx == 1, hy == 1, false);
            } else {
                copy::<8>(source, out, stride, hx == 1, hy == 1, false);
            }
        }
        Ok(())
    }
}

fn median(a: i32, b: i32, c: i32) -> i32 {
    a.min(b).max(a.max(b).min(c))
}

/// Reads one part of a vector, as its difference from what is expected
#[inline(always)]
fn vector(b: &mut Bits, expected: i32) -> Res<i32> {
    let mut d = code(b, &MOTION)?;
    if d != 0 && b.get(1) == 1 {
        d = -d;
    }
    // Vectors run from -32 to 31, and wrap around.
    Ok((expected + d + 32 & 63) - 32)
}

/// Reads a block's coefficients from `at`, and gives how many places the last one reaches
#[inline(always)]
fn coefficients_of(b: &mut Bits, block: &mut [i32; 64], mut at: usize, quant: i32) -> Res<usize> {
    loop {
        let top = b.peek(12) as usize;
        let e = if top < 0x88 { LONG[top] } else { SHORT[top >> 3 & 511] };
        if e == 0 {
            return Err(Error::Bad);
        }
        b.skip(e >> 16);
        let (run, level, last);
        if e >> 8 & 127 == ESCAPE {
            last = b.get(1) == 1;
            run = b.get(6) as usize;
            level = (b.get(8) as i32) << 24 >> 24;
        } else {
            last = e & LAST != 0;
            run = (e >> 8 & 127) as usize;
            let v = (e & 255) as i32;
            level = if b.get(1) == 1 { -v } else { v };
        }
        at += run;
        if at > 63 || level == 0 {
            return Err(Error::Bad);
        }
        let v = (quant * (2 * level.abs() + 1) - (quant + 1 & 1)).min(2047);
        block[ZIGZAG[at] as usize & 63] = if level < 0 { -v } else { v };
        at += 1;
        if last {
            return Ok(at);
        }
    }
}
