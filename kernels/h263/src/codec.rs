//! The parts under the decoder: reading bits, code tables, the inverse transform,
//! motion copies and the conversion to the Mac's 256 system colors.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The data ends early or breaks a rule of the format.
    Bad,
    /// The picture needs a frame that has not arrived.
    Missing,
}
pub type Res<T> = Result<T, Error>;

pub struct Bits<'a> {
    data: &'a [u8],
    at: usize,
    pub cache: u32,
    have: i32,
}

impl<'a> Bits<'a> {
    pub fn new(data: &'a [u8], at: usize) -> Self {
        let mut b = Bits { data, at, cache: 0, have: 0 };
        b.fill();
        b
    }
    /// Leaves at least 25 bits in the cache. Past the end it reads zeros.
    #[inline(always)]
    pub fn fill(&mut self) {
        if self.have <= 16 {
            if let Some(&[a, b]) = self.data.get(self.at..self.at + 2).and_then(|s| s.first_chunk::<2>()) {
                self.cache |= (u32::from(a) << 8 | u32::from(b)) << (16 - self.have);
            } else if let Some(&a) = self.data.get(self.at) {
                self.cache |= u32::from(a) << (24 - self.have);
            }
            self.at += 2;
            self.have += 16;
        }
    }
    #[inline(always)]
    pub fn skip(&mut self, n: u32) {
        self.cache <<= n;
        self.have -= n as i32;
        self.fill();
    }
    /// The next `n` bits, 1 to 16
    #[inline(always)]
    pub fn peek(&self, n: u32) -> u32 {
        self.cache >> (32 - n)
    }
    #[inline(always)]
    pub fn get(&mut self, n: u32) -> u32 {
        let v = self.peek(n);
        self.skip(n);
        v
    }
    pub fn past_end(&self) -> bool {
        self.at as i32 * 8 - self.have > self.data.len() as i32 * 8 + 32
    }
}

/// A table of codes as (bits, length, value). `lookup` turns it into a table indexed by the next
/// `N` bits, whose entries hold the value times 32 plus the length.
pub const fn lookup<const SIZE: usize>(codes: &[(u16, u8, i16)], bits: u8) -> [i16; SIZE] {
    let mut t = [0i16; SIZE];
    let mut i = 0;
    while i < codes.len() {
        let (code, len, value) = codes[i];
        let first = (code as usize) << (bits - len);
        let mut j = 0;
        while j < 1 << (bits - len) {
            assert!(t[first + j] == 0, "two codes overlap");
            t[first + j] = value * 32 + len as i16;
            j += 1;
        }
        i += 1;
    }
    t
}

#[inline(always)]
pub fn code<const SIZE: usize>(b: &mut Bits, table: &[i16; SIZE]) -> Res<i32> {
    let e = table[(b.cache >> (32 - SIZE.trailing_zeros())) as usize & (SIZE - 1)];
    if e == 0 {
        return Err(Error::Bad);
    }
    b.skip(e as u32 & 31);
    Ok(i32::from(e >> 5))
}

pub static ZIGZAG: [u8; 64] = [
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20, 13, 6, 7, 14, 21,
    28, 35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59, 52, 45, 38, 31, 39, 46, 53, 60, 61, 54,
    47, 55, 62, 63,
];
/// One frame's samples: luma, then the two chroma planes at half size each way
pub struct Frame<'a> {
    pub planes: [&'a mut [u8]; 3],
}

impl Frame<'_> {
    /// Turns a frame whose rows are `width` apart into the Mac's 256 system colors with an ordered dither
    pub fn to_colors(&self, width: usize, height: usize, out: &mut [u8]) {
        let stride = width;
        for y in 0..height {
            let luma = &self.planes[0][y * stride..][..width];
            let cb = &self.planes[1][(y / 2) * stride / 2..][..width.div_ceil(2)];
            let cr = &self.planes[2][(y / 2) * stride / 2..][..width.div_ceil(2)];
            let row = &mut out[y * width..][..width];
            let mut dither = DITHER[y & 3];
            let (pairs, last) = row.as_chunks_mut::<2>();
            for ((o, l), (&b, &r)) in pairs.iter_mut().zip(luma.as_chunks::<2>().0).zip(cb.iter().zip(cr)) {
                let c = Chroma::new(b, r);
                o[0] = c.color(l[0], dither);
                o[1] = c.color(l[1], dither >> 8);
                dither = dither.rotate_right(16);
            }
            if let ([o], Some(&l), Some(&b), Some(&r)) = (last, luma.last(), cb.last(), cr.last()) {
                *o = Chroma::new(b, r).color(l, dither);
            }
        }
    }
}

#[inline(always)]
pub fn clamp(v: i32) -> u8 {
    v.clamp(0, 255) as u8
}

const BITS: i32 = 11;
/// One pass of the inverse DCT, after Loeffler, Ligtenberg and Moschytz
#[inline(always)]
fn pass(s: [i32; 8]) -> [i32; 8] {
    const fn c(v: f64) -> i32 {
        (v * (1 << BITS) as f64 + 0.5) as i32
    }
    const A: i32 = c(0.541196100);
    const B: i32 = c(1.847759065);
    const C: i32 = c(0.765366865);
    let z = (s[2] + s[6]) * A;
    let (t2, t3) = (z - s[6] * B, z + s[2] * C);
    let (t0, t1) = ((s[0] + s[4]) << BITS, (s[0] - s[4]) << BITS);
    let (e0, e3, e1, e2) = (t0 + t3, t0 - t3, t1 + t2, t1 - t2);
    let (z1, z2, z3, z4) = (s[7] + s[1], s[5] + s[3], s[7] + s[3], s[5] + s[1]);
    let z5 = (z3 + z4) * const { c(1.175875602) };
    let (z1, z2) = (z1 * const { c(0.899976223) }, z2 * const { c(2.562915447) });
    let (z3, z4) = (z5 - z3 * const { c(1.961570560) }, z5 - z4 * const { c(0.390180644) });
    let o0 = s[7] * const { c(0.298631336) } - z1 + z3;
    let o1 = s[5] * const { c(2.053119869) } - z2 + z4;
    let o2 = s[3] * const { c(3.072711026) } - z2 + z3;
    let o3 = s[1] * const { c(1.501321110) } - z1 + z4;
    [e0 + o3, e1 + o2, e2 + o1, e3 + o0, e3 - o0, e2 - o1, e1 - o2, e0 - o3]
}

/// Transforms a block, writes it or adds it to the picture, and clears the block. `end` is how
/// many places in zigzag order can hold coefficients.
pub fn transform<const ADD: bool>(block: &mut [i32; 64], end: usize, out: &mut [u8], stride: usize) {
    if end <= 1 {
        let v = (block[0] + 4) >> 3;
        block[0] = 0;
        for row in out.chunks_mut(stride).take(8) {
            for o in &mut row[..8] {
                *o = if ADD { clamp(i32::from(*o) + v) } else { clamp(v) };
            }
        }
        return;
    }
    for x in 0..8 {
        let s: [i32; 8] = core::array::from_fn(|y| block[y * 8 + x]);
        if s[1] | s[2] | s[3] | s[4] | s[5] | s[6] | s[7] == 0 {
            for y in 0..8 {
                block[y * 8 + x] = s[0] << 2;
            }
            continue;
        }
        let r = pass(s);
        for y in 0..8 {
            block[y * 8 + x] = (r[y] + (1 << (BITS - 3))) >> (BITS - 2);
        }
    }
    for (s, row) in block.as_chunks_mut::<8>().0.iter_mut().zip(out.chunks_mut(stride)) {
        let r = pass(*s);
        *s = [0; 8];
        for (o, v) in row[..8].iter_mut().zip(r) {
            let v = (v + (1 << (BITS + 4))) >> (BITS + 5);
            *o = if ADD { clamp(i32::from(*o) + v) } else { clamp(v) };
        }
    }
}

/// Copies a square of samples at a whole or half place, or averages it with what is there
#[inline(always)]
pub fn copy<const N: usize>(from: &[u8], to: &mut [u8], stride: usize, hx: bool, hy: bool, average: bool) {
    match (hx, hy, average) {
        (false, false, false) => rows::<N, _>(from, to, stride, 0, |s, _, o| o.copy_from_slice(&s[..N])),
        (false, false, true) => rows::<N, _>(from, to, stride, 0, |s, _, o| words::<N>(o, |i| (word(s, i), None))),
        (true, false, false) => rows::<N, _>(from, to, stride, 0, |s, _, o| set::<N>(o, |i| mean(word(s, i), word(s, i + 1)))),
        (true, false, true) => rows::<N, _>(from, to, stride, 0, |s, _, o| words::<N>(o, |i| (word(s, i), Some(word(s, i + 1))))),
        (false, true, false) => rows::<N, _>(from, to, stride, stride, |s, t, o| set::<N>(o, |i| mean(word(s, i), word(t, i)))),
        (false, true, true) => rows::<N, _>(from, to, stride, stride, |s, t, o| words::<N>(o, |i| (word(s, i), Some(word(t, i))))),
        (true, true, false) => rows::<N, _>(from, to, stride, stride, |s, t, o| set::<N>(o, |i| four(s, t, i))),
        (true, true, true) => rows::<N, _>(from, to, stride, stride, |s, t, o| words::<N>(o, |i| (four(s, t, i), None))),
    }
}

#[inline(always)]
fn rows<const N: usize, F: Fn(&[u8], &[u8], &mut [u8; N])>(from: &[u8], to: &mut [u8], stride: usize, below: usize, f: F) {
    for y in 0..N {
        let s = &from[y * stride..];
        let o = to[y * stride..].first_chunk_mut::<N>().unwrap();
        // The row below, or the same row again when nothing reads it
        f(&s[..s.len().min(N + 1)], &s[below..][..(s.len() - below).min(N + 1)], o);
    }
}

/// Four samples as one word
#[inline(always)]
fn word(s: &[u8], i: usize) -> u32 {
    s[i..].first_chunk::<4>().map_or(0, |c| u32::from_le_bytes(*c))
}
/// The rounded means of four pairs of samples at once
#[inline(always)]
fn mean(a: u32, b: u32) -> u32 {
    (a | b) - (((a ^ b) >> 1) & 0x7F7F_7F7F)
}
/// The rounded means of four groups of four samples
#[inline(always)]
fn four(s: &[u8], t: &[u8], i: usize) -> u32 {
    const LOW: u32 = 0x0303_0303;
    const HIGH: u32 = 0x3F3F_3F3F;
    let v = [word(s, i), word(s, i + 1), word(t, i), word(t, i + 1)];
    let low = (v[0] & LOW) + (v[1] & LOW) + (v[2] & LOW) + (v[3] & LOW) + 0x0202_0202;
    let high = (v[0] >> 2 & HIGH) + (v[1] >> 2 & HIGH) + (v[2] >> 2 & HIGH) + (v[3] >> 2 & HIGH);
    high + (low >> 2 & LOW)
}
#[inline(always)]
fn set<const N: usize>(o: &mut [u8; N], f: impl Fn(usize) -> u32) {
    for (i, c) in o.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        *c = f(i * 4).to_le_bytes();
    }
}
#[inline(always)]
fn words<const N: usize>(o: &mut [u8; N], f: impl Fn(usize) -> (u32, Option<u32>)) {
    for (i, c) in o.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let (a, b) = f(i * 4);
        let v = b.map_or(a, |b| mean(a, b));
        *c = mean(u32::from_le_bytes(*c), v).to_le_bytes();
    }
}

/// Each row's offsets for the ordered dither, one to a byte with the leftmost lowest. They cover
/// one step between the color cube's levels, which is 51.
static DITHER: [u32; 4] = {
    const ORDER: [[u32; 4]; 4] = [[0, 8, 2, 10], [12, 4, 14, 6], [3, 11, 1, 9], [15, 7, 13, 5]];
    let mut t = [0; 4];
    let mut i = 0;
    while i < 16 {
        t[i / 4] |= (ORDER[i / 4][i % 4] * 51 + 25) / 16 << (i % 4 * 8);
        i += 1;
    }
    t
};

/// What a pair of chroma samples adds to the red, green and blue of its pixels, as places in
/// `PARTS`
struct Chroma {
    red: usize,
    green: usize,
    blue: usize,
}

impl Chroma {
    #[inline(always)]
    fn new(cb: u8, cr: u8) -> Self {
        let (b, r) = (FROM_CB[cb as usize], FROM_CR[cr as usize]);
        Chroma { red: (r & 0xFFFF) as usize, green: ((r + b) >> 16) as usize, blue: (b & 0xFFFF) as usize }
    }
    /// The pixel's place in the system colors, with the dither from the low byte of `dither`
    #[inline(always)]
    fn color(&self, luma: u8, dither: u32) -> u8 {
        let v = (u32::from(luma) * 298 >> 8) + (dither & 255);
        let part = |c: usize| u32::from(PARTS[(v as usize + c) & 4095]);
        let index = part(self.red) + part(self.green) + part(self.blue);
        // The system colors have black last, not at the end of the cube.
        if index == 215 { 255 } else { index as u8 }
    }
}

/// Where a level of 0 sits in each kilobyte of `PARTS`: a color part can be this far below it.
const ZERO: i32 = 256;
/// The luma's black level, 16, at the luma's scale
const BLACK: i32 = 19;
/// For red, green and blue, a kilobyte each: the cube's level for a value, counted down from white
/// as the Mac does and multiplied by the color's place in the index
static PARTS: [u8; 4096] = {
    let mut t = [0; 4096];
    let mut i = 0;
    while i < 3072 {
        let v = i as i32 % 1024 - ZERO;
        let level = if v < 0 { 0 } else if v >= 255 { 5 } else { v / 51 };
        t[i] = (5 - level as u8) * [36, 6, 1][i / 1024];
        i += 1;
    }
    t
};
/// A chroma sample's part of the green in the high half, and its red or blue in the low half
const fn chroma(own: i32, green: i32, place: i32) -> [u32; 256] {
    let mut t = [0; 256];
    let mut i = 0;
    while i < 256 {
        let c = i as i32 - 128;
        let low = ((c * own + 32768) >> 16) + ZERO - BLACK + place;
        // Each half of the green carries half of its offset.
        let high = ((c * green + 32768) >> 16) + (1024 + ZERO - BLACK + 1) / 2;
        t[i] = (high as u32) << 16 | low as u32;
        i += 1;
    }
    t
}
static FROM_CR: [u32; 256] = chroma(104597, -53279, 0);
static FROM_CB: [u32; 256] = chroma(132201, -25675, 2048);
