//! The decoder against ffmpeg's frames of the same stream. testsrc.h263 is ffmpeg's testsrc2
//! pattern, 128 by 96, with I and P pictures.
use h263_kernel::h263::{Decoder, Error};

const DATA: &[u8] = include_bytes!("testsrc.h263");
const FRAMES: &[u8] = include_bytes!("testsrc.yuv");
const FRAME: usize = 128 * 96 * 3 / 2;

fn pictures(data: &[u8]) -> Vec<&[u8]> {
    let mut starts: Vec<usize> = (0..data.len() - 2).filter(|&i| data[i] == 0 && data[i + 1] == 0 && data[i + 2] >> 2 == 0x20).collect();
    starts.push(data.len());
    starts.windows(2).map(|p| &data[p[0]..p[1]]).collect()
}
fn memory() -> Vec<u8> {
    let mut m = vec![0; Decoder::size(128, 96).unwrap()];
    Decoder::create(&mut m, 128, 96);
    m
}

#[test]
fn frames_match() {
    let mut m = memory();
    let all = pictures(DATA);
    assert_eq!(all.len() * FRAME, FRAMES.len());
    for (i, p) in all.iter().enumerate() {
        let mut d = Decoder::open(&mut m).unwrap();
        d.picture(p).unwrap();
        let got = d.planes().unwrap().concat();
        d.close();
        let worst = got.iter().zip(&FRAMES[i * FRAME..]).map(|(a, b)| a.abs_diff(*b)).max().unwrap();
        assert!(worst <= 3, "frame {i} differs by {worst}");
    }
}

#[test]
fn damaged_data_never_panics() {
    let mut x = 1u32;
    let mut pixels = vec![0; 128 * 96];
    for round in 0..3000 {
        let mut data = DATA.to_vec();
        for _ in 0..1 + round % 30 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            let i = x as usize % data.len();
            data[i] = (x >> 24) as u8;
        }
        data.truncate(data.len() - round % 200);
        let mut m = memory();
        for p in pictures(&data) {
            let mut d = Decoder::open(&mut m).unwrap();
            let _ = d.picture(p);
            d.to_colors(&mut pixels);
            d.close();
        }
    }
}

#[test]
fn a_late_start_is_refused() {
    let mut m = memory();
    let mut d = Decoder::open(&mut m).unwrap();
    assert_eq!(d.picture(pictures(DATA)[1]), Err(Error::Missing));
}
