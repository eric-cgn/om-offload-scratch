//! Decodes raw H.263 video. It writes planar 4:2:0 frames, or the Mac's 256 colors when the third
//! argument is "colors".
use h263_kernel::h263::Decoder;
use std::io::Write;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let data = std::fs::read(&a[1]).unwrap();
    let mut out = std::fs::File::create(&a[2]).unwrap();
    let colors = a.get(3).is_some_and(|s| s == "colors");
    let mut starts: Vec<usize> = (0..data.len() - 2).filter(|&i| data[i] == 0 && data[i + 1] == 0 && data[i + 2] >> 2 == 0x20).collect();
    starts.push(data.len());
    let (w, h) = [(0, 0), (128, 96), (176, 144), (352, 288)][usize::from(data[4] >> 2 & 7)];
    let mut memory = vec![0; Decoder::size(w, h).unwrap()];
    Decoder::create(&mut memory, w, h);
    let mut bad = 0;
    for p in starts.windows(2) {
        let mut d = Decoder::open(&mut memory).unwrap();
        if let Err(e) = d.picture(&data[p[0]..p[1]]) {
            bad += 1;
            eprintln!("a picture at {}: {:?}", p[0], e);
        }
        if colors {
            let mut o = vec![0; w * h];
            d.to_colors(&mut o);
            out.write_all(&o).unwrap();
        } else if let Some(p) = d.planes() {
            out.write_all(&p.concat()).unwrap();
        }
        d.close();
    }
    let n = starts.len() - 1;
    println!("{w}x{h}: {n} pictures, {bad} bad, {} bytes of memory", memory.len());
}
