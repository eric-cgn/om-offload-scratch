//! Runs the H.263 module on raw H.263 video in the device's processor model and counts the cycles
//! of each picture. Arguments: the module, the video, and an optional file for the pixels.
use om_runtime::executor::{Executor, KernelHost, Step};
use om_runtime::status::{Status, NO_ERR, NO_MEMORY};
use om_runtime::thumb::ThumbExecutor;
use std::collections::BTreeMap;
use std::io::Write;

#[derive(Default)]
struct Host {
    blocks: BTreeMap<u32, Vec<u8>>,
}
impl KernelHost for Host {
    fn find_builtin(&mut self, _: &[u8], _: u32) -> u32 {
        0
    }
    fn call_builtin(&mut self, _: u32, _: &[u8]) -> i32 {
        -5
    }
    fn mem(&mut self, handle: u32) -> Option<&mut [u8]> {
        self.blocks.get_mut(&handle).map(|b| &mut b[..])
    }
    fn mem_create(&mut self, size: u32) -> Result<u32, Status> {
        self.blocks.insert(1, vec![0; size as usize]);
        Ok(1)
    }
    fn mem_alloc(&mut self, _: u32) -> Result<u32, Status> {
        Err(NO_MEMORY)
    }
    fn mem_free(&mut self, _: u32) -> Status {
        NO_ERR
    }
    fn ticks(&mut self) -> u32 {
        0
    }
    fn log(&mut self, text: &str) {
        println!("{text}");
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let module = std::fs::read(&a[1]).unwrap();
    let data = std::fs::read(&a[2]).unwrap();
    let mut out = a.get(3).map(|p| std::fs::File::create(p).unwrap());
    let (w, h) = [(0, 0), (128, 96), (176, 144), (352, 288)][usize::from(data[4] >> 2 & 7)];
    let section = om_runtime::module::Image::parse(&module).unwrap().pick(&[*b"tv6m"]).unwrap().1;
    let mut e = ThumbExecutor::new(|| 0);
    let m = e.load(*b"tv6m", section, &mut |_, _| None).unwrap_or_else(|_| panic!("the module doesn't load"));
    let find = |n: &str| m.exports.iter().position(|x| x[..] == *n.as_bytes()).unwrap();
    let (start, picture) = (find("start"), find("picture"));
    let mut host = Host::default();
    let launch = |e: &mut ThumbExecutor, host: &mut Host, f: usize, args: &[u32]| {
        let p: Vec<u8> = args.iter().flat_map(|v| v.to_be_bytes()).collect();
        let mut l = e.start(&m.exec, f, &p).unwrap().exec;
        loop {
            match e.run(&mut l, host, 1 << 24) {
                Step::Yielded => {}
                Step::Returned(v) => return (v, e.launch_cycles(&l)),
                Step::Faulted(f) => panic!("fault {f:?} at {:x}", om_runtime::thumb::pc(&l)),
            }
        }
    };
    println!("start: {:?}", launch(&mut e, &mut host, start, &[w, h]));
    host.blocks.insert(2, vec![0; 32768]);
    host.blocks.insert(3, vec![0; (w * h) as usize]);
    let mut starts: Vec<usize> = (0..data.len() - 2).filter(|&i| data[i] == 0 && data[i + 1] == 0 && data[i + 2] >> 2 == 0x20).collect();
    starts.push(data.len());
    let mut all: Vec<(u64, usize)> = vec![];
    for p in starts.windows(2) {
        let d = &data[p[0]..p[1]];
        host.blocks.get_mut(&2).unwrap()[..d.len()].copy_from_slice(d);
        let (s, c) = launch(&mut e, &mut host, picture, &[1, 2, d.len() as u32, 3]);
        assert_eq!(s, 0, "picture {}", all.len());
        all.push((c, d.len()));
        if let Some(o) = &mut out {
            o.write_all(&host.blocks[&3]).unwrap();
        }
    }
    let ms = |c: u64| c as f64 / 150_000.0;
    let n = all.len();
    println!("{n} pictures, {:.1} ms each at 150 MHz", ms(all.iter().map(|c| c.0).sum::<u64>() / n as u64));
    all.sort();
    println!("half within {:.1}, 95% within {:.1}, the longest {:.1} ms ({} bytes)", ms(all[n / 2].0), ms(all[n * 95 / 100].0), ms(all[n - 1].0), all[n - 1].1);
}
