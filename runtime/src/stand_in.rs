//! A stand-in executor whose kernels are written in Rust, for tests and for an emulated
//! device until a real executor is chosen.
//!
//! It runs module sections with the architecture code `test`. Such a section is ASCII text
//! with one line for each export or import. A line `export call` exports the stand-in kernel
//! named `call`, and a line `import hash.sha256 1` imports that built-in. The stand-in kernels
//! act the parts of the real ones.
//!
//! - `call` calls the built-in that its arguments name. They are the built-in's id and its
//!   encoded arguments, and the kernel returns the built-in's status.
//! - `fault` faults with a memory fault at the address its arguments give, or at 0.
//! - `spin` yields as many times as its arguments say, as a 4-byte count, and then returns 0.
//!   It stands for a kernel that takes a long time.

use alloc::vec::Vec;

use crate::builtins::MAX_NAME_LEN;
use crate::executor::{Executor, Fault, KernelHost, LoadError, Loaded, MissingImport, Started, Step};
use crate::status::{self, Status};

/// The architecture code of stand-in sections
pub const ARCH: [u8; 4] = *b"test";

/// The memory a stand-in launch counts as using, besides its parameter block
pub const LAUNCH_SIZE: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Call,
    Fault,
    Spin,
}

impl Kind {
    fn named(name: &[u8]) -> Option<Kind> {
        Some(match name {
            b"call" => Kind::Call,
            b"fault" => Kind::Fault,
            b"spin" => Kind::Spin,
            _ => return None,
        })
    }
}

/// A loaded stand-in module
pub struct TestModule {
    kinds: Vec<Kind>,
}

/// A stand-in launch
pub struct TestLaunch {
    kind: Kind,
    params: Vec<u8>,
    turns: u32,
}

/// The stand-in executor
pub struct TestExecutor {
    clock: fn() -> u32,
}

impl TestExecutor {
    /// Makes an executor whose tick count comes from `clock`.
    pub fn new(clock: fn() -> u32) -> Self {
        Self { clock }
    }
}

impl Default for TestExecutor {
    fn default() -> Self {
        Self::new(|| 0)
    }
}

/// Builds the text of a stand-in section.
pub fn section(exports: &[&str], imports: &[(&str, u32)]) -> Vec<u8> {
    let mut s = Vec::new();
    for e in exports {
        s.extend_from_slice(b"export ");
        s.extend_from_slice(e.as_bytes());
        s.push(b'\n');
    }
    for (name, version) in imports {
        s.extend_from_slice(alloc::format!("import {} {}\n", name, version).as_bytes());
    }
    s
}

fn parse_u32(s: &[u8]) -> Option<u32> {
    if s.is_empty() || s.len() > 9 {
        return None;
    }
    s.iter().try_fold(0u32, |n, &b| {
        b.is_ascii_digit().then(|| n * 10 + u32::from(b - b'0'))
    })
}

/// A number in a parameter block, which is big-endian as it came from the Mac
fn be32(p: &[u8]) -> u32 {
    u32::from_be_bytes([p[0], p[1], p[2], p[3]])
}

/// The most bytes a stand-in call kernel takes from a built-in

impl Executor for TestExecutor {
    type Module = TestModule;
    type Launch = TestLaunch;

    fn arches(&self) -> &[[u8; 4]] {
        &[ARCH]
    }

    fn ticks(&self) -> u32 {
        (self.clock)()
    }

    fn load(
        &mut self,
        _arch: [u8; 4],
        section: &[u8],
        resolve: &mut dyn FnMut(&[u8], u32) -> Option<u32>,
    ) -> Result<Loaded<TestModule>, LoadError> {
        let bad = LoadError::Status(status::BAD_MODULE);
        let mut names = Vec::new();
        let mut kinds = Vec::new();
        for line in section.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
            let mut words = line.split(|&b| b == b' ');
            match (words.next(), words.next(), words.next(), words.next()) {
                (Some(b"export"), Some(name), None, None) => {
                    let kind = Kind::named(name).ok_or(bad.clone())?;
                    if kinds.contains(&kind) {
                        return Err(bad);
                    }
                    kinds.push(kind);
                    names.push(name.to_vec());
                }
                (Some(b"import"), Some(name), Some(version), None) => {
                    let version = parse_u32(version).ok_or(bad.clone())?;
                    if name.is_empty() || name.len() > MAX_NAME_LEN {
                        return Err(bad);
                    }
                    match resolve(name, version) {
                        Some(_) => {}
                        None => {
                            return Err(LoadError::MissingImport(MissingImport {
                                name: name.to_vec(),
                                version,
                            }))
                        }
                    }
                }
                _ => return Err(bad),
            }
        }
        if kinds.is_empty() {
            return Err(bad);
        }
        Ok(Loaded {
            exec: TestModule { kinds },
            exports: names,
            size: section.len(),
        })
    }

    fn start(
        &mut self,
        module: &TestModule,
        export: usize,
        params: &[u8],
    ) -> Result<Started<TestLaunch>, Status> {
        Ok(Started {
            exec: TestLaunch {
                kind: module.kinds[export],
                params: params.to_vec(),
                turns: 0,
            },
            size: LAUNCH_SIZE + params.len(),
        })
    }

    fn run(&mut self, launch: &mut TestLaunch, host: &mut dyn KernelHost, _budget: u32) -> Step {
        let p = &launch.params;
        match launch.kind {
            Kind::Fault => Step::Faulted(Fault {
                kind: Fault::MEMORY,
                address: if p.len() >= 4 { be32(p) } else { 0 },
            }),
            Kind::Spin => {
                if p.len() != 4 {
                    return Step::Returned(status::BAD_PARAM.into());
                }
                if launch.turns >= be32(p) {
                    return Step::Returned(0);
                }
                launch.turns += 1;
                Step::Yielded
            }
            Kind::Call => {
                // The id and then the fields, as kernels/src/call.c reads them. The fields go
                // to the built-in little-endian.
                if p.len() < 4 || (p.len() - 4) % 4 != 0 {
                    return Step::Returned(status::BAD_PARAM.into());
                }
                let mut args = p[4..].to_vec();
                for word in args.chunks_exact_mut(4) {
                    word.reverse();
                }
                let st = host.call_builtin(be32(p), &args);
                Step::Returned(st)
            }
        }
    }
}
