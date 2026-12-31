//! om-runtime's crypto functions, built for the RP2350's target, thumbv8m.main-none-eabihf,
//! with the release profile. tools/calibrate loads this into an emulated Cortex-M33 and calls
//! the functions to count what each costs, how much stack it uses and how much heap it takes.
//!
//! Each `om_op_` function does one built-in's work on the bytes in OM_INPUT and writes the result
//! to OM_OUTPUT. The host builds the inputs, so this file holds only the calls it measures.
//! A Cargo feature turns on each group, so a build can hold one group and show its size.

#![no_std]
#![no_main]
#![allow(static_mut_refs, unused_imports, dead_code)]

extern crate alloc;

use core::alloc::{GlobalAlloc, Layout};
use core::panic::PanicInfo;
use core::ptr::addr_of_mut;
use core::sync::atomic::{AtomicUsize, Ordering};

use embedded_alloc::LlffHeap as Heap;
use rand_core::{CryptoRng, RngCore};

/// The heap, with a count of the bytes in use and the most that were ever in use
struct Counting(Heap);

static CURRENT: AtomicUsize = AtomicUsize::new(0);
#[no_mangle]
pub static OM_HEAP_PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let now = CURRENT.fetch_add(l.size(), Ordering::Relaxed) + l.size();
        if now > OM_HEAP_PEAK.load(Ordering::Relaxed) {
            OM_HEAP_PEAK.store(now, Ordering::Relaxed);
        }
        self.0.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        CURRENT.fetch_sub(l.size(), Ordering::Relaxed);
        self.0.dealloc(p, l)
    }
}

#[global_allocator]
static HEAP: Counting = Counting(Heap::empty());

const HEAP_SIZE: usize = 1 << 21;
static mut HEAP_MEM: [u8; HEAP_SIZE] = [0; HEAP_SIZE];

#[no_mangle]
pub static mut OM_INPUT: [u8; 20000] = [0; 20000];
#[no_mangle]
pub static mut OM_OUTPUT: [u8; 20000] = [0; 20000];

/// A fixed generator for the measurements. It is not secure and no device would use it.
struct Fixed(u64);

impl RngCore for Fixed {
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for c in dest.chunks_mut(8) {
            c.copy_from_slice(&self.next_u64().to_le_bytes()[..c.len()]);
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}
impl CryptoRng for Fixed {}

static mut RNG: Fixed = Fixed(1);

#[no_mangle]
pub extern "C" fn om_setup() {
    unsafe { HEAP.0.init(addr_of_mut!(HEAP_MEM) as usize, HEAP_SIZE) };
}

/// Starts counting the heap again, so a call's peak is its own
#[no_mangle]
pub extern "C" fn om_heap_reset() {
    OM_HEAP_PEAK.store(CURRENT.load(Ordering::Relaxed), Ordering::Relaxed);
}

fn input(n: usize) -> &'static [u8] {
    unsafe { &OM_INPUT[..n] }
}
fn output() -> &'static mut [u8] {
    unsafe { &mut OM_OUTPUT[..] }
}
fn status<T, E>(r: Result<T, E>) -> i32 {
    if r.is_ok() { 0 } else { -1 }
}

#[cfg(feature = "kex")]
mod kex_ops {
    use super::*;
    use om_runtime::crypto::kex;
    static mut STATE: Option<kex::KexState> = None;

    /// kex.x25519mlkem768.keygen: writes the 1216-byte share to OM_OUTPUT
    #[no_mangle]
    pub extern "C" fn om_op_kex_keygen() -> i32 {
        let share: &mut [u8; kex::CLIENT_SHARE_LEN] =
            (&mut output()[..kex::CLIENT_SHARE_LEN]).try_into().unwrap();
        unsafe { STATE = Some(kex::keygen(&mut RNG, share)) };
        0
    }

    /// kex.x25519mlkem768.finish: takes the 1120-byte server share from OM_INPUT
    #[no_mangle]
    pub extern "C" fn om_op_kex_finish() -> i32 {
        let st = unsafe { STATE.take().unwrap() };
        match kex::finish(st, input(kex::SERVER_SHARE_LEN)) {
            Ok(s) => {
                output()[..s.len()].copy_from_slice(&s);
                0
            }
            Err(_) => -1,
        }
    }
}

#[cfg(feature = "kdf")]
mod kdf_ops {
    use super::*;
    use om_runtime::crypto::{kdf, random};
    use sha2::{Digest, Sha256};
    static mut HASH: Option<Sha256> = None;

    /// random.bytes: `len` bytes to OM_OUTPUT
    #[no_mangle]
    pub extern "C" fn om_op_random(len: u32) -> i32 {
        unsafe { random::bytes(&mut RNG, &mut output()[..len as usize]) };
        0
    }

    /// Hashes `len` bytes of OM_INPUT and keeps the state for om_op_sha256_copy
    #[no_mangle]
    pub extern "C" fn om_op_sha256_hash(len: u32) -> i32 {
        let mut h = Sha256::new();
        h.update(input(len as usize));
        unsafe { HASH = Some(h) };
        0
    }

    #[no_mangle]
    pub extern "C" fn om_op_sha256_copy() -> i32 {
        let c = kdf::sha256_copy(unsafe { HASH.as_ref().unwrap() });
        output()[..32].copy_from_slice(&c.finalize());
        0
    }

    #[no_mangle]
    pub extern "C" fn om_op_hkdf_zero() -> i32 {
        output()[..32].copy_from_slice(&kdf::zero());
        0
    }

    /// OM_INPUT holds the salt (32 bytes) and then the key (`len` bytes)
    #[no_mangle]
    pub extern "C" fn om_op_hkdf_extract(len: u32) -> i32 {
        let i = input(32 + len as usize);
        output()[..32].copy_from_slice(&kdf::extract(&i[..32], &i[32..]));
        0
    }

    /// OM_INPUT holds the key (32 bytes) and then `info_len` bytes of info
    #[no_mangle]
    pub extern "C" fn om_op_hkdf_expand(info_len: u32, size: u32) -> i32 {
        let i = input(32 + info_len as usize);
        match kdf::expand(&i[..32], &i[32..], size as usize) {
            Ok(s) => {
                output()[..s.len()].copy_from_slice(&s);
                0
            }
            Err(_) => -1,
        }
    }

    /// OM_INPUT holds the key (32 bytes) and then `len` bytes of data
    #[no_mangle]
    pub extern "C" fn om_op_hmac_sha256(len: u32) -> i32 {
        let i = input(32 + len as usize);
        let mut out = [0u8; 32];
        kdf::hmac_sha256(&i[..32], &i[32..], &mut out);
        output()[..32].copy_from_slice(&out);
        0
    }
}

#[cfg(feature = "sig")]
mod sig_ops {
    use super::*;
    use om_runtime::crypto::sig;

    /// sig.ecdsa.p256.verify: OM_INPUT holds the key (65), the hash (32) and the signature
    #[no_mangle]
    pub extern "C" fn om_op_ecdsa_verify(sig_len: u32) -> i32 {
        let i = input(97 + sig_len as usize);
        status(sig::ecdsa_p256_verify(&i[..65], &i[97..], &i[65..97]))
    }

    /// sig.rsa.sha256.verify: OM_INPUT holds the hash (32), the signature (`sig_len`) and the key
    #[no_mangle]
    pub extern "C" fn om_op_rsa_sha256_verify(key_len: u32, sig_len: u32) -> i32 {
        let (k, s) = (key_len as usize, sig_len as usize);
        let i = input(32 + s + k);
        status(sig::rsa_sha256_verify(&i[32 + s..], &i[32..32 + s], &i[..32]))
    }
}

#[cfg(feature = "aead")]
mod aead_ops {
    use super::*;
    use om_runtime::crypto::aead;

    /// aead.chacha20poly1305.seal: OM_INPUT holds key (32), iv (12) and `len` bytes of data
    #[no_mangle]
    pub extern "C" fn om_op_chacha_seal(len: u32) -> i32 {
        let len = len as usize;
        let i = input(44 + len);
        let o = output();
        o[..len].copy_from_slice(&i[44..]);
        let (key, iv) = (i[..32].try_into().unwrap(), i[32..44].try_into().unwrap());
        status(aead::seal(key, iv, 1, b"\x17\x03\x03\x00\x00", &mut o[..len + 16], len))
    }

    /// aead.chacha20poly1305.open: OM_INPUT holds key (32), iv (12) and the sealed data
    #[no_mangle]
    pub extern "C" fn om_op_chacha_open(sealed_len: u32) -> i32 {
        let n = sealed_len as usize;
        let i = input(44 + n);
        let o = output();
        o[..n].copy_from_slice(&i[44..]);
        let (key, iv) = (i[..32].try_into().unwrap(), i[32..44].try_into().unwrap());
        status(aead::open(key, iv, 1, b"\x17\x03\x03\x00\x00", &mut o[..n]))
    }
}

#[cfg(feature = "period")]
mod period_ops {
    use super::*;
    use md5::Digest as _;
    use om_runtime::crypto::period;
    static mut RC4: Option<period::Rc4State> = None;

    #[no_mangle]
    pub extern "C" fn om_op_md5(len: u32) -> i32 {
        let mut h = period::Md5State::new();
        h.update(input(len as usize));
        output()[..16].copy_from_slice(&h.finalize());
        0
    }

    #[no_mangle]
    pub extern "C" fn om_op_sha1(len: u32) -> i32 {
        let mut h = period::Sha1State::new();
        h.update(input(len as usize));
        output()[..20].copy_from_slice(&h.finalize());
        0
    }

    /// OM_INPUT holds the key (16 bytes) and then `len` bytes of data
    #[no_mangle]
    pub extern "C" fn om_op_hmac_md5(len: u32) -> i32 {
        let i = input(16 + len as usize);
        let mut out = [0u8; 16];
        period::hmac_md5(&i[..16], &i[16..], &mut out);
        output()[..16].copy_from_slice(&out);
        0
    }

    /// OM_INPUT holds the key (`key_len` bytes) and then the label and seed
    #[no_mangle]
    pub extern "C" fn om_op_prf_tls10(key_len: u32, seed_len: u32, size: u32) -> i32 {
        let k = key_len as usize;
        let i = input(k + seed_len as usize);
        let r = period::prf_tls10(&i[..k], &i[k..], size as usize);
        output()[..r.len()].copy_from_slice(&r);
        0
    }

    #[no_mangle]
    pub extern "C" fn om_op_rc4_init() -> i32 {
        match period::rc4_init(input(16)) {
            Ok(s) => {
                unsafe { RC4 = Some(s) };
                0
            }
            Err(_) => -1,
        }
    }

    /// Applies RC4 to `len` bytes of OM_INPUT with the state om_op_rc4_init made
    #[no_mangle]
    pub extern "C" fn om_op_rc4_apply(len: u32) -> i32 {
        let o = output();
        o[..len as usize].copy_from_slice(input(len as usize));
        period::rc4_apply(unsafe { RC4.as_mut().unwrap() }, &mut o[..len as usize]);
        0
    }

    /// kex.rsa.wrap: OM_INPUT holds a PKCS#1 key of `key_len` bytes
    #[no_mangle]
    pub extern "C" fn om_op_rsa_wrap(key_len: u32, modulus_len: u32) -> i32 {
        let mut ct = [0u8; 512];
        let r = period::rsa_wrap(unsafe { &mut RNG }, input(key_len as usize), &mut ct[..modulus_len as usize]);
        match r {
            Ok(_) => {
                output()[..modulus_len as usize].copy_from_slice(&ct[..modulus_len as usize]);
                0
            }
            Err(_) => -1,
        }
    }

    /// sig.rsa.sha1.verify: OM_INPUT holds the hash (20), the signature (`sig_len`) and the key
    #[no_mangle]
    pub extern "C" fn om_op_rsa_sha1_verify(key_len: u32, sig_len: u32) -> i32 {
        let (k, s) = (key_len as usize, sig_len as usize);
        let i = input(20 + s + k);
        status(period::rsa_sha1_verify(&i[20 + s..], &i[20..20 + s], &i[..20]))
    }
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {
        cortex_m::asm::bkpt();
    }
}
