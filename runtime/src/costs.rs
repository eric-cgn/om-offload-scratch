//! The measured costs of the built-ins. tools/calibrate wrote this file, so don't edit it.
//!
//! Each entry is a built-in's name, its version, its fixed cost in device clock cycles and
//! its cost per byte of work in 1/256 of a cycle. The figures come from counting the
//! instructions that each built-in, built for thumbv8m.main-none-eabihf in release, runs in
//! an emulated Cortex-M33, with the timing table in `thumb::timing`. They are not from
//! hardware, and they leave out flash wait states and bus contention. A real RP2350's DWT
//! cycle counter can check them. The crypto built-ins' figures are estimates in the same way.
//!
//! The measurements, as work bytes and cycles:
//! - `hash.sha256.init`: 0 bytes, 2745 cycles, 1659 instructions, 239 loads, 179 refills; 0 bytes, 2564 cycles, 1580 instructions, 233 loads, 163 refills; 0 bytes, 2607 cycles, 1614 instructions, 236 loads, 166 refills; 0 bytes, 2651 cycles, 1647 instructions, 239 loads, 170 refills
//! - `hash.sha256.update`: 64 bytes, 7384 cycles, 5465 instructions, 782 loads, 252 refills; 256 bytes, 18208 cycles, 14669 instructions, 1907 loads, 324 refills; 1024 bytes, 61552 cycles, 51520 instructions, 6416 loads, 614 refills; 4096 bytes, 234736 cycles, 198784 instructions, 24416 loads, 1766 refills
//! - `hash.sha256.final`: 0 bytes, 7918 cycles, 5751 instructions, 831 loads, 314 refills; 0 bytes, 7881 cycles, 5728 instructions, 823 loads, 310 refills; 0 bytes, 11123 cycles, 8460 instructions, 1196 loads, 325 refills; 0 bytes, 7858 cycles, 5711 instructions, 819 loads, 309 refills
//! - `mem.alloc`: 64 bytes, 1730 cycles, 1033 instructions, 116 loads, 126 refills; 256 bytes, 1898 cycles, 1177 instructions, 116 loads, 138 refills; 1024 bytes, 2603 cycles, 1774 instructions, 122 loads, 189 refills; 4096 bytes, 5291 cycles, 4078 instructions, 122 loads, 381 refills
//! - `mem.free`: 0 bytes, 1868 cycles, 1078 instructions, 134 loads, 132 refills; 0 bytes, 1868 cycles, 1078 instructions, 134 loads, 132 refills; 0 bytes, 1883 cycles, 1092 instructions, 137 loads, 131 refills; 0 bytes, 1883 cycles, 1092 instructions, 137 loads, 131 refills
//! - `mem.copy`: 64 bytes, 2810 cycles, 1744 instructions, 240 loads, 202 refills; 256 bytes, 3362 cycles, 2152 instructions, 336 loads, 226 refills; 1024 bytes, 5618 cycles, 3819 instructions, 729 loads, 324 refills; 4096 bytes, 14450 cycles, 10347 instructions, 2265 loads, 708 refills
//! - `random.bytes`: 32 bytes, 2498 cycles, 1568 instructions, 166 loads, 183 refills; 256 bytes, 4696 cycles, 3430 instructions, 222 loads, 323 refills; 1024 bytes, 12280 cycles, 9849 instructions, 423 loads, 805 refills; 4000 bytes, 41482 cycles, 34587 instructions, 1167 loads, 2665 refills
//! - `kex.x25519mlkem768.keygen`: 0 bytes, 4264650 cycles, 3152514 instructions, 833092 loads, 80077 refills
//! - `kex.x25519mlkem768.finish`: 0 bytes, 4481605 cycles, 3323952 instructions, 869338 loads, 83602 refills
//! - `kex.p256.keygen`: 0 bytes, 7797786 cycles, 5646741 instructions, 1335848 loads, 61008 refills
//! - `kex.p256.finish`: 0 bytes, 7807074 cycles, 5653305 instructions, 1337518 loads, 61157 refills
//! - `hash.sha256.copy`: 0 bytes, 5481 cycles, 3532 instructions, 536 loads, 372 refills
//! - `hkdf.sha256.zero`: 0 bytes, 3757 cycles, 2279 instructions, 264 loads, 270 refills
//! - `hkdf.sha256.extract`: 0 bytes, 27098 cycles, 20915 instructions, 2861 loads, 720 refills; 0 bytes, 29974 cycles, 23414 instructions, 3169 loads, 745 refills
//! - `hkdf.sha256.expand`: 12 bytes, 21129 cycles, 15774 instructions, 2146 loads, 713 refills; 32 bytes, 20496 cycles, 15419 instructions, 2108 loads, 663 refills; 64 bytes, 30251 cycles, 23553 instructions, 3159 loads, 773 refills; 128 bytes, 49716 cycles, 39779 instructions, 5258 loads, 995 refills
//! - `hmac.sha256`: 64 bytes, 20057 cycles, 15879 instructions, 2179 loads, 447 refills; 256 bytes, 28095 cycles, 22965 instructions, 3115 loads, 470 refills; 1024 bytes, 59871 cycles, 51057 instructions, 6799 loads, 530 refills; 4000 bytes, 181773 cycles, 158812 instructions, 20940 loads, 763 refills
//! - `sig.ecdsa.p256.verify`: 0 bytes, 15458656 cycles, 11189123 instructions, 2626140 loads, 126183 refills
//! - `sig.rsa.sha256.verify`: 0 bytes, 5274244 cycles, 3843760 instructions, 543802 loads, 157703 refills
//! - `aead.chacha20poly1305.seal`: 64 bytes, 13429 cycles, 9271 instructions, 1583 loads, 632 refills; 256 bytes, 22414 cycles, 16291 instructions, 3098 loads, 797 refills; 1024 bytes, 58354 cycles, 44371 instructions, 9158 loads, 1457 refills; 4000 bytes, 198188 cycles, 153669 instructions, 32709 loads, 4013 refills
//! - `aead.chacha20poly1305.open`: 80 bytes, 13831 cycles, 9506 instructions, 1635 loads, 665 refills; 272 bytes, 22816 cycles, 16526 instructions, 3150 loads, 830 refills; 1040 bytes, 58756 cycles, 44606 instructions, 9210 loads, 1490 refills; 4016 bytes, 198590 cycles, 153904 instructions, 32761 loads, 4046 refills
//! - `hash.md5.init`: 0 bytes, 2876 cycles, 1856 instructions, 245 loads, 202 refills; 0 bytes, 2926 cycles, 1895 instructions, 248 loads, 206 refills
//! - `hash.md5.update`: 64 bytes, 4619 cycles, 3098 instructions, 418 loads, 272 refills; 256 bytes, 6970 cycles, 5202 instructions, 626 loads, 287 refills; 1024 bytes, 16174 cycles, 13470 instructions, 1430 loads, 347 refills; 4000 bytes, 51588 cycles, 45261 instructions, 4531 loads, 585 refills
//! - `hash.md5.copy`: 0 bytes, 5907 cycles, 3819 instructions, 563 loads, 409 refills
//! - `hash.md5.final`: 0 bytes, 6660 cycles, 4349 instructions, 554 loads, 422 refills; 0 bytes, 6692 cycles, 4370 instructions, 559 loads, 425 refills; 0 bytes, 7501 cycles, 5063 instructions, 622 loads, 431 refills; 0 bytes, 6701 cycles, 4375 instructions, 563 loads, 425 refills
//! - `hash.sha1.init`: 0 bytes, 3779 cycles, 2413 instructions, 326 loads, 265 refills; 0 bytes, 2867 cycles, 1853 instructions, 250 loads, 198 refills
//! - `hash.sha1.update`: 64 bytes, 5204 cycles, 3624 instructions, 590 loads, 253 refills; 256 bytes, 10539 cycles, 7992 instructions, 1335 loads, 307 refills; 1024 bytes, 31587 cycles, 25260 instructions, 4275 loads, 511 refills; 4000 bytes, 112393 cycles, 91547 instructions, 15564 loads, 1298 refills
//! - `hash.sha1.copy`: 0 bytes, 5842 cycles, 3773 instructions, 572 loads, 398 refills
//! - `hash.sha1.final`: 0 bytes, 7352 cycles, 5035 instructions, 723 loads, 412 refills; 0 bytes, 7305 cycles, 5010 instructions, 718 loads, 407 refills; 0 bytes, 9096 cycles, 6454 instructions, 956 loads, 429 refills; 0 bytes, 7282 cycles, 4993 instructions, 714 loads, 406 refills
//! - `kex.rsa.wrap`: 0 bytes, 1555565 cycles, 1120242 instructions, 178131 loads, 53251 refills
//! - `sig.rsa.sha1.verify`: 0 bytes, 1548340 cycles, 1114666 instructions, 177277 loads, 52948 refills
//! - `prf.tls10`: 12 bytes, 56614 cycles, 42757 instructions, 6129 loads, 1622 refills; 48 bytes, 120492 cycles, 92249 instructions, 13359 loads, 3012 refills; 64 bytes, 152838 cycles, 117187 instructions, 16992 loads, 3735 refills; 104 bytes, 226909 cycles, 174698 instructions, 25052 loads, 5309 refills
//! - `prf.tls10.out`: 12 bytes, 54587 cycles, 41422 instructions, 6025 loads, 1468 refills; 48 bytes, 117674 cycles, 90394 instructions, 13118 loads, 2803 refills; 64 bytes, 149128 cycles, 114802 instructions, 16663 loads, 3464 refills; 104 bytes, 224384 cycles, 173103 instructions, 24798 loads, 5133 refills
//! - `hmac.md5`: 64 bytes, 10081 cycles, 7350 instructions, 897 loads, 424 refills; 256 bytes, 12476 cycles, 9480 instructions, 1113 loads, 447 refills; 1024 bytes, 21693 cycles, 17758 instructions, 1920 loads, 507 refills; 4000 bytes, 57056 cycles, 49511 instructions, 5018 loads, 740 refills
//! - `cipher.rc4.init`: 0 bytes, 12807 cycles, 8822 instructions, 1419 loads, 758 refills
//! - `cipher.rc4.apply`: 64 bytes, 6597 cycles, 4554 instructions, 870 loads, 329 refills; 256 bytes, 11528 cycles, 8155 instructions, 1944 loads, 409 refills; 1024 bytes, 30824 cycles, 22267 instructions, 6168 loads, 697 refills; 4000 bytes, 105596 cycles, 76951 instructions, 22536 loads, 1813 refills

pub const MEASURED: &[(&str, u32, u32, u32)] = &[
    ("hash.sha256.init", 1, 2642, 0),
    ("hash.sha256.update", 1, 3785, 14435),
    ("hash.sha256.final", 1, 8695, 0),
    ("mem.alloc", 1, 1680, 226),
    ("mem.free", 1, 1876, 0),
    ("mem.copy", 1, 2635, 739),
    ("random.bytes", 1, 2193, 2515),
    ("kex.x25519mlkem768.keygen", 1, 4264650, 0),
    ("kex.x25519mlkem768.finish", 1, 4481605, 0),
    ("kex.p256.keygen", 1, 7797786, 0),
    ("kex.p256.finish", 1, 7807074, 0),
    ("hash.sha256.copy", 1, 5481, 0),
    ("hkdf.sha256.zero", 1, 3757, 0),
    ("hkdf.sha256.extract", 1, 28536, 0),
    ("hkdf.sha256.expand", 1, 14852, 67454),
    ("hmac.sha256", 1, 17595, 10511),
    ("sig.ecdsa.p256.verify", 1, 15458656, 0),
    ("sig.rsa.sha256.verify", 1, 5274244, 0),
    ("aead.chacha20poly1305.seal", 1, 10374, 12019),
    ("aead.chacha20poly1305.open", 1, 10024, 12019),
    ("hash.md5.init", 1, 2901, 0),
    ("hash.md5.update", 1, 3908, 3052),
    ("hash.md5.copy", 1, 5907, 0),
    ("hash.md5.final", 1, 6889, 0),
    ("hash.sha1.init", 1, 3323, 0),
    ("hash.sha1.update", 1, 3573, 6967),
    ("hash.sha1.copy", 1, 5842, 0),
    ("hash.sha1.final", 1, 7759, 0),
    ("kex.rsa.wrap", 1, 1555565, 0),
    ("sig.rsa.sha1.verify", 1, 1548340, 0),
    ("prf.tls10", 1, 33383, 475309),
    ("prf.tls10.out", 1, 30979, 473662),
    ("hmac.md5", 1, 9403, 3051),
    ("cipher.rc4.init", 1, 12807, 0),
    ("cipher.rc4.apply", 1, 5051, 6435),
];
