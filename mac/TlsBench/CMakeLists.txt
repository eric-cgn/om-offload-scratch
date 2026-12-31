cmake_minimum_required(VERSION 3.13)
project(TlsBench C)

# Compile for speed. The 68000 has a 16-bit multiply and no 32-bit one, so no -m68020 here.
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -m68000 -O2 -Wall -Wno-pointer-sign")
set(CMAKE_C_FLAGS_RELEASE "-O2")

set(BEAR ${CMAKE_SOURCE_DIR}/third_party/bearssl)
set(MLK ${CMAKE_SOURCE_DIR}/third_party/mlkem-native)
set(MBED ${CMAKE_SOURCE_DIR}/third_party/mbedtls)

# The parts of BearSSL that the benchmarks call
file(GLOB BEAR_SRC
	${BEAR}/src/codec/*.c ${BEAR}/src/ec/*.c ${BEAR}/src/hash/*.c ${BEAR}/src/int/*.c
	${BEAR}/src/kdf/*.c ${BEAR}/src/mac/*.c ${BEAR}/src/rsa/*.c ${BEAR}/src/symcipher/*.c
	${BEAR}/src/settings.c)
# Leave out what the benchmarks never reach: AES, DES, the 31-bit and 62-bit code, signing and
# the x86 and POWER code
list(FILTER BEAR_SRC EXCLUDE REGEX "(aes_|des_|x86ni|sse2|pwr8|/i31_|i62|_i31|_m31|_m62|_m64|ctmulq|_sign|ghash|sha2big|shake|rsa_i32|rsa_i62|rsa_i31|_priv|_pss|_oaep|rsa_default|ec_all|ec_default|ec_prime_i31|ecdsa_default|ec_c25519_m62|ec_c25519_m64|ec_p256_m62|ec_p256_m64|poly1305_ctmul\\.c|rsa_pkcs1_sig_pad|chacha20_sse2|aes)")
list(APPEND BEAR_SRC ${BEAR}/src/ssl/prf.c ${BEAR}/src/ssl/prf_md5sha1.c)
set_source_files_properties(${BEAR_SRC} PROPERTIES COMPILE_FLAGS "-I${BEAR}/src -I${BEAR}/inc")

# Each library, and each part of BearSSL, has its own optimization flags. build.sh takes them
# from the environment, and the defaults below are the fastest ones that the benchmark found. It tried -O2, -O3 and
# -O3 -funroll-loops on every part, and RC4 stays at -O2 because its 16K run was fastest there.
set(OPT_BEAR_HASH "-O3" CACHE STRING "Flags for BearSSL hashes, HMAC, HKDF and the PRF")
set(OPT_BEAR_SYM "-O3" CACHE STRING "Flags for BearSSL ChaCha20 and Poly1305")
set(OPT_BEAR_BIG "-O3 -funroll-loops" CACHE STRING "Flags for BearSSL big integers, curves and RSA")
set(OPT_MLK "-O3 -funroll-loops" CACHE STRING "Flags for mlkem-native")
set(OPT_MBED "-O2" CACHE STRING "Flags for Mbed TLS RC4")
# BearSSL's own option for CPUs with a slow multiply, which makes the m15 curves use Karatsuba
set(SLOW_MUL15_C25519 OFF CACHE BOOL "Build ec_c25519_m15.c with BR_SLOW_MUL15")
set(SLOW_MUL15_P256 OFF CACHE BOOL "Build ec_p256_m15.c with BR_SLOW_MUL15")
if(SLOW_MUL15_C25519)
	set_property(SOURCE ${BEAR}/src/ec/ec_c25519_m15.c APPEND_STRING PROPERTY COMPILE_FLAGS " -DBR_SLOW_MUL15=1")
endif()
if(SLOW_MUL15_P256)
	set_property(SOURCE ${BEAR}/src/ec/ec_p256_m15.c APPEND_STRING PROPERTY COMPILE_FLAGS " -DBR_SLOW_MUL15=1")
endif()
foreach(f ${BEAR_SRC})
	if(f MATCHES "/src/(hash|mac|kdf|ssl|codec)/")
		set(opt ${OPT_BEAR_HASH})
	elseif(f MATCHES "/src/symcipher/")
		set(opt ${OPT_BEAR_SYM})
	else()
		set(opt ${OPT_BEAR_BIG})
	endif()
	set_property(SOURCE ${f} APPEND_STRING PROPERTY COMPILE_FLAGS " ${opt}")
endforeach()

set(MLK_SRC ${MLK}/mlkem/mlkem_native.c)
set_source_files_properties(${MLK_SRC} PROPERTIES COMPILE_FLAGS "-I${MLK}/mlkem -std=c99 ${OPT_MLK}")

set(MBED_SRC ${MBED}/library/arc4.c ${MBED}/library/platform_util.c)
set_source_files_properties(${MBED_SRC} PROPERTIES COMPILE_FLAGS
	"-I${MBED}/include -I${MBED}/library ${OPT_MBED} -DMBEDTLS_CONFIG_FILE=\\\"${CMAKE_SOURCE_DIR}/tlsbench_mbedtls_config.h\\\"")

# The same SHA-256 build as OmBench: -O3 and the inline assembly for the rotates
set_source_files_properties(Sha256Class.c PROPERTIES COMPILE_FLAGS "-I${BEAR}/inc -O3 -DSHA_ASM_ROTATE=1")

include_directories(${BEAR}/inc ${MLK}/mlkem ${MBED}/include)
add_application(TlsBench TlsBench.c Ops.c Sha256Class.c kat.c ${BEAR_SRC} ${MLK_SRC} ${MBED_SRC} TlsBench.r CREATOR "TlsB")
