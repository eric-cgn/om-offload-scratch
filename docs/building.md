# Building and testing

Every command runs from the top of the repository unless it says otherwise. Each part builds in a Docker container. The emulator's patch expects this repository in a folder named `om-offload`:

```sh
git clone https://github.com/eric-cgn/om-offload-scratch.git om-offload
```

These steps have not been followed from a clean checkout.

If Docker's own disk is full, give a container a cargo home on the Mac's disk. Add `-v "$HOME/om-cargo":/cargo -e CARGO_HOME=/cargo` to any `docker run` line below that starts `rust:1`.

## The runtime

`runtime/` is the Rust crate that every device carries. It has no transport of its own, so its tests play the part of a Mac.

```sh
docker run --rm -v "$PWD":/om -w /om/runtime rust:1 cargo test --features stand-in
```

The `stand-in` feature turns on the tests that use a stand-in executor. `copies.rs` is one of them. Add `period` to the features to build and run the tests of the period built-ins too. The handshake tests in `tls_device.rs` and `tls_handshake.rs` talk to real OpenSSL servers, so they run only after `runtime/tests/run-handshakes.sh` has started those servers.

To check that the crate builds for a device, build the library for an ARM target. The `rust:1` image needs the target added first.

```sh
docker run --rm -v "$PWD":/om -w /om/runtime rust:1 sh -c \
  'rustup target add thumbv8m.main-none-eabihf && cargo build --lib --target thumbv8m.main-none-eabihf'
```

## The kernels

`kernels/` holds the C kernels for ARMv6-M. `kernels/build.sh` builds them in a container with `arm-none-eabi-gcc` and writes the modules to `kernels/build/`. The build also runs `tools/ommod.py`, which turns each ELF file into a module.

```sh
kernels/build.sh
```

The H.263 decoder in `kernels/h263/` is written in Rust and has a script of its own. The example programs decode a raw H.263 file with it. `film` runs on the host, and `h263_kernel` in `runtime/` runs the module in the device's processor model and reports the time of each picture.

```sh
kernels/h263/build.sh
```

The runtime's tests and the Mac programs load these modules, and the built files are committed. Run the script again after a change to `kernels/` or `tools/ommod.py`, and commit the new `.omm` files.

## The built-in structs for the Mac

`mac/OmLib/OMBuiltins.h` has a C struct for each built-in. It comes from the schemas in the runtime, and the `builtins_header` test fails when the two differ. Make the file again with the period built-ins included.

```sh
tools/genbuiltins.sh
```

## The measured costs

`runtime/src/costs.rs` holds an estimate of the cycles each built-in costs on an RP2350. `tools/calibrate` makes it. The tool builds firmware for a Cortex-M33, counts the instructions of each built-in in an emulated core and writes the file.

```sh
tools/calibrate/run.sh
```

The emulator's build needs cmake and libclang, and the `rust:1` image has neither. Set `CMAKE_DIR` to an unpacked cmake release and `CLANG_ROOT` to a folder with libclang and LLVM unpacked under `usr/lib`. Set `CARGO_HOME_DIR` to use a cargo home on the Mac's disk. The script's comments describe each one.

The copies between the Mac and the device are not built-ins, so the tool doesn't measure them. Their costs are two constants in `runtime/src/builtins.rs`.

## The Mac programs

The Mac programs build with Retro68 in a container that is pinned by digest. The first build pulls the image, which is large. The scripts that make disk images need a Python with `machfs` and `macresources` installed. Set `OM_PYTHON` to its path.

```sh
mac/build.sh
```

This builds the Offload Manager, Offload Monitor, SHA-256 Demo, OmBench and CopyTest into `mac/build/`. It also writes `mac/Offload.dsk`, an 800K floppy with the manager, the monitor and the demo. The call kernel, which this version of the code loads to launch built-ins, comes from `kernels/build/`. Set `OM_KERNELS` to use another folder.

To make a startup disk for the emulator, give a System 6 startup disk image to `make-test-disk.sh`. The script leaves the image alone and writes a new one with the manager in its System Folder.

```sh
mac/make-test-disk.sh SYSTEM.dsk OUT.dsk [FILE.bin...]
```

The other programs have scripts of their own. Each one runs the same container and writes into its own `build/` folder.

| Program | Command | Result |
| --- | --- | --- |
| OmTest, which talks to the device without the manager | `mac/OmTest/build.sh` | `mac/OmTest/OmTest.dsk` |
| OmTls, a TLS 1.3 handshake on the device | `mac/OmTls/build.sh` | `mac/OmTls/build/OmTls.bin` |
| HttpsDemo, a TLS 1.3 fetch through Om | `mac/HttpsDemo/build.sh` | `mac/HttpsDemo/build/HttpsDemo.bin` |
| H.263 Offload, a QuickTime extension | `mac/H263Codec/build.sh` | `mac/H263Codec/build/H.263 Offload.bin` |
| MoviePlay, a small movie player | `mac/MoviePlay/build.sh` | `mac/MoviePlay/build/MoviePlay.bin` |
| TlsBench, the host-side crypto for comparison | `mac/TlsBench/build.sh` | `mac/TlsBench/TlsBench.dsk` |

H.263 Offload and MoviePlay need a Retro68 image with Apple's Universal Interfaces, which this repository doesn't include. The [H.263 demo](../h263-demo/README.md#building-it) explains their settings. TlsBench fetches third-party code first. `mac/TlsBench/fetch.sh` does that.

## The emulator

The simulated device is a patch to the [Snow emulator](https://github.com/twvd/snow), which has an MIT license. The patch applies to commit `8e6938ea`. The checkout has to sit beside this repository, because it reads the runtime and the call kernel from `../om-offload`.

```sh
cd ..
git clone https://github.com/twvd/snow.git
cd snow
git checkout 8e6938eaa1e8da3c7f35b35f7ef39a135804504a
git apply ../om-offload/emulator/snow-offload.patch
cargo test -p snow_core --features offload offload
cargo build --release -p snow_frontend_egui
```

Snow needs the ALSA and udev development packages. On a Mac, build in a container that has them, and run it there or on a Linux computer.

The first command runs the device's tests. The second writes `target/release/snowemu`. The `offload` feature is on by default in the frontend.

To use the device, add it to a workspace file next to the disk it serves. This workspace boots a 1 MB Macintosh Plus from `disk.hfv` and puts the device at SCSI ID 3. The `Offload` block sets the device. An empty block gives the smallest device. The second block here is the larger one, with a 512-byte blind block and transfers of 16384 bytes.

```json
{"rom_path": "plus.rom", "model": "Plus", "viewport_scale": 1.0,
 "init_args": {"audio_disabled": true, "ram_size": 1048576},
 "floppy_images": [],
 "devices": [
   {"bus": "HD20", "slot": "1", "model": "Hd20", "function": {"HardDisk": {"media": "disk.hfv"}}},
   {"bus": "SCSI", "slot": "3", "model": "OffloadScsiDevice",
    "function": {"Offload": {"clock_hz": 150000000, "block_size": 512, "max_send": 16384, "max_receive": 16384}}}]}
```

Start it with `snowemu workspace.snoww`. The disk needs a System 6 startup, the Offload Manager in its System Folder and a program to run. `mac/make-test-disk.sh` makes such a disk image for a floppy, and `mac/make-hd.sh SYSTEM.dsk OUT.hfv` makes the 8 MB hard disk image that the workspace above uses.

## Checking a change on the emulator

A change to the wire format touches all four parts. Test it in this order.

1. Run the runtime's tests.
2. Run `kernels/build.sh` when a kernel changed, and run `tools/genbuiltins.sh` when a schema changed.
3. Run Snow's device tests, then build `snowemu`.
4. Build the Mac programs, boot the emulated Plus at both device settings and run OmTest, CopyTest, SHA-256 Demo, OmBench and OmTls.

OmTest prints one line for each check and a total at the end. OmBench and OmTls write a CSV file to the disk they run from.
