# Decoding H.263 video in a kernel

An emulated LC II plays H.263 video at 24 pictures a second when a simulated RP2350 decodes it. With Apple's decoder on the 68030, the same file plays at 0.1.

**The device's firmware contains no video code.** The decoder is a [kernel](../kernels/h263/src) that a developer wrote and compiled separately. It ships inside a [QuickTime extension](../mac/H263Codec/H263Codec.c), which loads it into the device when a movie opens. It calls no [built-in functions](../docs/built-ins.md).

A developer can add a new kind of work this way without changing the firmware, the Offload Manager or the hardware. The device only has to run the kernel's architecture and have enough memory for it.

[![The same H.263 movie on an emulated LC II after 30 seconds. With RP2350 offload it plays at 24 pictures a second. The 68030 alone shows 0.1 a second.](h263-comparison.png)](h263-comparison.mp4)

The [video](h263-comparison.mp4) shows 30 seconds of *Big Buck Bunny* in real time. Both sides play the same file in the same program, at 176 × 144 in 256 colors.

| Emulated 16 MHz LC II, QuickTime 4.0.3 | Pictures a second |
|---|---|
| RP2350 offload | 24, which is every picture |
| 68030 alone, with Apple's H.263 decoder | 0.1 |

**These results are simulated.** The Mac is a Macintosh LC II, emulated by [Snow](https://github.com/twvd/snow) at its stock speed. The RP2350's times are estimates for a 150 MHz part. Nothing has run on hardware.

## Fairness

- **Apple's decoder.** The 68030 takes about 1.4 seconds to decode one picture, so it could show 0.7 a second if it skipped none. QuickTime skips pictures to keep time, and each one it shows depends on those before it. That lowers the rate to 0.1. The recording starts after the decoder has set itself up, which took up to 23 seconds.
- **The player.** [`MoviePlay`](../mac/MoviePlay/MoviePlay.c) is a small program written for this test. It makes only QuickTime calls and gives QuickTime all of the Mac's time. Apple's MoviePlayer 2.5 showed 7 to 9 pictures a second with offloading, because it leaves QuickTime less time.
- **The movie file.** FFmpeg puts all of a silent movie in one chunk, and QuickTime then pauses while it reads. [`make-movie.py`](make-movie.py) divides the file into chunks of 12 pictures. Both sides use that file.

## How it works

1. The extension is a standard QuickTime image decompressor for H.263. QuickTime prefers it to Apple's because it reports a faster speed.
2. When a movie opens, the extension loads its kernel module with `OMLoadModule`. The module is 36,864 bytes of ARMv6-M code.
3. For each picture, the extension copies the compressed data to the device and launches the kernel. The kernel decodes the picture and converts it to the 256 system colors.
4. `OMCopyFromDevice2D` copies the pixels straight to the screen.

The Mac reads each picture while the device decodes the next one. At 24 pictures a second, there are 41.7 ms for each. The kernel takes 15.7 ms on average and 28.6 ms at most. The Mac spends about 3 ms sending the data and 24 ms reading the pixels.

The kernel is about 800 lines of Rust in [`kernels/h263`](../kernels/h263/src). The extension is [one C file](../mac/H263Codec/H263Codec.c). With no device, the extension reports an error, and QuickTime uses Apple's decoder.

## The device during playback

![The movie playing above the Offload Monitor. The monitor lists MoviePlay with 2 modules, 125,968 bytes of device memory and 9 steps queued. The device is 36% busy and handles 158 commands a second.](monitor.png)

The Offload Monitor desk accessory shows the device's work while the movie plays. One module is the decoder, and the memory is what the decoder uses. The other is the Offload Manager's 140-byte call kernel. `OMMemAlloc` uses it to run the memory built-ins, which the Offload Manager needs on every device.

The monitor needs time from the Mac, so this picture was taken with MoviePlay sharing time with other programs. Playback then drops to about 12 pictures a second with the monitor open, and about 14 with it closed. The 24 a second above is with MoviePlay keeping all of the Mac's time.

## File size

These are the sizes of the whole film, 9:56 without sound, at the same picture size and rate. FFmpeg made all of them. QuickTime 4 has a decoder for each format.

| Format | Size | Quality (PSNR) |
|---|---|---|
| Sorenson Video | 13.2 MB | 35.6 dB |
| H.263 | 13.8 MB | 38.8 dB |
| Cinepak | 49.0 MB | 38.6 dB |
| Apple Video | 195.8 MB | 36.9 dB |

## Limits

- The kernel decodes baseline H.263 at 128 × 96, 176 × 144 and 352 × 288, without the optional modes. Only 176 × 144 has been played.
- The movie has no sound.
- The device's transfer limit was 36,864 bytes, so a picture crosses the bus in one transfer.
- The decoder, one picture and the compressed data take about 126K of device memory, besides the module.
- The whole film has not been played from start to end.
- Only QuickTime 4.0.3 on System 7.5.5 was tested.

## Building it

Build the Offload Manager and the emulator as [Building and testing](../docs/building.md) describes. The extension and the player need Retro68 with Apple's Universal Interfaces, which this repository doesn't include.

```sh
kernels/h263/build.sh
OM_RETRO68=your-retro68-image mac/H263Codec/build.sh
OM_RETRO68=your-retro68-image mac/MoviePlay/build.sh
```

Put `H.263 Offload` in the Extensions folder and the Offload Manager in the Control Panels folder. Set the device's `max_receive` to 36864. These commands make the movie from Blender's 640 × 360 file:

```sh
ffmpeg -ss 40 -t 32 -i BigBuckBunny_640x360.m4v -an \
  -vf "scale=176:99:flags=area,pad=176:144:0:22:black,setsar=1" -r 24 -c:v h263 -q:v 4 -g 24 \
  -video_track_timescale 600 -movie_timescale 600 -use_editlist 0 Bunny.mov
python3 h263-demo/make-movie.py Bunny.mov Bunny.bin
```

Open the movie in MoviePlay and press the space bar. Press S instead to share time with other programs, so the Offload Monitor can update.

## Credits

*Big Buck Bunny* is © 2008 Blender Foundation, [peach.blender.org](https://peach.blender.org), under the [Creative Commons Attribution 3.0](https://creativecommons.org/licenses/by/3.0/) license. The excerpt here was scaled, recompressed and recorded from the emulator's screen.
