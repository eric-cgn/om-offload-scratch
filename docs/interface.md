# The interface

**Status:** Draft for discussion. Implemented by `mac/`.

This is the interface that a Mac program uses. The other documents and the code follow it. [Design](design.md) explains the reasons behind it.

## The model

- A program opens a context on a device. The context owns the program's device memory, streams, events, modules and functions. Closing it frees them.
- A stream is an ordered queue of steps. One step runs at a time, in the order the program queued them. Different streams take turns.
- A step is a copy or a launch. A copy moves bytes between the Mac and device memory, and the device's firmware does it. A launch runs one kernel once. A built-in is a kernel in the device's firmware. A kernel takes its arguments, works on device memory and returns a status.
- A kernel never talks to the Mac while it runs. Work that continues over many launches keeps its state in device memory.
- A launch carries only its arguments across the bus. Allocating, freeing and copying within device memory are launches of [built-ins](built-ins.md).

## The calls

| Call | What it does | Does it wait? |
| --- | --- | --- |
| `OMOpenContext`, `OMCreateStream`, `OMLoadModule`, `OMGetFunction`, `OMGetBuiltin` | Set up | Yes, once each |
| `OMMemAlloc`, `OMMemFree` | Allocate and free device memory | No |
| `OMCopyToDevice`, `OMCopyFromDevice` | Move data of any size | No |
| `OMCopyFromDevice2D` | Move a rectangle of rows from the device | No |
| `OMLaunch` | Run a kernel or a built-in once | No |
| `OMEventRecord` | Mark a point on a stream | No |
| `OMEventFree` | Free an event | No |
| `OMStreamWaitEvent` | Make one stream wait for another's event | No |
| `OMEventQuery` | Ask whether an event has happened | No |
| `OMEventWait`, `OMStreamWait` | Wait for the device | Yes |

```c
OSErr OMMemAlloc(OMStreamRef stream, long size, OMMem *mem);
OSErr OMMemFree(OMStreamRef stream, OMMem mem);
OSErr OMCopyToDevice(OMStreamRef stream, OMMem dst, long offset, const void *src, long length);
OSErr OMCopyFromDevice(OMStreamRef stream, void *dst, OMMem src, long offset, long length);
OSErr OMCopyFromDevice2D(OMStreamRef stream, void *dst, long dstRowBytes, OMMem src, long offset,
                         long srcRowBytes, long width, long height);
OSErr OMLaunch(OMStreamRef stream, OMFunctionRef function,
               const void *args, long argLength, OMMem *created);
OSErr OMEventRecord(OMStreamRef stream, OMEvent *event);
OSErr OMEventFree(OMEvent event);
OSErr OMStreamWaitEvent(OMStreamRef stream, OMEvent event);
OSErr OMEventQuery(OMEvent event, Boolean *happened);
OSErr OMEventWait(OMEvent event, long timeout);
OSErr OMStreamWait(OMStreamRef stream, long timeout);
```

Timeouts are in ticks.

`OMCopyFromDevice2D` copies `height` rows of `width` bytes. The rows start `srcRowBytes` apart in device memory and `dstRowBytes` apart in the Mac's memory, and the bytes between them are not changed. A program can use it to copy a picture into screen memory.

`created` receives the handle of device memory that the kernel or built-in makes, such as the state from `hash.sha256.init`. It is NULL when there is none.

## The rules

1. A launch carries at most 4096 bytes of arguments. The limit is the same on every device. A larger launch fails with `omErrTooBig`, and nothing splits it.
2. Every number on the wire is big-endian, so a Mac program passes its arguments as a plain struct. The device hands them to a loaded kernel unchanged, and the kernel swaps the numbers it reads. The same goes for copied data. The device swaps a built-in's arguments itself.
3. A copy takes any length. The driver divides it to fit the bus, and the program doesn't see that.
4. Each function takes its arguments in one form. A function that works on bulk data takes a memory handle, an offset and a length.
5. Handles come back at once, before the device has done the work. A program can use a new handle in the next step it queues.
6. When `OMCopyToDevice` returns, the program may reuse its buffer. After `OMCopyFromDevice`, the buffer must stay in place until a wait or a query says the copy is done.
7. When a step fails, the steps queued after it on that stream do not run. The next wait or query on the stream returns the error, and then the stream can be used again.
8. `OMMemFree` frees any memory the program has a handle to, and clears it first when it holds a secret. `OMEventFree` frees an event. Steps already queued that wait for the event still see it happen.
9. When the device has no room for another step, the call holds until there is room.

A kernel can allocate device memory whenever it needs some. The memory belongs to the program's context, not to the launch or the stream. It lasts until a kernel or the program frees it, or the context closes. A kernel can store a handle in device memory for a later kernel, or for the program to copy back. A pointer from `env->mem` is good only until the kernel returns, so it stores handles and never pointers.

A kernel calls a built-in with ordinary values in the processor's own byte order. [The kernel ABI](kernel-abi-tv6m.md) defines that call. A program launches a built-in like any other kernel, and nothing has to be loaded first. A program that uses only built-ins therefore runs on any device that has them, whatever its processor.

## Hashing a file

The built-ins this example uses:

```
hash.sha256.init() -> mem<hash.sha256.state>
hash.sha256.update(mem<hash.sha256.state> state, mem data, u32 offset, u32 length)
hash.sha256.final(mem<hash.sha256.state> state, mem out, u32 offset)
```

`OMBuiltins.h` has a struct for each built-in's arguments, with the fields in the same order.

```c
typedef struct { OMMem state, data; unsigned long offset, length; } OMSha256UpdateArgs;
typedef struct { OMMem state, out; unsigned long offset; } OMSha256FinalArgs;
```

The program queues every step and waits once, at the end.

```c
OMSha256UpdateArgs update;
OMSha256FinalArgs  final;
OMMem buf, out, state;

OMMemAlloc(stream, bufferSize, &buf);
OMMemAlloc(stream, 32, &out);
OMLaunch(stream, sha256Init, NULL, 0, &state);

update.state  = state;
update.data   = buf;
update.offset = 0;
while (/* read the next piece of the file into data */) {
    update.length = length;
    OMCopyToDevice(stream, buf, 0, data, length);
    OMLaunch(stream, sha256Update, &update, sizeof update, NULL);
}

final.state  = state;
final.out    = out;
final.offset = 0;
OMLaunch(stream, sha256Final, &final, sizeof final, NULL);
OMCopyFromDevice(stream, digest, out, 0, 32);
OMMemFree(stream, buf);
OMMemFree(stream, out);
err = OMStreamWait(stream, timeout);
```

`final` writes the digest to `out` and frees the state. The launch copies its arguments, so the program can change `update` for the next piece right away. If any step fails, the wait returns its error and the digest isn't valid.

## A kernel of your own

This kernel turns 8-bit gray pixels into 1-bit black and white. The program and the kernel share the struct in one header.

```c
/* Threshold.h */
typedef struct {
    OM_U32 pixels, bits;       /* device memory, in and out */
    OM_U32 width, height;      /* width is a multiple of 8 */
    OM_U16 level;              /* a darker pixel than this is black */
    OM_U16 unused;
} ThresholdArgs;
```

The Mac fills it in and launches the kernel.

```c
ThresholdArgs a;
a.pixels = gray;
a.bits   = screen;
a.width  = 512;
a.height = 342;
a.level  = 128;
a.unused = 0;
OMCopyToDevice(stream, gray, 0, pixels, 512L * 342);
OMLaunch(stream, threshold, &a, sizeof a, NULL);
OMCopyFromDevice(stream, bits, screen, 0, 64L * 342);
err = OMStreamWait(stream, timeout);
```

The kernel swaps the numbers as it reads them. Pixels are single bytes, so they need no swapping.

```c
int32_t threshold(const om_env *env, void *params, uint32_t length)
{
    const ThresholdArgs *a = params;
    uint32_t inSize, outSize, x, y;
    uint32_t width = om_be32(a->width), height = om_be32(a->height);
    uint16_t level = om_be16(a->level);
    const uint8_t *in = env->mem(om_be32(a->pixels), &inSize);
    uint8_t *out = env->mem(om_be32(a->bits), &outSize);

    if (length != sizeof *a || !in || !out || (width & 7) ||
        (uint64_t)width * height > inSize || (uint64_t)width / 8 * height > outSize)
        return OM_ERR_BAD_PARAM;
    for (y = 0; y < height; y++)
        for (x = 0; x < width; x += 8, in += 8) {
            uint8_t bits = 0, i;
            for (i = 0; i < 8; i++)
                bits = bits << 1 | (in[i] < level);
            *out++ = bits;
        }
    return 0;
}
```

## A steady pipeline

A program that plays sound or holds a connection open keeps two or more buffers in flight. For each one it queues the copy in, the launch and the copy out, and then records an event. It refills whichever buffer's event happens first, and frees that event.

```c
/* Fill one buffer and queue its work. */
OMCopyToDevice(stream, b->in, 0, b->data, b->length);
OMLaunch(stream, decode, &b->args, sizeof b->args, NULL);
OMCopyFromDevice(stream, b->sound, b->out, 0, SOUND_SIZE);
OMEventRecord(stream, &b->done);

/* In the event loop, without waiting. */
err = OMEventQuery(b->done, &happened);
if (err == noErr && happened) {
    OMEventFree(b->done);
    play(b->sound);
}
```

The query returns at once, so the program can handle events in between.
