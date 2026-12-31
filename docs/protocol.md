# Offload Device Protocol

**Status:** Draft for discussion. Runtime version 0.6. The code in this repository implements version 0.5, which launches built-ins through a call kernel that the Mac loads. Neither version has run on hardware.

## Abstract

This document specifies the protocol between a host computer and a coprocessor. The host queues copies and kernel launches on ordered streams. The device executes them and returns data and errors when the host asks. The protocol does not depend on how the two are connected. A separate *binding* defines how its requests and messages cross a particular bus or network.

The programming interface, the contents of a module image, the kernel ABI and the built-in functions are specified elsewhere and referenced where needed.

## 1. Introduction

### 1.1. Requirements language

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be interpreted as described in [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119).

### 1.2. Terminology

| Term | Definition |
|------|------------|
| Host | The computer that queues work. In practice this is the driver inside the Offload Manager. |
| Device | The coprocessor. |
| Binding | A specification of how this protocol is carried over one transport. |
| Batch | One or more requests that the host delivers together. |
| Message | A reply, or data from a copy out. |
| Context | A program's allocation of device resources: memory, streams, events, modules and functions. |
| Stream | An ordered queue of steps. |
| Step | A copy in, a copy out, a launch, a record of an event or a wait for an event. |
| Management call | Any call that is not a step. |
| Kernel | A function in a module that the host loaded. |
| Built-in | An optional function in the device's firmware, identified by name and version. |
| Handle | A 32-bit number that names a block of device memory within a context. |

### 1.3. Conventions

All integers are unsigned and big-endian unless stated otherwise. Offsets count bytes from 0. A Pascal string is a length byte followed by that many bytes. Sizes in tables are in bytes.

## 2. Requests and messages

### 2.1. Requests

A batch is one or more requests, one after another. Each has this layout:

| Offset | Size | Field |
|--------|------|-------|
| 0 | 2 | Call |
| 2 | 2 | Flags |
| 4 | 4 | Context |
| 8 | 4 | Request number |
| 12 | 4 | Stream |
| 16 | 4 | Payload length |
| 20 | variable | Payload |

The next request starts at the byte after the payload. The host chooses the request number, and the device returns it in every message that concerns the request. The host SHOULD set Flags and any field that a call does not use to 0. The device MUST ignore them.

The device MUST accept a batch of 4124 bytes. That is the largest single launch: a 20-byte header, an 8-byte launch prefix and 4096 bytes of arguments. It MAY accept more, and it reports its limit as `maxSend` (Section 5.1). The host divides a longer copy into several requests.

The device MUST refuse an entire batch, and MUST NOT execute any part of it, if the batch is shorter than one header, is longer than `maxSend`, or has headers that do not account for exactly the bytes delivered.

### 2.2. Messages

| Offset | Size | Field |
|--------|------|-------|
| 0 | 2 | Kind: 1 is a reply, 2 is copy data |
| 2 | 2 | Status, a signed `OSErr` |
| 4 | 4 | Request number |
| 8 | 4 | Payload length |
| 12 | variable | Payload |

The device queues messages in the order they are ready and MUST deliver them in that order. It MUST be able to deliver a message with a 4096-byte payload. It MUST NOT produce a message that does not fit in `maxReceive`.

### 2.3. Flow control

A queued step occupies device memory: its arguments or copy data, plus 32 bytes. The device MUST refuse a step that would leave less than 1024 bytes free.

When it refuses a step for this reason, the device accepts the requests that precede that step in the batch and refuses that step and all that follow. It reports the number of requests accepted. The host sends the remaining requests again. No request is lost or executed twice.

This is distinct from refusing a malformed batch, and the binding MUST let the host tell the two apart.

### 2.4. Requirements for a binding

A binding MUST define:

1. How the host finds a device, recognizes that it implements this protocol and reads its runtime version.
2. How a batch is delivered. Delivery MUST be reliable, and batches MUST arrive in the order they were sent.
3. How the host collects messages, and how it learns that none is ready.
4. How the device reports a malformed batch.
5. How the device reports the number of requests accepted, when it is out of room.
6. What framing, if any, counts toward `maxReceive`.
7. The security properties of the transport.

A binding MUST NOT change the layout of a request or a message, or the meaning of a call.

| Binding | Status |
|---------|--------|
| [SCSI](scsi-binding.md) | Draft, implemented on an emulated system |

## 3. Execution model

### 3.1. Streams

The device executes the steps of one stream one at a time, in the order they arrived. Steps on different streams MAY be interleaved in any order.

A step that succeeds produces no message, except for the data of a copy out. A management call produces exactly one reply.

### 3.2. Errors

When a step fails, the device records its status and request number as the stream's error. Until the error is cleared, the device discards every step queued on that stream. A discarded record step still causes its event to occur, so that waits on other streams end.

Query stream and Read event return the error and clear it. Only the first error is kept.

A step that names a context or stream that does not exist produces a reply with the status, because there is no stream to hold the error.

### 3.3. Device memory

A block is 1 to 1048576 bytes. Its handle is nonzero and unique within its context.

- The host chooses the handle for memory that its launches create. It MUST NOT set the top bit.
- The device chooses the handle for memory that a kernel allocates with `mem_alloc`. It MUST set the top bit.
- A launch binds at most one host-chosen handle, when it executes. The host MAY name that handle in later steps before then.

Memory is *plain* or *opaque*. Kernels and copies can access plain memory. Opaque memory holds the private state of a built-in, such as a key. The device MUST refuse a copy that names it, MUST NOT let a kernel map it, and MUST clear it before freeing it.

The protocol has no call that allocates memory. Memory is created by a launch.

A step fails with `omErrBadMem` if it uses a handle that is unbound, freed, already in use where a new one is expected, or of the wrong kind, or if its range extends past the end of a block.

### 3.4. Limits

| Resource | Limit |
|----------|-------|
| Contexts for each device | 8 |
| Streams for each context | 8 |
| Modules for each context | 8 |
| Launch arguments | 4096 bytes |

## 4. Calls

"C" means that the call uses the context field. "S" means that it also uses the stream field.

| Call | Name | Fields | Class |
|------|------|--------|-------|
| 1 | Device info | | Management |
| 2 | List built-ins | | Management |
| 3 | Open context | | Management |
| 4 | Close context | C | Management |
| 5 | Find function | C | Management |
| 6 | Launch | C, S | Step |
| 7 | Load module | C | Management |
| 8 | Create stream | C | Management |
| 9 | Destroy stream | C, S | Management |
| 11 | Find built-in | C | Management |
| 12 | Statistics | | Management |
| 13 | Record event | C, S | Step |
| 14 | Read event | C | Management |
| 15 | Free event | C | Management |
| 16 | Start trace | C | Management |
| 17 | Stop trace | C | Management |
| 18 | Read trace | C | Management |
| 19 | Wait for event | C, S | Step |
| 20 | Query stream | C, S | Management |
| 21 | Copy in | C, S | Step |
| 22 | Copy out | C, S | Step |

Call 10 is unassigned.

## 5. Management calls

Context numbers, stream numbers, module handles and function handles are 4 bytes and never 0. A function handle is valid only in the context that obtained it. The device chooses its value, and the host MUST NOT interpret it.

### 5.1. Device info

There is no payload. The reply holds:

| Size | Field |
|------|-------|
| 4 | Runtime version, 0006h |
| 2 | Number of architectures, or 0 for a device that loads no modules |
| 4 each | Architecture codes, in order of preference |
| 4 | Total memory |
| 4 | Free memory |
| 4 | `maxSend`, the largest batch in bytes |
| 4 | `maxReceive`, the largest transfer to the host in bytes, with the binding's framing |
| variable | Name, a Pascal string |
| 4 | Clock rate in Hz, or 0 if the device does not model time |

The architecture codes and their registry are in [The module image](module-image.md).

### 5.2. List built-ins

A device is not required to have any built-ins. This document defines how the host discovers them and does not define any. [Built-in functions](built-ins.md) is the registry.

The payload is a 4-byte starting index, or empty for 0. The reply holds the total number of built-ins, the starting index and the number listed, 4 bytes each. At most 16 are listed in one reply. Each entry is a 4-byte version, the name as a Pascal string, a 2-byte schema length and the schema.

### 5.3. Open context and Close context

Neither has a payload. Open context returns the context number. Close context discards the context's steps and frees everything it owns.

### 5.4. Create stream and Destroy stream

Neither has a payload. Create stream returns the stream number, which is unique on the device. Destroy stream discards the stream's steps. Events recorded on it occur at that time.

### 5.5. Load module

The image is opaque to this protocol. Its format is in [The module image](module-image.md).

The payload is the 4-byte total length of the image, the 4-byte offset of this piece and the piece. The host MUST send the pieces in order. Each piece gets a reply. The last reply holds the module handle, and the others hold 0. A piece at offset 0 restarts the load. A context has at most one load in progress.

If the module imports a built-in that the device lacks, the status is `omErrMissingImport` and the reply holds that built-in's 4-byte version and its name.

### 5.6. Find function and Find built-in

The payload of Find function is a module handle and a name as a Pascal string. The reply holds the function handle.

The payload of Find built-in is a 4-byte version and a name. The reply holds a function handle, a 2-byte schema length and the schema. The handle is of the same kind that Find function returns, and Launch accepts either.

### 5.7. Read event and Free event

The payload of each is the 4-byte event number. The reply to Read event holds:

| Size | Field |
|------|-------|
| 1 | 1 if the event has occurred |
| 8 | Device time of the event in cycles, or 0 |
| 2 | Status of the first error on the event's stream |
| 4 | Request number of that error |

Free event does not affect waits that are already queued. The number becomes available once the event has occurred and no queued wait names it.

### 5.8. Query stream

There is no payload. The reply holds a 1-byte flag that is 1 when every step has ended, then the 2-byte status and 4-byte request number of the stream's first error.

### 5.9. Statistics

The payload is a 4-byte context number, or empty for all contexts. A program SHOULD request only its own context. The reply holds:

| Size | Field |
|------|-------|
| 4 | Total memory |
| 4 | Free memory |
| 2 | Number of contexts, followed by an entry for each |
| 2 | Number of faults, at most 8, followed by an entry for each |
| 8 | Cycles the firmware spent handling transfers |
| 8 | Cycles that completed transfers took, measured as the binding defines |

A context's entry:

| Size | Field |
|------|-------|
| 4 | Context |
| 4 | Bytes of plain memory |
| 4 | Bytes of opaque memory |
| 2 | Number of modules |
| 4 | Bytes of modules |
| 8 | Cycles used by its streams |
| 2 | Number of streams, followed by an entry for each |

A stream's entry:

| Size | Field |
|------|-------|
| 4 | Stream |
| 2 | Number of steps waiting |
| 1 | 1 if a step is running |
| 8 | Cycles used |
| 8 | Number of steps ended |

A fault's entry is the context, stream, kind and address, 4 bytes each. Kind 1 is an access outside the kernel's memory. Kind 2 is an undefined instruction. Kind 3 is an unaligned access.

### 5.10. Trace

A trace records the launches and copies of a context. The payload of Start trace is a 4-byte number of records. Each record takes 40 bytes of device memory. When the buffer is full, the oldest record is discarded. Stop trace frees the buffer.

The reply to Read trace holds the number of records discarded and the number returned, 4 bytes each, and at most 64 records. A record is the stream and request number, 4 bytes each, and four 8-byte times in cycles: arrived, started, ended and taken. Taken applies only to a copy out and is the time the host read its last byte. Returned records are removed.

## 6. Steps

### 6.1. Launch

The payload is a 4-byte function handle, a 4-byte handle for the memory the launch creates, or 0, and the arguments. The function is a kernel from a loaded module or a built-in. A built-in is a kernel that is part of the device's firmware.

For a kernel from a module, the device MUST pass the arguments unchanged. The low 16 bits of the kernel's return value are the step's status.

For a built-in, each argument is a 4-byte big-endian number, in the order that the built-in's schema gives. The device converts the arguments to its own byte order. The step fails with `omErrBadParam` if the arguments are not a whole number of 4-byte values or do not match the schema. The built-in's result is the step's status.

The device MUST support a launch of every built-in it lists, including on a device that loads no modules.

### 6.2. Copy in

The payload is a 4-byte handle, a 4-byte offset and the data.

### 6.3. Copy out

The payload is a 4-byte handle, a 4-byte offset and a 4-byte length. The device returns the data in order, in one or more messages of kind 2, each of which fits in `maxReceive`. It is not required to hold the whole copy at once.

A copy out can also name rows. The payload is then five 4-byte fields: a handle, the offset of the first row, the bytes in a row, the distance in bytes from the start of one row to the start of the next, and the number of rows. The distance MUST NOT be less than the bytes in a row. The device returns the bytes of the rows in order, without the bytes between them. The length of the payload, 12 or 20 bytes, tells the two forms apart.

For both copies, the device MUST check the handle and the whole range before it moves any data.

### 6.4. Record event and Wait for event

The payload of each is a 4-byte event number. The host chooses the number, which is nonzero and unique within the context. The device binds it when the Record event request arrives, so a wait later in the same batch can name it.

The event occurs when every earlier step on its stream has ended. A wait ends when the event has occurred. The event can belong to any stream of the context.

## 7. Status codes

The values are provisional.

| Value | Name | Meaning |
|-------|------|---------|
| 0 | `noErr` | Success |
| -1 | `omErrBadCall` | Unknown call |
| -2 | `omErrBadContext` | The context is not open |
| -3 | `omErrBadStream` | The context has no such stream |
| -4 | `omErrBadFunction` | The context has no such function |
| -5 | `omErrNotFound` | No match for the name, version or id |
| -6 | `omErrParamTooLarge` | Arguments over 4096 bytes |
| -7 | `omErrBadParam` | A payload or parameter block is malformed |
| -8 | `omErrNoMemory` | Insufficient device memory, or a limit in Section 3.4 |
| -9 | `omErrResultTooLarge` | A result did not fit in the space for it |
| -12 | `omErrMissingImport` | The module needs a built-in that the device lacks |
| -13 | `omErrBadModule` | The image is malformed or has another ABI version |
| -14 | `omErrWrongArch` | The module has no build that the device runs |
| -15 | `omErrKernelFault` | The kernel faulted |
| -17 | `omErrBadMem` | Invalid handle or range |
| -18 | `omErrBadEvent` | The event number is in use or not bound |

A step's status can also come from a kernel or a built-in, which defines its own values. Values that are not listed here are not assigned by this protocol.

## 8. Security considerations

- **The protocol has no authentication or encryption.** Anyone who can deliver a batch can use the device. Each binding states what its transport protects.
- **Isolation is between device-side programs.** On a host without memory protection, any program can send requests that name another program's context. Contexts do not protect one host program from another.
- **Kernels are untrusted code.** The device is expected to confine a kernel to its own memory. The emulated device does. The first firmware might not, as [RP2350 firmware](rp2350-firmware.md) explains.
- **Secrets are opaque memory.** No call returns their contents. This protects keys from kernels and from accidental disclosure. It does not protect them from a modified device.
- **Resources are finite and shared.** One program can exhaust the contexts or memory of a device.
