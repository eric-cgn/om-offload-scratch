# Offload Device Protocol: SCSI Binding

**Status:** Draft for discussion. Implemented by `mac/Manager/Scsi.c` and by the emulated device. It has not run on hardware.

## Abstract

This document specifies how the [Offload Device Protocol](protocol.md) is carried over SCSI. The device is a SCSI processor device. The host sends batches with SEND and collects messages with RECEIVE.

## 1. Introduction

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be interpreted as described in [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119). The terms and conventions of the core protocol apply. The host is a SCSI initiator, and the device is a target.

## 2. Commands

The device is a SCSI-2 processor device, peripheral device type 03h. It MUST support these commands:

| Command | Opcode |
|---------|--------|
| TEST UNIT READY | 00h |
| REQUEST SENSE | 03h |
| RECEIVE | 08h |
| SEND | 0Ah |
| INQUIRY | 12h |

The device MUST end any other command with CHECK CONDITION, sense key ILLEGAL REQUEST and additional sense code 20h (INVALID COMMAND OPERATION CODE). REQUEST SENSE returns the sense data of the last CHECK CONDITION and clears it.

The binding defines no vendor-specific opcodes.

## 3. Discovery

The host sends INQUIRY to each SCSI ID. The device returns up to 44 bytes, limited by the allocation length in byte 4 of the command.

| Bytes | Value |
|-------|-------|
| 0 | 03h, processor device |
| 2 | 02h, SCSI-2 |
| 3 | 02h, SCSI-2 response data format |
| 4 | 39, additional length |
| 8-15 | Vendor identification |
| 16-31 | Product identification |
| 32-35 | Product revision |
| 36-39 | Signature, ASCII `OFLD` |
| 40-41 | Runtime version, major and then minor, 0005h |
| 42-43 | Blind size |

The host MUST identify an Offload device by its type and signature, and MUST NOT rely on the vendor or product fields.

The blind size is the largest block, in bytes, that the device can transfer without pausing. The host MAY divide a transfer into blocks of up to that size and check for a bus request only at the start of each block. If the blind size is 0, the host MUST check for a request before each byte.

## 4. Delivering a batch

One SEND carries one batch. Bytes 2 to 4 of the command hold the transfer length, which is the length of the batch.

The device MUST refuse a malformed batch with CHECK CONDITION and sense key ILLEGAL REQUEST:

| Condition | Additional sense code | When |
|-----------|-----------------------|------|
| The transfer length is under 20 or over `maxSend` | 24h, INVALID FIELD IN CDB | Before the data phase |
| The request headers do not account for exactly the bytes sent | 1Ah, PARAMETER LIST LENGTH ERROR | After the data phase |

When the device is out of room (core protocol, Section 2.3), it MUST end the command with CHECK CONDITION, sense key 09h, additional sense code 80h and the VALID bit set. The information field, bytes 3 to 6 of the sense data, holds the number of requests accepted.

## 5. Collecting messages

One RECEIVE returns zero or more messages. Bytes 2 to 4 of the command hold the allocation length. The data starts with a 4-byte count of the bytes that follow. Then come as many whole messages as fit, oldest first. Messages that do not fit stay queued. A count of 0 means that no message is ready.

The count is part of `maxReceive`. The device MUST be able to return 4112 bytes in one RECEIVE: the count, a 12-byte message header and 4096 bytes of payload. It treats an allocation length over `maxReceive` as `maxReceive`.

The host MAY read the count and then the messages in the same data phase.

The device MUST refuse an allocation length under 4 with CHECK CONDITION, sense key ILLEGAL REQUEST and additional sense code 24h. The Macintosh Plus ROM searches for a startup disk with READ(6), whose opcode is also 08h, and a block count of 1. The refusal causes the ROM to continue to the next SCSI ID.

The device does not notify the host. The host sends RECEIVE when it needs a result.

## 6. Statistics

The time of a completed transfer, which the Statistics call reports, runs from selection to the status byte.

## 7. Security considerations

SCSI has no authentication or encryption. Any initiator on the bus can use the device, and any observer of the bus can read the data. The binding assumes that the bus is inside or directly attached to one computer that its user trusts.
