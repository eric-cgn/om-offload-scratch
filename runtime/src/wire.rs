//! The requests and messages of the wire format.
//!
//! Every number on the wire is big-endian. The runtime treats a launch's arguments as opaque
//! bytes and hands them to the kernel as they came. The kernel swaps the numbers it reads.

use alloc::vec::Vec;

use crate::status::Status;

/// The length of a request header
pub const REQUEST_HEADER_LEN: usize = 20;
/// The length of a message header
pub const MESSAGE_HEADER_LEN: usize = 12;
/// The most argument bytes a program gives a launch. It is the same on every device.
pub const MAX_LAUNCH_ARGS: usize = 4096;
/// The most parameter bytes a launch carries. A built-in's id goes in front of the program's
/// arguments, so the device takes 4 bytes more than the program's limit.
pub const MAX_LAUNCH_PARAMS: usize = MAX_LAUNCH_ARGS + 4;
/// The fewest bytes a device takes in one SEND. It is one full launch: a header, the
/// function and the created handle, and the parameters.
pub const MIN_SEND: usize = REQUEST_HEADER_LEN + LAUNCH_FIELDS_LEN + MAX_LAUNCH_PARAMS;
/// The bytes of read data the smallest RECEIVE holds
pub const MIN_READ_DATA: usize = 4096;
/// The fewest bytes a device gives in one RECEIVE. It is the count, a message header and
/// 4096 bytes of read data.
pub const MIN_RECEIVE: usize = 4 + MESSAGE_HEADER_LEN + MIN_READ_DATA;
/// The length of the fields a launch's payload has before the arguments
pub const LAUNCH_FIELDS_LEN: usize = 8;

pub const CALL_DEVICE_INFO: u16 = 1;
pub const CALL_LIST_BUILTINS: u16 = 2;
pub const CALL_OPEN_CONTEXT: u16 = 3;
pub const CALL_CLOSE_CONTEXT: u16 = 4;
pub const CALL_FIND_FUNCTION: u16 = 5;
pub const CALL_LAUNCH: u16 = 6;
pub const CALL_LOAD_MODULE: u16 = 7;
pub const CALL_CREATE_STREAM: u16 = 8;
pub const CALL_DESTROY_STREAM: u16 = 9;
pub const CALL_FIND_BUILTIN: u16 = 11;
pub const CALL_STATISTICS: u16 = 12;
pub const CALL_RECORD_EVENT: u16 = 13;
pub const CALL_READ_EVENT: u16 = 14;
pub const CALL_FREE_EVENT: u16 = 15;
pub const CALL_TRACE_ON: u16 = 16;
pub const CALL_TRACE_OFF: u16 = 17;
pub const CALL_TRACE_READ: u16 = 18;
pub const CALL_WAIT_EVENT: u16 = 19;
pub const CALL_STREAM_QUERY: u16 = 20;
/// A copy from the Mac into device memory, as a step
pub const CALL_COPY_IN: u16 = 21;
/// A copy from device memory to the Mac, as a step
pub const CALL_COPY_OUT: u16 = 22;

/// The length of the fields a copy in has before its bytes, the handle and the offset
pub const COPY_IN_FIELDS_LEN: usize = 8;
/// The length of a copy out's payload, the handle, the offset and the length
pub const COPY_OUT_LEN: usize = 12;
/// A copy out of rows gives the row's length, the distance between rows and their number in
/// place of the length.
pub const COPY_OUT_ROWS_LEN: usize = 20;

/// A reply to a request
pub const KIND_REPLY: u16 = 1;
/// Some of the bytes that a copy out reads. Its request field holds the copy's request
/// number. A copy sends one or more of these, in order.
pub const KIND_READ_DATA: u16 = 2;

/// The most built-ins one list reply holds
pub const LIST_BUILTINS_MAX: usize = 16;

/// A request's header
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub call: u16,
    pub flags: u16,
    pub context: u32,
    pub request: u32,
    pub stream: u32,
    pub length: u32,
}

impl Header {
    pub fn encode(&self) -> [u8; REQUEST_HEADER_LEN] {
        let mut h = [0; REQUEST_HEADER_LEN];
        h[0..2].copy_from_slice(&self.call.to_be_bytes());
        h[2..4].copy_from_slice(&self.flags.to_be_bytes());
        h[4..8].copy_from_slice(&self.context.to_be_bytes());
        h[8..12].copy_from_slice(&self.request.to_be_bytes());
        h[12..16].copy_from_slice(&self.stream.to_be_bytes());
        h[16..20].copy_from_slice(&self.length.to_be_bytes());
        h
    }
}

/// Why a SEND was refused before any request in it ran
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestError {
    /// The data ends inside a header, or a header's length runs past the end of the data.
    TooShort,
    /// The headers' lengths don't add up to the data that came with them.
    LengthMismatch,
}

/// Why the device didn't take every request of a SEND
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendError {
    /// The data doesn't follow the framing. The device took none of it.
    Framing(RequestError),
    /// The device had no room for a step. It took the requests before it, and none after.
    NoRoom { taken: u32 },
}

/// Splits the data of one SEND into its requests, each a header and its payload. The headers'
/// lengths must add up to the data exactly.
pub fn parse_requests(mut data: &[u8]) -> Result<Vec<(Header, &[u8])>, RequestError> {
    let mut out = Vec::new();
    loop {
        if data.len() < REQUEST_HEADER_LEN {
            return Err(RequestError::TooShort);
        }
        let be32 = |i: usize| u32::from_be_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
        let header = Header {
            call: u16::from_be_bytes([data[0], data[1]]),
            flags: u16::from_be_bytes([data[2], data[3]]),
            context: be32(4),
            request: be32(8),
            stream: be32(12),
            length: be32(16),
        };
        let rest = &data[REQUEST_HEADER_LEN..];
        if rest.len() < header.length as usize {
            return Err(RequestError::LengthMismatch);
        }
        let (payload, rest) = rest.split_at(header.length as usize);
        out.push((header, payload));
        if rest.is_empty() {
            return Ok(out);
        }
        data = rest;
    }
}

/// A message waiting for the host to read it
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub kind: u16,
    pub status: Status,
    pub request: u32,
    pub payload: Vec<u8>,
    /// The device clock cycle at which the message is ready for the host, when the device
    /// models time. It isn't sent.
    pub ready: u64,
    /// The trace record this message is the result of, when a trace is on. It isn't sent.
    pub tag: Option<u64>,
    /// The context whose step made the message, or 0 for a reply. Closing the context drops
    /// the read data it queued. It isn't sent.
    pub owner: u32,
}

/// Queues a message among the waiting ones, in order of the time it is ready. A message goes
/// behind every message that is ready no later than it. Without a timing model every message is
/// ready at 0, so the order is the order of queueing.
pub fn enqueue(outbox: &mut alloc::collections::VecDeque<Message>, m: Message) {
    let at = outbox.partition_point(|o| o.ready <= m.ready);
    outbox.insert(at, m);
}

impl Message {
    /// The length of the message with its header
    pub fn encoded_len(&self) -> usize {
        MESSAGE_HEADER_LEN + self.payload.len()
    }

    /// Appends the message with its header to `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.kind.to_be_bytes());
        out.extend_from_slice(&self.status.to_be_bytes());
        out.extend_from_slice(&self.request.to_be_bytes());
        out.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.payload);
    }
}

/// Builds the parameter block of a launch of the call kernel, which kernels/src/call.c reads.
/// `args` are the built-in's arguments encoded as its schema says, in the device's byte order,
/// and every argument is a 32-bit number. The block is the built-in's id and then the
/// arguments, with every number big-endian.
pub fn call_args(builtin: u32, args: &[u8]) -> Vec<u8> {
    assert_eq!(args.len() % 4, 0, "arguments are whole 32-bit numbers");
    let mut m = Vec::with_capacity(4 + args.len());
    m.extend_from_slice(&builtin.to_be_bytes());
    for word in args.chunks_exact(4) {
        m.extend_from_slice(&[word[3], word[2], word[1], word[0]]);
    }
    m
}

/// Builds the payload of a launch request: the function, the handle the launch creates or 0,
/// and the arguments.
pub fn launch_payload(function: u32, created: u32, args: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(LAUNCH_FIELDS_LEN + args.len());
    p.extend_from_slice(&function.to_be_bytes());
    p.extend_from_slice(&created.to_be_bytes());
    p.extend_from_slice(args);
    p
}

/// Builds the payload of a copy in request: the handle, the offset and the bytes.
pub fn copy_in_payload(handle: u32, offset: u32, data: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(COPY_IN_FIELDS_LEN + data.len());
    p.extend_from_slice(&handle.to_be_bytes());
    p.extend_from_slice(&offset.to_be_bytes());
    p.extend_from_slice(data);
    p
}

/// Builds the payload of a copy out request: the handle, the offset and the length.
pub fn copy_out_payload(handle: u32, offset: u32, length: u32) -> Vec<u8> {
    let mut p = Vec::with_capacity(COPY_OUT_LEN);
    p.extend_from_slice(&handle.to_be_bytes());
    p.extend_from_slice(&offset.to_be_bytes());
    p.extend_from_slice(&length.to_be_bytes());
    p
}
