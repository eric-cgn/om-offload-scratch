//! A host that talks to the runtime through its wire format, shared by the tests

#![allow(dead_code)]

use std::collections::BTreeMap;

use om_runtime::status::*;
use om_runtime::wire::*;
use om_runtime::{Config, Executor, Message, Registry, Runtime, SendError};

pub fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

pub fn request(call: u16, context: u32, request: u32, stream: u32, payload: &[u8]) -> Vec<u8> {
    request_flags(call, 0, context, request, stream, payload)
}

pub fn request_flags(call: u16, flags: u16, context: u32, request: u32, stream: u32, payload: &[u8]) -> Vec<u8> {
    let h = Header {
        call,
        flags,
        context,
        request,
        stream,
        length: payload.len() as u32,
    };
    let mut data = h.encode().to_vec();
    data.extend_from_slice(payload);
    data
}

/// Adds a 32-bit number to a built-in's encoded arguments, which are little-endian.
pub fn u32_arg(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

/// Adds a 32-bit number to a kernel's parameter block, which is big-endian.
pub fn be_arg(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

/// The budget the tests give the device after each SEND
pub const BUDGET: u32 = 1_000_000;

/// What a stream query or an event read said about the first error
pub type StepError = (Status, u32);

/// A host that numbers its requests
pub struct Host<E: Executor> {
    pub rt: Runtime<E>,
    pub next: u32,
    /// The stream that open() created in each context
    pub first: BTreeMap<u32, u32>,
    /// The read data that came back, as the request number and the bytes, oldest first
    pub data: Vec<(u32, Vec<u8>)>,
    /// The built-in ids found, by context and name
    ids: BTreeMap<(u32, String), u32>,
}

impl<E: Executor> Host<E> {
    pub fn with(config: Config, builtins: Registry, executor: E) -> Self {
        Self {
            rt: Runtime::new(config, builtins, executor),
            next: 1,
            first: Default::default(),
            data: Vec::new(),
            ids: Default::default(),
        }
    }

    /// Gives the next request number.
    pub fn number(&mut self) -> u32 {
        let id = self.next;
        self.next += 1;
        id
    }

    /// Sends one request in a SEND of its own, without running the device, and gives its
    /// request number.
    pub fn send(&mut self, call: u16, context: u32, stream: u32, payload: &[u8]) -> u32 {
        let id = self.number();
        self.rt.submit(&request(call, context, id, stream, payload)).unwrap();
        id
    }

    /// Sends the requests in one SEND, without running the device.
    pub fn send_pack(&mut self, requests: &[Vec<u8>]) -> Result<(), SendError> {
        self.rt.submit(&requests.concat())
    }

    /// Takes every queued message. Read data goes to `data`, and the rest is given back.
    ///
    /// When the device models time, this moves the host's clock forward until each message is
    /// ready.
    pub fn drain(&mut self) -> Vec<Message> {
        let mut out = Vec::new();
        loop {
            if let Some(m) = self.rt.pop_message() {
                if m.kind == KIND_READ_DATA {
                    self.data.push((m.request, m.payload));
                } else {
                    out.push(m);
                }
                continue;
            }
            match self.rt.next_ready() {
                Some(ready) if self.rt.config().timing.is_some() => self.rt.set_now(ready),
                _ => return out,
            }
        }
    }

    /// Sends a request, runs the device and gives the one reply that comes back.
    pub fn ask_on(&mut self, call: u16, context: u32, stream: u32, payload: &[u8]) -> Message {
        let id = self.send(call, context, stream, payload);
        self.rt.run(BUDGET);
        let mut all = self.drain();
        assert_eq!(all.len(), 1, "one reply for request {}: {:?}", id, all);
        let m = all.remove(0);
        assert_eq!((m.kind, m.request), (KIND_REPLY, id));
        m
    }

    pub fn ask(&mut self, call: u16, context: u32, payload: &[u8]) -> Message {
        self.ask_on(call, context, 0, payload)
    }

    pub fn u32_reply(m: &Message) -> u32 {
        assert_eq!((m.kind, m.status), (KIND_REPLY, NO_ERR), "{:?}", m);
        u32::from_be_bytes(m.payload[..].try_into().unwrap())
    }

    /// Opens a context, creates a first stream in it and gives the context's number. Every
    /// stream is created this way, since a context starts with none.
    pub fn open(&mut self) -> u32 {
        let m = self.ask(CALL_OPEN_CONTEXT, 0, &[]);
        let ctx = Self::u32_reply(&m);
        assert_ne!(ctx, 0);
        let s = self.stream(ctx);
        self.first.insert(ctx, s);
        ctx
    }

    /// The stream that open() created in a context
    pub fn first_stream(&self, ctx: u32) -> u32 {
        self.first[&ctx]
    }

    /// Loads a module in one piece.
    pub fn load(&mut self, ctx: u32, image: &[u8]) -> Message {
        let mut p = (image.len() as u32).to_be_bytes().to_vec();
        p.extend_from_slice(&0u32.to_be_bytes());
        p.extend_from_slice(image);
        self.ask(CALL_LOAD_MODULE, ctx, &p)
    }

    /// Sends a piece of a module image: the image's total length, the piece's offset and its
    /// bytes. It gives the device's reply.
    pub fn load_piece(&mut self, ctx: u32, total: usize, offset: usize, bytes: &[u8]) -> Message {
        let mut p = (total as u32).to_be_bytes().to_vec();
        p.extend_from_slice(&(offset as u32).to_be_bytes());
        p.extend_from_slice(bytes);
        self.ask(CALL_LOAD_MODULE, ctx, &p)
    }

    pub fn load_ok(&mut self, ctx: u32, image: &[u8]) -> u32 {
        let m = self.load(ctx, image);
        Self::u32_reply(&m)
    }

    pub fn find(&mut self, ctx: u32, module: u32, name: &str) -> Message {
        let mut p = module.to_be_bytes().to_vec();
        p.push(name.len() as u8);
        p.extend_from_slice(name.as_bytes());
        self.ask(CALL_FIND_FUNCTION, ctx, &p)
    }

    pub fn function(&mut self, ctx: u32, module: u32, name: &str) -> u32 {
        let m = self.find(ctx, module, name);
        Self::u32_reply(&m)
    }

    pub fn stream(&mut self, ctx: u32) -> u32 {
        let m = self.ask(CALL_CREATE_STREAM, ctx, &[]);
        Self::u32_reply(&m)
    }

    /// Finds a built-in for a context and gives its id and its schema.
    pub fn find_builtin(&mut self, ctx: u32, name: &str, version: u32) -> (u32, String) {
        let mut p = version.to_be_bytes().to_vec();
        p.push(name.len() as u8);
        p.extend_from_slice(name.as_bytes());
        let m = self.ask(CALL_FIND_BUILTIN, ctx, &p);
        assert_eq!((m.kind, m.status), (KIND_REPLY, NO_ERR), "{:?}", m);
        let id = u32::from_be_bytes(m.payload[0..4].try_into().unwrap());
        let len = u16::from_be_bytes([m.payload[4], m.payload[5]]) as usize;
        assert_eq!(m.payload.len(), 6 + len);
        self.ids.insert((ctx, name.to_string()), id);
        (id, String::from_utf8(m.payload[6..].to_vec()).unwrap())
    }

    /// The id of a built-in in a context, found once.
    pub fn id_of(&mut self, ctx: u32, name: &str, version: u32) -> u32 {
        if let Some(&id) = self.ids.get(&(ctx, name.to_string())) {
            return id;
        }
        self.find_builtin(ctx, name, version).0
    }

    /// The id of a built-in of version 1 in a context, found once.
    pub fn id(&mut self, ctx: u32, name: &str) -> u32 {
        if let Some(&id) = self.ids.get(&(ctx, name.to_string())) {
            return id;
        }
        self.find_builtin(ctx, name, 1).0
    }

    /// Builds the request of a launch step and gives it with its request number.
    pub fn launch_request(
        &mut self,
        ctx: u32,
        stream: u32,
        function: u32,
        created: u32,
        args: &[u8],
    ) -> (u32, Vec<u8>) {
        let id = self.number();
        let r = request(CALL_LAUNCH, ctx, id, stream, &launch_payload(function, created, args));
        (id, r)
    }

    /// Builds the request of a copy in.
    pub fn copy_in_request(&mut self, ctx: u32, stream: u32, handle: u32, offset: u32, data: &[u8]) -> (u32, Vec<u8>) {
        let id = self.number();
        (id, request(CALL_COPY_IN, ctx, id, stream, &copy_in_payload(handle, offset, data)))
    }

    /// Builds the request of a copy out.
    pub fn copy_out_request(&mut self, ctx: u32, stream: u32, handle: u32, offset: u32, length: u32) -> (u32, Vec<u8>) {
        let id = self.number();
        (id, request(CALL_COPY_OUT, ctx, id, stream, &copy_out_payload(handle, offset, length)))
    }

    /// Builds the request of a step that calls a built-in through a call kernel's function.
    pub fn call_request(
        &mut self,
        ctx: u32,
        stream: u32,
        call: u32,
        builtin: &str,
        created: u32,
        args: &[u8],
    ) -> (u32, Vec<u8>) {
        let id = self.id(ctx, builtin);
        self.launch_request(ctx, stream, call, created, &call_args(id, args))
    }

    /// Builds the request that records an event.
    pub fn record_request(&mut self, ctx: u32, stream: u32, event: u32) -> (u32, Vec<u8>) {
        let id = self.number();
        (id, request(CALL_RECORD_EVENT, ctx, id, stream, &event.to_be_bytes()))
    }

    /// Builds the request that makes a stream wait for an event.
    pub fn wait_request(&mut self, ctx: u32, stream: u32, event: u32) -> (u32, Vec<u8>) {
        let id = self.number();
        (id, request(CALL_WAIT_EVENT, ctx, id, stream, &event.to_be_bytes()))
    }

    /// Sends one step in a SEND of its own and runs the device.
    pub fn step(&mut self, built: (u32, Vec<u8>)) -> u32 {
        self.rt.submit(&built.1).unwrap();
        self.rt.run(BUDGET);
        built.0
    }

    /// Asks whether a stream is idle and for its first error, which the query clears.
    pub fn query(&mut self, ctx: u32, stream: u32) -> (bool, StepError) {
        let m = self.ask_on(CALL_STREAM_QUERY, ctx, stream, &[]);
        assert_eq!((m.kind, m.status), (KIND_REPLY, NO_ERR), "{:?}", m);
        let p = &m.payload;
        (
            p[0] == 1,
            (i16::from_be_bytes([p[1], p[2]]), u32::from_be_bytes(p[3..7].try_into().unwrap())),
        )
    }

    /// Runs the device until the stream is idle, and gives the first error, which it clears.
    pub fn wait(&mut self, ctx: u32, stream: u32) -> StepError {
        for _ in 0..10_000 {
            let (idle, error) = self.query(ctx, stream);
            if idle || error.0 != NO_ERR {
                return error;
            }
        }
        panic!("the stream never went idle");
    }

    /// Reads an event: whether it happened, its time, and the first error of its stream.
    pub fn read_event(&mut self, ctx: u32, event: u32) -> (bool, u64, StepError) {
        let m = self.ask(CALL_READ_EVENT, ctx, &event.to_be_bytes());
        assert_eq!((m.kind, m.status), (KIND_REPLY, NO_ERR), "{:?}", m);
        let p = &m.payload;
        (
            p[0] == 1,
            u64::from_be_bytes(p[1..9].try_into().unwrap()),
            (i16::from_be_bytes([p[9], p[10]]), u32::from_be_bytes(p[11..15].try_into().unwrap())),
        )
    }

    /// Takes the read data that came back for a request and puts it together.
    pub fn take_data(&mut self, request: u32) -> Vec<u8> {
        self.drain();
        let mut all = Vec::new();
        let mut i = 0;
        while i < self.data.len() {
            if self.data[i].0 == request {
                all.extend(self.data.remove(i).1);
            } else {
                i += 1;
            }
        }
        assert!(!all.is_empty(), "read data for request {request}");
        all
    }

    // Steps on a call kernel, each in a SEND of its own, for tests that don't pack.

    /// Allocates plain memory under the handle the test names.
    pub fn alloc(&mut self, ctx: u32, s: u32, call: u32, handle: u32, size: u32) -> u32 {
        let r = self.call_request(ctx, s, call, "mem.alloc", handle, &size.to_le_bytes());
        self.step(r)
    }

    /// Copies bytes into plain memory.
    pub fn write(&mut self, ctx: u32, s: u32, _call: u32, mem: u32, offset: u32, data: &[u8]) -> u32 {
        let r = self.copy_in_request(ctx, s, mem, offset, data);
        self.step(r)
    }

    /// Copies plain memory out, waits for the stream and gives the bytes or the error.
    pub fn read(&mut self, ctx: u32, s: u32, _call: u32, mem: u32, offset: u32, len: u32) -> Result<Vec<u8>, StepError> {
        let r = self.copy_out_request(ctx, s, mem, offset, len);
        let id = self.step(r);
        let error = self.wait(ctx, s);
        if error.0 != NO_ERR {
            return Err(error);
        }
        if len == 0 {
            return Ok(Vec::new());
        }
        Ok(self.take_data(id))
    }

    /// Frees plain memory.
    pub fn free(&mut self, ctx: u32, s: u32, call: u32, mem: u32) -> u32 {
        let r = self.call_request(ctx, s, call, "mem.free", 0, &mem.to_le_bytes());
        self.step(r)
    }
}
