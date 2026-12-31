//! The runtime: contexts, modules, streams and the steps queued on them

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::builtins::{Registry, COPY_IN_COST, COPY_OUT_COST};
use crate::executor::{Executor, LoadError, Step};
use crate::module::{Image, ModuleError};
use crate::space::{LaunchHost, Space};
use crate::trace::{Event, Record, Trace};
use crate::status::{self, Status};
use crate::wire::{self, Header, Message, SendError};
use crate::RUNTIME_VERSION;

/// What a device tells the runtime about itself
#[derive(Clone, Debug)]
pub struct Config {
    /// The device's name, as device info reports it
    pub name: String,
    /// The memory the runtime may use for modules, launches and messages
    pub memory_total: u32,
    /// The most bytes the device takes in one SEND. The runtime raises it to the least the
    /// spec allows, which is one full launch.
    pub max_send: u32,
    /// The most bytes the device gives in one RECEIVE. The runtime raises it to the least the
    /// spec allows.
    pub max_receive: u32,
    /// The most contexts open at once
    pub max_contexts: usize,
    /// The most streams one context can have
    pub max_streams: usize,
    /// The most modules one context can load
    pub max_modules: usize,
    /// The most work a launch does, in the executor's units, before the runtime gives another
    /// launch a turn
    pub slice: u32,
    /// Where the lines that kernels log go
    pub log: Option<fn(&str)>,
    /// How the device models time, or None when it doesn't
    pub timing: Option<Timing>,
}

/// How a device models the time its work takes, in cycles of its own clock. The host tells the
/// runtime the time with [`Runtime::set_now`], and a message is ready for the host only once
/// the device would have finished the work that made it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timing {
    /// The device's clock rate
    pub clock_hz: u32,
    /// What the firmware's handling of one request costs
    pub request_cycles: u32,
    /// What one call into the kernel environment costs, besides any built-in it runs
    pub env_call_cycles: u32,
    /// How far ahead of the host's time the device may run kernels
    pub lookahead_cycles: u64,
}

impl Timing {
    /// The RP2350's default system clock is 150 MHz.
    pub const RP2350_HZ: u32 = 150_000_000;
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            clock_hz: Self::RP2350_HZ,
            // An estimate: about 30 microseconds of firmware handling for each request
            request_cycles: 30 * (Self::RP2350_HZ / 1_000_000),
            // An estimate: a trampoline into native code and back
            env_call_cycles: 40,
            // 20 milliseconds
            lookahead_cycles: u64::from(Self::RP2350_HZ / 50),
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            name: String::from("Offload Device"),
            memory_total: 256 * 1024,
            max_send: wire::MIN_SEND as u32,
            max_receive: wire::MIN_RECEIVE as u32,
            max_contexts: 8,
            max_streams: 8,
            max_modules: 8,
            slice: 20_000,
            log: None,
            timing: None,
        }
    }
}

/// A module that a context loaded
struct ModuleEntry<E: Executor> {
    exports: Vec<Vec<u8>>,
    size: usize,
    exec: E::Module,
}

/// One entry of a context's function table
#[derive(Clone, Copy, PartialEq, Eq)]
struct Function {
    module: u32,
    export: usize,
}

/// The bytes from the start of the first row to the end of the last
fn span(length: u32, row: u32, stride: u32) -> Option<u32> {
    if length == 0 {
        return Some(0);
    }
    (length / row - 1).checked_mul(stride)?.checked_add(row)
}

/// What one step on a stream does
enum StepKind {
    /// Runs a kernel once. `created` is the handle the Mac chose for the memory the launch
    /// makes, or 0.
    Launch { function: Function, params: Vec<u8>, created: u32 },
    /// Puts bytes from the Mac in plain device memory.
    CopyIn { handle: u32, offset: u32, data: Vec<u8> },
    /// Sends bytes of plain device memory to the Mac, in one or more read data messages. The
    /// bytes are rows of `row` bytes that start `stride` bytes apart, `length` bytes in all.
    CopyOut { handle: u32, offset: u32, length: u32, row: u32, stride: u32 },
    /// Marks the event as happened.
    Record { event: u32 },
    /// Holds the stream until the event has happened.
    Wait { event: u32 },
    /// Fails the stream with this status. It stands for a request that was wrong when it
    /// arrived, so the failure comes in the stream's order.
    Fail(Status),
}

/// A step waiting for its turn on its stream
struct Queued {
    request: u32,
    serial: u64,
    /// The device clock cycle at which the firmware had handled the request
    at: u64,
    kind: StepKind,
}

impl Queued {
    /// The device memory the step takes while it waits
    fn size(&self) -> usize {
        step_bytes(&self.kind)
    }
}

/// The device memory a step takes while it waits: its arguments or its bytes and a few more
fn step_bytes(kind: &StepKind) -> usize {
    STEP_BYTES
        + match kind {
            StepKind::Launch { params, .. } => params.len(),
            StepKind::CopyIn { data, .. } => data.len(),
            _ => 0,
        }
}

/// The launch that runs on a stream
struct Running<E: Executor> {
    request: u32,
    serial: u64,
    exec: E::Launch,
    /// The handle the Mac chose for the memory the launch makes, until it binds it
    created: Option<u32>,
    /// The device memory it takes while it runs
    size: usize,
}

/// A copy out that has queued some of its messages and waits for room to queue the rest. The
/// stream's later steps wait until it is done, because they could change the memory.
struct Copying {
    request: u32,
    serial: u64,
    handle: u32,
    /// Where the rows start, the bytes in each, and the distance from one to the next
    offset: u32,
    row: u32,
    stride: u32,
    /// The bytes queued so far, and the bytes left
    sent: u32,
    left: u32,
    /// Whether the copy has queued its first message yet. That one has the fixed cost.
    started: bool,
    /// The device clock cycle at which the firmware had handled the request
    at: u64,
}

struct Stream<E: Executor> {
    queue: VecDeque<Queued>,
    running: Option<Running<E>>,
    copying: Option<Copying>,
    /// The first error of a step since the host last asked, with the step's request number.
    /// Steps that arrive or wait while it is set are dropped.
    failed: Option<(Status, u32)>,
    /// The device cycles its kernels and the built-ins they called have taken, and the steps
    /// that ended, for the statistics call
    cycles: u64,
    handled: u64,
    /// The device clock cycle at which the latest step was done
    last_done: u64,
}

impl<E: Executor> Stream<E> {
    fn new() -> Self {
        Self {
            queue: VecDeque::new(),
            running: None,
            copying: None,
            failed: None,
            cycles: 0,
            handled: 0,
            last_done: 0,
        }
    }

    fn size(&self) -> usize {
        self.queue.iter().map(Queued::size).sum::<usize>() + self.running.as_ref().map_or(0, |r| r.size)
    }
}

struct Context<E: Executor> {
    modules: BTreeMap<u32, ModuleEntry<E>>,
    next_module: u32,
    /// The function table. A function's handle is its index plus 1.
    functions: Vec<Function>,
    /// The streams by number. Every stream on the device has a number of its own, which is
    /// never 0, and a context starts with none.
    streams: BTreeMap<u32, Stream<E>>,
    /// The context's device memory and built-in ids
    space: Space,
    /// The events the host recorded, by the number it chose
    events: BTreeMap<u32, Event>,
    /// The trace, when the host turned it on
    trace: Option<Trace>,
    /// The module image that is arriving in pieces
    loading: Option<Loading>,
}

/// A module image that the host is sending in pieces
struct Loading {
    total: usize,
    data: Vec<u8>,
}

impl<E: Executor> Context<E> {
    fn new() -> Self {
        Self {
            modules: BTreeMap::new(),
            next_module: 1,
            functions: Vec::new(),
            streams: BTreeMap::new(),
            space: Space::default(),
            events: BTreeMap::new(),
            trace: None,
            loading: None,
        }
    }

    /// Drops the freed events that have happened and that no queued step waits for.
    fn drop_freed_events(&mut self) {
        let streams = &self.streams;
        self.events.retain(|n, e| {
            !(e.freed
                && e.time.is_some()
                && !streams.values().any(|s| {
                    s.queue.iter().any(|q| matches!(q.kind, StepKind::Wait { event } if event == *n))
                }))
        });
    }

    fn size(&self) -> usize {
        self.modules.values().map(|m| m.size).sum::<usize>()
            + self.streams.values().map(Stream::size).sum::<usize>()
            + self.space.size()
            + self.trace.as_ref().map_or(0, Trace::size)
            + self.loading.as_ref().map_or(0, |l| l.total)
    }
}

/// The device memory a queued step takes besides its arguments, which bounds how many steps
/// can wait
pub const STEP_BYTES: usize = 32;

/// The device memory a step must leave free when the device takes it, so that the launch that
/// runs next has room for its stack
pub const RUN_RESERVE: usize = 1024;

/// A fault the statistics call reports
struct FaultRecord {
    context: u32,
    stream: u32,
    kind: u32,
    address: u32,
}

/// The fewest bytes of a copy out that one read data message carries while the device is short
/// of room, unless fewer are left
const MIN_CHUNK: usize = 512;

/// The most faults the statistics call remembers
pub const MAX_FAULTS: usize = 8;

/// Gives the lowest number from `next` on that is not 0 and not taken.
fn fresh(next: &mut u32, taken: impl Fn(u32) -> bool) -> u32 {
    let mut n = *next;
    while n == 0 || taken(n) {
        n = n.wrapping_add(1);
    }
    *next = n.wrapping_add(1);
    n
}

/// The runtime of one device
pub struct Runtime<E: Executor> {
    config: Config,
    builtins: Registry,
    executor: E,
    contexts: BTreeMap<u32, Context<E>>,
    next_context: u32,
    /// The next stream number to try. Stream numbers come from one counter for the whole
    /// device, so a kernel message's stream number tells whose kernel sent it.
    next_stream: u32,
    /// The next trace serial number
    next_serial: u64,
    /// The device cycles that SCSI commands have taken, from the start of a command to its
    /// status, as the device reports them with [`Runtime::add_bus_cycles`]
    bus_cycles: u64,
    /// The replies and read data waiting for the host to read them, oldest first
    outbox: VecDeque<Message>,
    /// The host's time in device clock cycles, when the device models time
    now: u64,
    /// The device clock cycle at which the kernels' work so far is done
    kernel_clock: u64,
    /// The device cycles the firmware's handling of SCSI commands has taken
    overhead_cycles: u64,
    /// The most recent faults, oldest first
    faults: VecDeque<FaultRecord>,
    /// The stream that ran last, so that streams take turns
    last_run: Option<(u32, u32)>,
    requests: u64,
    launches: u64,
}

impl<E: Executor> Runtime<E> {
    pub fn new(mut config: Config, builtins: Registry, executor: E) -> Self {
        config.max_send = config.max_send.max(wire::MIN_SEND as u32);
        config.max_receive = config.max_receive.max(wire::MIN_RECEIVE as u32);
        Self {
            config,
            builtins,
            executor,
            contexts: BTreeMap::new(),
            next_context: 1,
            next_stream: 1,
            next_serial: 1,
            bus_cycles: 0,
            outbox: VecDeque::new(),
            now: 0,
            kernel_clock: 0,
            overhead_cycles: 0,
            faults: VecDeque::new(),
            last_run: None,
            requests: 0,
            launches: 0,
        }
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn builtins(&self) -> &Registry {
        &self.builtins
    }

    pub fn executor(&self) -> &E {
        &self.executor
    }

    /// The requests taken so far
    pub fn requests(&self) -> u64 {
        self.requests
    }

    /// The launches that have ended so far
    pub fn launches(&self) -> u64 {
        self.launches
    }

    /// The bytes the queued messages take, with their headers
    pub fn queued_message_bytes(&self) -> usize {
        self.outbox.iter().map(Message::encoded_len).sum()
    }

    /// The memory that modules, launches and messages leave free
    pub fn memory_free(&self) -> u32 {
        let used = self.queued_message_bytes()
            + self.contexts.values().map(Context::size).sum::<usize>();
        (self.config.memory_total as usize).saturating_sub(used) as u32
    }

    /// The host's time, as the host last told the runtime
    pub fn now(&self) -> u64 {
        self.now
    }

    /// Tells the runtime the host's time, in device clock cycles. It matters only when the
    /// device models time.
    pub fn set_now(&mut self, cycles: u64) {
        self.now = cycles;
    }

    /// Charges the firmware's handling of one SCSI command that carries no request, such as
    /// RECEIVE. A request charges its own.
    pub fn charge_command(&mut self) {
        if let Some(t) = self.config.timing {
            self.overhead_cycles += u64::from(t.request_cycles);
        }
    }

    /// The device clock cycle at which the kernels' work so far is done
    pub fn kernel_clock(&self) -> u64 {
        self.kernel_clock
    }

    /// The oldest message waiting for the host, if it is ready
    pub fn peek_message(&self) -> Option<&Message> {
        self.outbox
            .front()
            .filter(|m| self.config.timing.is_none() || m.ready <= self.now)
    }

    pub fn pop_message(&mut self) -> Option<Message> {
        self.peek_message()?;
        let m = self.outbox.pop_front()?;
        if let Some(tag) = m.tag {
            let taken = self.now.max(m.ready);
            for ctx in self.contexts.values_mut() {
                if let Some(t) = ctx.trace.as_mut() {
                    t.update(tag, |r| {
                        r.taken = Some(taken);
                        r.waiting = false;
                    });
                }
            }
        }
        Some(m)
    }

    /// Adds the device cycles that one SCSI command took, from the start of the command to its
    /// status. The device calls it when the command ends.
    pub fn add_bus_cycles(&mut self, cycles: u64) {
        self.bus_cycles += cycles;
    }

    /// The device clock cycle for work that no kernel run times, such as a refused launch
    fn clock_now(&self) -> u64 {
        self.kernel_clock.max(self.now)
    }

    /// The device clock cycle at which the oldest queued message is ready
    pub fn next_ready(&self) -> Option<u64> {
        self.outbox.front().map(|m| m.ready)
    }

    pub fn queued_messages(&self) -> usize {
        self.outbox.len()
    }

    /// Queues a message that a request made. It is ready once the firmware has handled the
    /// request.
    fn push(&mut self, kind: u16, request: u32, status: Status, payload: Vec<u8>) {
        let ready = match self.config.timing {
            Some(t) => self.now + u64::from(t.request_cycles),
            None => 0,
        };
        wire::enqueue(
            &mut self.outbox,
            Message {
                kind,
                status,
                request,
                payload,
                ready,
                tag: None,
                owner: 0,
            },
        );
    }

    fn reply(&mut self, request: u32, status: Status, payload: Vec<u8>) {
        self.push(wire::KIND_REPLY, request, status, payload);
    }

    fn reply_u32(&mut self, request: u32, result: Result<u32, Status>) {
        match result {
            Ok(n) => self.reply(request, status::NO_ERR, n.to_be_bytes().to_vec()),
            Err(e) => self.reply(request, e, Vec::new()),
        }
    }

    fn reply_unit(&mut self, request: u32, result: Result<(), Status>) {
        self.reply(request, result.err().unwrap_or(status::NO_ERR), Vec::new());
    }

    /// Takes the requests of one SEND, each a header followed by its payload, one after another.
    ///
    /// A management request queues one reply. A step queues nothing when it succeeds, and a
    /// step that fails marks its stream as failed. A step the device has no room for is
    /// refused, and so is every request after it. The device took the requests before it, and
    /// the error says how many. A SEND that doesn't follow the framing is refused whole.
    ///
    /// The runtime doesn't run kernels here. The device calls [`Runtime::run`] for that.
    pub fn submit(&mut self, data: &[u8]) -> Result<(), SendError> {
        let requests = wire::parse_requests(data).map_err(SendError::Framing)?;
        self.charge_command();
        let mut result = Ok(());
        for (n, (h, payload)) in requests.iter().enumerate() {
            if !self.take(h, payload) {
                result = Err(SendError::NoRoom { taken: n as u32 });
                break;
            }
            self.requests += 1;
        }
        self.advance_all();
        result
    }

    /// Takes one request. It gives false when the request is a step and the device has no room
    /// for it.
    fn take(&mut self, h: &Header, payload: &[u8]) -> bool {
        match h.call {
            wire::CALL_LAUNCH
            | wire::CALL_RECORD_EVENT
            | wire::CALL_WAIT_EVENT
            | wire::CALL_COPY_IN
            | wire::CALL_COPY_OUT => {
                return self.take_step(h, payload);
            }
            wire::CALL_DEVICE_INFO => {
                let info = self.device_info();
                self.reply(h.request, status::NO_ERR, info);
            }
            wire::CALL_LIST_BUILTINS => {
                let first = match payload.len() {
                    0 => Some(0),
                    4 => Some(be32(payload, 0)),
                    _ => None,
                };
                match first {
                    Some(first) => {
                        let list = self.list_builtins(first as usize);
                        self.reply(h.request, status::NO_ERR, list);
                    }
                    None => self.reply(h.request, status::BAD_PARAM, Vec::new()),
                }
            }
            wire::CALL_OPEN_CONTEXT => {
                let r = self.open_context();
                self.reply_u32(h.request, r);
            }
            wire::CALL_CLOSE_CONTEXT => {
                let r = self.close_context(h.context);
                self.reply_unit(h.request, r);
            }
            wire::CALL_FIND_FUNCTION => {
                let r = match payload {
                    [m0, m1, m2, m3, len, name @ ..] if name.len() == usize::from(*len) => self
                        .find_function(h.context, u32::from_be_bytes([*m0, *m1, *m2, *m3]), name),
                    _ => Err(status::BAD_PARAM),
                };
                self.reply_u32(h.request, r);
            }
            wire::CALL_LOAD_MODULE => match self.load_piece(h.context, payload) {
                Ok(m) => self.reply_u32(h.request, Ok(m)),
                Err((e, detail)) => self.reply(h.request, e, detail),
            },
            wire::CALL_CREATE_STREAM => {
                let r = self.create_stream(h.context);
                self.reply_u32(h.request, r);
            }
            wire::CALL_DESTROY_STREAM => {
                let r = self.destroy_stream(h.context, h.stream);
                self.reply_unit(h.request, r);
            }
            wire::CALL_FIND_BUILTIN => {
                let r = match payload {
                    [v0, v1, v2, v3, len, name @ ..] if name.len() == usize::from(*len) => {
                        self.find_builtin(h.context, name, u32::from_be_bytes([*v0, *v1, *v2, *v3]))
                    }
                    _ => Err(status::BAD_PARAM),
                };
                match r {
                    Ok((id, schema)) => {
                        let mut p = id.to_be_bytes().to_vec();
                        p.extend_from_slice(&(schema.len() as u16).to_be_bytes());
                        p.extend_from_slice(schema.as_bytes());
                        self.reply(h.request, status::NO_ERR, p);
                    }
                    Err(e) => self.reply(h.request, e, Vec::new()),
                }
            }
            wire::CALL_STATISTICS => match payload.len() {
                0 => {
                    let st = self.statistics(None);
                    self.reply(h.request, status::NO_ERR, st);
                }
                4 => match be32(payload, 0) {
                    0 => {
                        let st = self.statistics(None);
                        self.reply(h.request, status::NO_ERR, st);
                    }
                    ctx if self.contexts.contains_key(&ctx) => {
                        let st = self.statistics(Some(ctx));
                        self.reply(h.request, status::NO_ERR, st);
                    }
                    _ => self.reply(h.request, status::BAD_CONTEXT, Vec::new()),
                },
                _ => self.reply(h.request, status::BAD_PARAM, Vec::new()),
            },
            wire::CALL_READ_EVENT => match payload.len() {
                4 => match self.read_event(h.context, be32(payload, 0)) {
                    Ok((happened, time, error)) => {
                        let mut p = vec![u8::from(happened)];
                        p.extend_from_slice(&time.to_be_bytes());
                        p.extend_from_slice(&error.0.to_be_bytes());
                        p.extend_from_slice(&error.1.to_be_bytes());
                        self.reply(h.request, status::NO_ERR, p);
                    }
                    Err(e) => self.reply(h.request, e, Vec::new()),
                },
                _ => self.reply(h.request, status::BAD_PARAM, Vec::new()),
            },
            wire::CALL_STREAM_QUERY => match self.stream_query(h.context, h.stream) {
                Ok((idle, error)) => {
                    let mut p = vec![u8::from(idle)];
                    p.extend_from_slice(&error.0.to_be_bytes());
                    p.extend_from_slice(&error.1.to_be_bytes());
                    self.reply(h.request, status::NO_ERR, p);
                }
                Err(e) => self.reply(h.request, e, Vec::new()),
            },
            wire::CALL_FREE_EVENT => {
                let r = match payload.len() {
                    4 => self.free_event(h.context, be32(payload, 0)),
                    _ => Err(status::BAD_PARAM),
                };
                self.reply_unit(h.request, r);
            }
            wire::CALL_TRACE_ON => {
                let r = match payload.len() {
                    4 => self.trace_on(h.context, be32(payload, 0)),
                    _ => Err(status::BAD_PARAM),
                };
                self.reply_unit(h.request, r);
            }
            wire::CALL_TRACE_OFF => {
                let r = self.trace_off(h.context);
                self.reply_unit(h.request, r);
            }
            wire::CALL_TRACE_READ => match self.trace_read(h.context) {
                Ok(p) => self.reply(h.request, status::NO_ERR, p),
                Err(e) => self.reply(h.request, e, Vec::new()),
            },
            _ => self.reply(h.request, status::BAD_CALL, Vec::new()),
        }
        true
    }

    /// Takes a step request: a launch, a copy, an event record or an event wait. A step for a context
    /// or a stream that doesn't exist has no stream to fail, so it gets an error reply. Any
    /// other error fails the stream in the order of its steps.
    fn take_step(&mut self, h: &Header, payload: &[u8]) -> bool {
        let Some(context) = self.contexts.get(&h.context) else {
            self.reply(h.request, status::BAD_CONTEXT, Vec::new());
            return true;
        };
        if !context.streams.contains_key(&h.stream) {
            self.reply(h.request, status::BAD_STREAM, Vec::new());
            return true;
        }
        let kind = match h.call {
            wire::CALL_LAUNCH => {
                if payload.len() < wire::LAUNCH_FIELDS_LEN {
                    StepKind::Fail(status::BAD_PARAM)
                } else {
                    let args = &payload[wire::LAUNCH_FIELDS_LEN..];
                    let function = (be32(payload, 0) as usize)
                        .checked_sub(1)
                        .and_then(|i| context.functions.get(i));
                    match function {
                        None => StepKind::Fail(status::BAD_FUNCTION),
                        Some(_) if args.len() > wire::MAX_LAUNCH_PARAMS => {
                            StepKind::Fail(status::PARAM_TOO_LARGE)
                        }
                        Some(&function) => StepKind::Launch {
                            function,
                            params: args.to_vec(),
                            created: be32(payload, 4),
                        },
                    }
                }
            }
            wire::CALL_COPY_IN if payload.len() >= wire::COPY_IN_FIELDS_LEN => StepKind::CopyIn {
                handle: be32(payload, 0),
                offset: be32(payload, 4),
                data: payload[wire::COPY_IN_FIELDS_LEN..].to_vec(),
            },
            wire::CALL_COPY_OUT if payload.len() == wire::COPY_OUT_LEN => StepKind::CopyOut {
                handle: be32(payload, 0),
                offset: be32(payload, 4),
                length: be32(payload, 8),
                row: be32(payload, 8),
                stride: be32(payload, 8),
            },
            wire::CALL_COPY_OUT if payload.len() == wire::COPY_OUT_ROWS_LEN => {
                let (row, stride, count) = (be32(payload, 8), be32(payload, 12), be32(payload, 16));
                match row.checked_mul(count) {
                    Some(length) if stride >= row => StepKind::CopyOut {
                        handle: be32(payload, 0),
                        offset: be32(payload, 4),
                        length,
                        row,
                        stride,
                    },
                    _ => StepKind::Fail(status::BAD_PARAM),
                }
            }
            wire::CALL_RECORD_EVENT if payload.len() == 4 => StepKind::Record { event: be32(payload, 0) },
            wire::CALL_WAIT_EVENT if payload.len() == 4 => StepKind::Wait { event: be32(payload, 0) },
            _ => StepKind::Fail(status::BAD_PARAM),
        };
        let need = step_bytes(&kind);
        if (self.memory_free() as usize) < need + RUN_RESERVE {
            return false;
        }
        self.queue_step(h.context, h.stream, h.request, kind);
        true
    }

    /// Puts a step at the end of a stream's queue. A stream that has failed drops it instead.
    fn queue_step(&mut self, ctx: u32, s: u32, request: u32, mut kind: StepKind) {
        let at = self.now + self.config.timing.map_or(0, |t| u64::from(t.request_cycles));
        let serial = self.next_serial;
        self.next_serial += 1;
        let context = self.contexts.get_mut(&ctx).expect("a context");
        let stream = context.streams.get_mut(&s).expect("a stream");
        let failed = stream.failed.is_some();
        // An event is bound when its record arrives, so a wait that arrives later finds it
        // however the streams take turns.
        if let StepKind::Record { event } = kind {
            if event != 0 && !context.events.contains_key(&event) {
                let time = failed.then_some(at.max(stream.last_done));
                context.events.insert(event, Event { stream: s, at, time, freed: false });
            } else if !failed {
                kind = StepKind::Fail(status::BAD_EVENT);
            }
        }
        if failed {
            return;
        }
        if let StepKind::Wait { event } = kind {
            if context.events.get(&event).is_some_and(|e| e.freed) {
                kind = StepKind::Fail(status::BAD_EVENT);
            }
        }
        if matches!(kind, StepKind::Launch { .. } | StepKind::CopyIn { .. } | StepKind::CopyOut { .. }) {
            if let Some(tr) = context.trace.as_mut() {
                tr.add(Record {
                    serial,
                    stream: s,
                    request,
                    arrived: at,
                    started: None,
                    ended: None,
                    taken: None,
                    waiting: false,
                });
            }
        }
        stream.queue.push_back(Queued { request, serial, at, kind });
    }

    /// The statistics reply, for one context or for all of them
    pub fn statistics(&self, only: Option<u32>) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.config.memory_total.to_be_bytes());
        out.extend_from_slice(&self.memory_free().to_be_bytes());
        let shown: Vec<(&u32, &Context<E>)> = self
            .contexts
            .iter()
            .filter(|(c, _)| only.is_none_or(|o| o == **c))
            .collect();
        out.extend_from_slice(&(shown.len() as u16).to_be_bytes());
        for (&c, ctx) in shown {
            let (plain, opaque) = ctx.space.usage();
            out.extend_from_slice(&c.to_be_bytes());
            out.extend_from_slice(&(plain as u32).to_be_bytes());
            out.extend_from_slice(&(opaque as u32).to_be_bytes());
            out.extend_from_slice(&(ctx.modules.len() as u16).to_be_bytes());
            let module_bytes: usize = ctx.modules.values().map(|m| m.size).sum();
            out.extend_from_slice(&(module_bytes as u32).to_be_bytes());
            let cycles: u64 = ctx.streams.values().map(|st| st.cycles).sum();
            out.extend_from_slice(&cycles.to_be_bytes());
            out.extend_from_slice(&(ctx.streams.len() as u16).to_be_bytes());
            for (&s, st) in &ctx.streams {
                out.extend_from_slice(&s.to_be_bytes());
                out.extend_from_slice(&(st.queue.len() as u16).to_be_bytes());
                out.push(u8::from(st.running.is_some() || st.copying.is_some()));
                out.extend_from_slice(&st.cycles.to_be_bytes());
                out.extend_from_slice(&st.handled.to_be_bytes());
            }
        }
        let faults: Vec<&FaultRecord> = self
            .faults
            .iter()
            .filter(|f| only.is_none_or(|o| o == f.context))
            .collect();
        out.extend_from_slice(&(faults.len() as u16).to_be_bytes());
        for f in faults {
            for v in [f.context, f.stream, f.kind, f.address] {
                out.extend_from_slice(&v.to_be_bytes());
            }
        }
        out.extend_from_slice(&self.overhead_cycles.to_be_bytes());
        out.extend_from_slice(&self.bus_cycles.to_be_bytes());
        out
    }

    /// Tells whether an event has happened, and when. It also gives the first error of the
    /// event's stream, as a status and the request number of the step, and clears it. A status
    /// of 0 means there is none.
    pub fn read_event(&mut self, ctx: u32, handle: u32) -> Result<(bool, u64, (Status, u32)), Status> {
        let reply_at = self.now + self.config.timing.map_or(0, |t| u64::from(t.request_cycles));
        let timed = self.config.timing.is_some();
        let context = self.contexts.get_mut(&ctx).ok_or(status::BAD_CONTEXT)?;
        let ev = context.events.get(&handle).filter(|e| !e.freed).ok_or(status::BAD_EVENT)?;
        let (happened, time) = match ev.time {
            Some(t) if !timed || t <= reply_at => (true, t),
            _ => (false, 0),
        };
        let error = context
            .streams
            .get_mut(&ev.stream)
            .and_then(|s| s.failed.take())
            .unwrap_or((status::NO_ERR, 0));
        Ok((happened, time, error))
    }

    /// Tells whether every step queued on a stream has ended, and gives the stream's first
    /// error and clears it.
    pub fn stream_query(&mut self, ctx: u32, s: u32) -> Result<(bool, (Status, u32)), Status> {
        let reply_at = self.now + self.config.timing.map_or(0, |t| u64::from(t.request_cycles));
        let timed = self.config.timing.is_some();
        let context = self.contexts.get_mut(&ctx).ok_or(status::BAD_CONTEXT)?;
        let stream = context.streams.get_mut(&s).ok_or(status::BAD_STREAM)?;
        let idle = stream.running.is_none()
            && stream.copying.is_none()
            && stream.queue.is_empty()
            && (!timed || stream.last_done <= reply_at);
        let error = stream.failed.take().unwrap_or((status::NO_ERR, 0));
        Ok((idle, error))
    }

    /// Frees an event for the host. Steps already queued that wait for it still see it happen. It
    /// goes away once it has happened and nothing queued waits for it, and its number can be used
    /// again only then.
    pub fn free_event(&mut self, ctx: u32, handle: u32) -> Result<(), Status> {
        let context = self.contexts.get_mut(&ctx).ok_or(status::BAD_CONTEXT)?;
        let ev = context.events.get_mut(&handle).filter(|e| !e.freed).ok_or(status::BAD_EVENT)?;
        ev.freed = true;
        context.drop_freed_events();
        Ok(())
    }

    /// Turns the trace on for a context with room for `count` records.
    pub fn trace_on(&mut self, ctx: u32, count: u32) -> Result<(), Status> {
        if count == 0 {
            return Err(status::BAD_PARAM);
        }
        let old = self.contexts.get(&ctx).ok_or(status::BAD_CONTEXT)?.trace.as_ref().map_or(0, Trace::size);
        let size = count as usize * crate::trace::RECORD_LEN;
        if size > self.memory_free() as usize + old {
            return Err(status::NO_MEMORY);
        }
        self.contexts.get_mut(&ctx).ok_or(status::BAD_CONTEXT)?.trace = Some(Trace::new(count as usize));
        Ok(())
    }

    pub fn trace_off(&mut self, ctx: u32) -> Result<(), Status> {
        self.contexts.get_mut(&ctx).ok_or(status::BAD_CONTEXT)?.trace = None;
        Ok(())
    }

    /// Reads and removes the records that are complete so far.
    pub fn trace_read(&mut self, ctx: u32) -> Result<Vec<u8>, Status> {
        let context = self.contexts.get_mut(&ctx).ok_or(status::BAD_CONTEXT)?;
        context.trace.as_mut().map(Trace::read).ok_or(status::BAD_PARAM)
    }

    /// Finds a built-in for a context and gives its id there and its schema.
    pub fn find_builtin(&mut self, ctx: u32, name: &[u8], version: u32) -> Result<(u32, &'static str), Status> {
        let context = self.contexts.get_mut(&ctx).ok_or(status::BAD_CONTEXT)?;
        let id = context
            .space
            .builtin_id(&self.builtins, name, version)
            .ok_or(status::NOT_FOUND)?;
        let schema = self.builtins.find(name, version).map(|b| b.schema).unwrap_or("");
        Ok((id, schema))
    }

    fn device_info(&self) -> Vec<u8> {
        let c = &self.config;
        let arches = self.executor.arches();
        let mut info = Vec::new();
        info.extend_from_slice(&u32::from(RUNTIME_VERSION).to_be_bytes());
        info.extend_from_slice(&(arches.len() as u16).to_be_bytes());
        for a in arches {
            info.extend_from_slice(a);
        }
        info.extend_from_slice(&c.memory_total.to_be_bytes());
        info.extend_from_slice(&self.memory_free().to_be_bytes());
        info.extend_from_slice(&c.max_send.to_be_bytes());
        info.extend_from_slice(&c.max_receive.to_be_bytes());
        let name = &c.name.as_bytes()[..c.name.len().min(255)];
        info.push(name.len() as u8);
        info.extend_from_slice(name);
        info.extend_from_slice(&c.timing.map_or(0, |t| t.clock_hz).to_be_bytes());
        info
    }

    fn list_builtins(&self, first: usize) -> Vec<u8> {
        let entries = self.builtins.entries();
        let shown = entries.get(first..).unwrap_or(&[]);
        let shown = &shown[..shown.len().min(wire::LIST_BUILTINS_MAX)];
        let mut list = Vec::new();
        list.extend_from_slice(&(entries.len() as u32).to_be_bytes());
        list.extend_from_slice(&(first as u32).to_be_bytes());
        list.extend_from_slice(&(shown.len() as u32).to_be_bytes());
        for b in shown {
            list.extend_from_slice(&b.version.to_be_bytes());
            list.push(b.name.len() as u8);
            list.extend_from_slice(b.name.as_bytes());
            list.extend_from_slice(&(b.schema.len() as u16).to_be_bytes());
            list.extend_from_slice(b.schema.as_bytes());
        }
        list
    }

    /// Opens a context and gives its number, which is never 0. The context has no streams
    /// until the host creates them.
    pub fn open_context(&mut self) -> Result<u32, Status> {
        if self.contexts.len() >= self.config.max_contexts {
            return Err(status::NO_MEMORY);
        }
        let contexts = &self.contexts;
        let ctx = fresh(&mut self.next_context, |c| contexts.contains_key(&c));
        self.contexts.insert(ctx, Context::new());
        Ok(ctx)
    }

    /// A stream number that no stream on the device has
    fn fresh_stream(&mut self) -> u32 {
        let contexts = &self.contexts;
        fresh(&mut self.next_stream, |s| {
            contexts.values().any(|c| c.streams.contains_key(&s))
        })
    }

    /// Closes a context and frees everything it owns. The steps still running or waiting on its
    /// streams are dropped.
    pub fn close_context(&mut self, ctx: u32) -> Result<(), Status> {
        let context = self.contexts.remove(&ctx).ok_or(status::BAD_CONTEXT)?;
        for m in context.modules.into_values() {
            self.executor.unload(m.exec);
        }
        // Read data the context queued and the Mac hasn't read goes with it.
        self.outbox.retain(|m| m.owner != ctx);
        Ok(())
    }

    /// Adds a stream to a context and gives its number, which is never 0.
    pub fn create_stream(&mut self, ctx: u32) -> Result<u32, Status> {
        let max = self.config.max_streams;
        let context = self.contexts.get(&ctx).ok_or(status::BAD_CONTEXT)?;
        if context.streams.len() >= max {
            return Err(status::NO_MEMORY);
        }
        let s = self.fresh_stream();
        let context = self.contexts.get_mut(&ctx).ok_or(status::BAD_CONTEXT)?;
        context.streams.insert(s, Stream::new());
        Ok(s)
    }

    /// Removes a stream from a context. The steps it had are dropped, and its events happen.
    pub fn destroy_stream(&mut self, ctx: u32, s: u32) -> Result<(), Status> {
        let t = self.clock_now();
        let context = self.contexts.get_mut(&ctx).ok_or(status::BAD_CONTEXT)?;
        context.streams.remove(&s).ok_or(status::BAD_STREAM)?;
        for ev in context.events.values_mut().filter(|e| e.stream == s && e.time.is_none()) {
            ev.time = Some(ev.at.max(t));
        }
        Ok(())
    }

    /// Takes one piece of a module image. A piece is the image's total length, its own offset
    /// and its bytes. It gives 0 until the last piece comes, and then the module's handle.
    /// A piece at offset 0 starts the load over, and a context has one load in progress.
    pub fn load_piece(&mut self, ctx: u32, piece: &[u8]) -> Result<u32, (Status, Vec<u8>)> {
        let none = |e: Status| (e, Vec::new());
        if piece.len() < 8 {
            return Err(none(status::BAD_PARAM));
        }
        let (total, offset, bytes) = (be32(piece, 0) as usize, be32(piece, 4) as usize, &piece[8..]);
        let free = self.memory_free() as usize;
        let context = self.contexts.get_mut(&ctx).ok_or(none(status::BAD_CONTEXT))?;
        if offset == 0 {
            context.loading = None;
            if total == 0 {
                return Err(none(status::BAD_PARAM));
            }
            if total > free {
                return Err(none(status::NO_MEMORY));
            }
            context.loading = Some(Loading { total, data: Vec::with_capacity(total) });
        }
        let Some(l) = context.loading.as_mut() else {
            return Err(none(status::BAD_PARAM));
        };
        if l.total != total || l.data.len() != offset || offset + bytes.len() > total {
            context.loading = None;
            return Err(none(status::BAD_PARAM));
        }
        l.data.extend_from_slice(bytes);
        if l.data.len() < total {
            return Ok(0);
        }
        let image = context.loading.take().expect("a load").data;
        self.load_module(ctx, &image)
    }

    /// Loads a module image into a context and gives its handle, which is never 0. When the
    /// module imports a built-in the device doesn't have, the error comes with that
    /// built-in's version and name as the reply's payload.
    pub fn load_module(&mut self, ctx: u32, image: &[u8]) -> Result<u32, (Status, Vec<u8>)> {
        let free = self.memory_free() as usize;
        let context = self
            .contexts
            .get_mut(&ctx)
            .ok_or((status::BAD_CONTEXT, Vec::new()))?;
        let image = Image::parse(image).map_err(|e| match e {
            ModuleError::Bad | ModuleError::WrongAbi => (status::BAD_MODULE, Vec::new()),
        })?;
        let (arch, section) = image
            .pick(self.executor.arches())
            .ok_or((status::WRONG_ARCH, Vec::new()))?;
        if context.modules.len() >= self.config.max_modules {
            return Err((status::NO_MEMORY, Vec::new()));
        }
        let registry = &self.builtins;
        let space = &mut context.space;
        let loaded = self
            .executor
            .load(arch, section, &mut |name, version| space.builtin_id(registry, name, version))
            .map_err(|e| match e {
                LoadError::Status(s) => (s, Vec::new()),
                LoadError::MissingImport(m) => {
                    let mut detail = m.version.to_be_bytes().to_vec();
                    let name = &m.name[..m.name.len().min(255)];
                    detail.push(name.len() as u8);
                    detail.extend_from_slice(name);
                    (status::MISSING_IMPORT, detail)
                }
            })?;
        if loaded.size > free {
            return Err((status::NO_MEMORY, Vec::new()));
        }
        let modules = &context.modules;
        let handle = fresh(&mut context.next_module, |m| modules.contains_key(&m));
        context.modules.insert(
            handle,
            ModuleEntry {
                exports: loaded.exports,
                size: loaded.size,
                exec: loaded.exec,
            },
        );
        Ok(handle)
    }

    /// Finds a function by name in a loaded module of a context and gives its handle, which
    /// is never 0. A handle is good only in the context that found it.
    pub fn find_function(&mut self, ctx: u32, module: u32, name: &[u8]) -> Result<u32, Status> {
        let context = self.contexts.get_mut(&ctx).ok_or(status::BAD_CONTEXT)?;
        let loaded = context.modules.get(&module).ok_or(status::NOT_FOUND)?;
        let export = loaded
            .exports
            .iter()
            .position(|e| e == name)
            .ok_or(status::NOT_FOUND)?;
        let f = Function { module, export };
        let i = match context.functions.iter().position(|&g| g == f) {
            Some(i) => i,
            None => {
                context.functions.push(f);
                context.functions.len() - 1
            }
        };
        Ok(i as u32 + 1)
    }

    /// Drops everything a stream has queued, as the stream fails. Each event recorded in it
    /// happens at once, so a stream that waits for one doesn't wait for good.
    fn fail_stream(&mut self, ctx: u32, s: u32, st: Status, request: u32) {
        let t = self.clock_now();
        let Some(context) = self.contexts.get_mut(&ctx) else { return };
        let Some(stream) = context.streams.get_mut(&s) else { return };
        if stream.failed.is_none() {
            stream.failed = Some((st, request));
        }
        stream.last_done = stream.last_done.max(t);
        stream.copying = None;
        let done = stream.last_done;
        for q in stream.queue.drain(..) {
            match q.kind {
                StepKind::Record { event } => {
                    if let Some(ev) = context.events.get_mut(&event) {
                        ev.time = Some(ev.at.max(done));
                    }
                }
                StepKind::Launch { .. } | StepKind::CopyIn { .. } | StepKind::CopyOut { .. } => {
                    if let Some(tr) = context.trace.as_mut() {
                        tr.update(q.serial, |r| r.ended = Some(done));
                    }
                }
                _ => {}
            }
        }
    }

    /// Moves every stream on as far as it goes without running a kernel.
    fn advance_all(&mut self) {
        loop {
            let streams: Vec<(u32, u32)> = self
                .contexts
                .iter()
                .flat_map(|(&c, ctx)| ctx.streams.keys().map(move |&s| (c, s)))
                .collect();
            let mut progressed = false;
            for (c, s) in streams {
                progressed |= self.advance(c, s);
            }
            if !progressed {
                for context in self.contexts.values_mut() {
                    context.drop_freed_events();
                }
                return;
            }
        }
    }

    /// Takes the steps at the front of a stream's queue that need no kernel, and starts the
    /// next launch when nothing runs there. It gives true when it did anything.
    fn advance(&mut self, ctx: u32, s: u32) -> bool {
        let mut progressed = false;
        loop {
            let free = self.memory_free() as usize;
            let Some(context) = self.contexts.get_mut(&ctx) else { return progressed };
            let Some(stream) = context.streams.get_mut(&s) else { return progressed };
            if stream.running.is_some() {
                return progressed;
            }
            if stream.copying.is_some() {
                progressed |= self.send_copy_out(ctx, s);
                let still = self
                    .contexts
                    .get(&ctx)
                    .and_then(|c| c.streams.get(&s))
                    .is_some_and(|st| st.copying.is_some());
                if still {
                    return progressed;
                }
                continue;
            }
            let Some(front) = stream.queue.front() else { return progressed };
            match &front.kind {
                StepKind::Record { event } => {
                    let event = *event;
                    stream.queue.pop_front();
                    stream.handled += 1;
                    if let Some(ev) = context.events.get_mut(&event) {
                        ev.time = Some(ev.at.max(stream.last_done));
                    }
                }
                StepKind::Wait { event } => match context.events.get(event).map(|e| e.time) {
                    Some(None) => return progressed,
                    Some(Some(t)) => {
                        stream.queue.pop_front();
                        stream.handled += 1;
                        stream.last_done = stream.last_done.max(t);
                    }
                    None => {
                        let q = stream.queue.pop_front().expect("a step");
                        stream.handled += 1;
                        self.fail_stream(ctx, s, status::BAD_EVENT, q.request);
                    }
                },
                StepKind::Fail(st) => {
                    let st = *st;
                    let q = stream.queue.pop_front().expect("a step");
                    stream.handled += 1;
                    self.fail_stream(ctx, s, st, q.request);
                }
                StepKind::CopyIn { .. } => {
                    let q = stream.queue.pop_front().expect("a step");
                    self.copy_in(ctx, s, q);
                }
                StepKind::CopyOut { .. } => {
                    let q = stream.queue.pop_front().expect("a step");
                    self.begin_copy_out(ctx, s, q);
                }
                StepKind::Launch { .. } => {
                    let q = stream.queue.pop_front().expect("a step");
                    self.start_launch(ctx, s, q, free + STEP_BYTES);
                }
            }
            progressed = true;
        }
    }

    /// Starts a launch whose turn has come. A launch that can't start fails its stream.
    fn start_launch(&mut self, ctx: u32, s: u32, q: Queued, free: usize) {
        let StepKind::Launch { function, params, created } = q.kind else {
            return;
        };
        let free = free + params.len();
        let t = self.clock_now().max(q.at);
        let context = self.contexts.get_mut(&ctx).expect("a context");
        let started = match context.modules.get(&function.module) {
            None => Err(status::BAD_FUNCTION),
            Some(m) => self
                .executor
                .start(&m.exec, function.export, &params)
                .and_then(|st| {
                    if st.size > free {
                        Err(status::NO_MEMORY)
                    } else {
                        Ok(Running {
                            request: q.request,
                            serial: q.serial,
                            exec: st.exec,
                            created: (created != 0).then_some(created),
                            size: st.size,
                        })
                    }
                }),
        };
        let stream = context.streams.get_mut(&s).expect("a stream");
        match started {
            Ok(r) => {
                stream.running = Some(r);
                if let Some(tr) = context.trace.as_mut() {
                    tr.update(q.serial, |rec| rec.started = Some(t));
                }
            }
            Err(e) => {
                self.launches += 1;
                stream.handled += 1;
                stream.last_done = stream.last_done.max(t);
                if let Some(tr) = context.trace.as_mut() {
                    tr.update(q.serial, |rec| rec.ended = Some(t));
                }
                self.fail_stream(ctx, s, e, q.request);
            }
        }
    }

    /// Ends a copy step on a stream. `ended` is the device clock cycle at which the step was
    /// done and `spent` the cycles it took.
    fn end_copy(&mut self, ctx: u32, s: u32, serial: u64, started: u64, ended: u64, spent: u64) {
        let Some(context) = self.contexts.get_mut(&ctx) else { return };
        let Some(stream) = context.streams.get_mut(&s) else { return };
        stream.cycles += spent;
        stream.handled += 1;
        stream.last_done = stream.last_done.max(ended);
        if let Some(tr) = context.trace.as_mut() {
            tr.update(serial, |r| {
                r.started.get_or_insert(started);
                r.ended = Some(ended);
            });
        }
    }

    /// Runs a copy in whose turn has come. The firmware does it, so it takes the device's time
    /// and no kernel runs. A copy that can't go through fails its stream.
    fn copy_in(&mut self, ctx: u32, s: u32, q: Queued) {
        let StepKind::CopyIn { handle, offset, data } = q.kind else {
            return;
        };
        let timed = self.config.timing.is_some();
        let t = self.clock_now().max(q.at);
        let context = self.contexts.get_mut(&ctx).expect("a context");
        let done = match context.space.write(handle, offset, &data) {
            status::NO_ERR => Ok(()),
            e => Err(e),
        };
        let spent = if done.is_ok() { COPY_IN_COST.cycles(data.len()) } else { 0 };
        let ended = if timed { t + spent } else { 0 };
        if timed {
            self.kernel_clock = ended;
        }
        self.end_copy(ctx, s, q.serial, t, ended, spent);
        if let Err(e) = done {
            self.fail_stream(ctx, s, e, q.request);
        }
    }

    /// Starts a copy out whose turn has come. It checks the memory and the whole range first. The
    /// stream then holds the copy until the last message is queued.
    fn begin_copy_out(&mut self, ctx: u32, s: u32, q: Queued) {
        let StepKind::CopyOut { handle, offset, length, row, stride } = q.kind else {
            return;
        };
        let t = self.clock_now().max(q.at);
        let context = self.contexts.get_mut(&ctx).expect("a context");
        let good = span(length, row, stride).is_some_and(|n| context.space.read(handle, offset, n).is_some());
        if !good {
            self.end_copy(ctx, s, q.serial, t, t, 0);
            self.fail_stream(ctx, s, status::BAD_MEM, q.request);
            return;
        }
        if length == 0 {
            self.end_copy(ctx, s, q.serial, t, t, 0);
            return;
        }
        if let Some(tr) = context.trace.as_mut() {
            tr.update(q.serial, |r| r.started = Some(t));
        }
        let stream = context.streams.get_mut(&s).expect("a stream");
        stream.copying = Some(Copying {
            request: q.request,
            serial: q.serial,
            handle,
            offset,
            row,
            stride,
            sent: 0,
            left: length,
            started: false,
            at: q.at,
        });
    }

    /// Queues the next read data messages of the copy out that a stream holds, as far as the
    /// device's memory has room. The step ends when the last message is queued. It gives true
    /// when it queued anything or ended the step.
    fn send_copy_out(&mut self, ctx: u32, s: u32) -> bool {
        let timed = self.config.timing.is_some();
        let max_payload = (self.config.max_receive as usize).saturating_sub(4 + wire::MESSAGE_HEADER_LEN);
        let mut progressed = false;
        loop {
            let free = self.memory_free() as usize;
            let t = self.clock_now();
            let Some(context) = self.contexts.get_mut(&ctx) else { return progressed };
            let Some(stream) = context.streams.get_mut(&s) else { return progressed };
            let Some(c) = stream.copying.as_ref() else { return progressed };
            let (request, serial, handle, offset, row, stride, sent, left, started, at) =
                (c.request, c.serial, c.handle, c.offset, c.row, c.stride, c.sent, c.left, c.started, c.at);
            let want = (left as usize).min(max_payload);
            let room = free.saturating_sub(RUN_RESERVE + wire::MESSAGE_HEADER_LEN);
            let chunk = want.min(room);
            let whole = span(sent + left, row, stride).unwrap_or(u32::MAX);
            let Some(block) = context.space.read(handle, offset, whole) else {
                // Another stream freed the memory or made it smaller.
                self.end_copy(ctx, s, serial, t, t, 0);
                self.fail_stream(ctx, s, status::BAD_MEM, request);
                return true;
            };
            if chunk < want.min(MIN_CHUNK) {
                return progressed;
            }
            let mut payload = Vec::with_capacity(chunk);
            while payload.len() < chunk {
                let at = sent as usize + payload.len();
                let (line, column) = (at / row as usize, at % row as usize);
                let from = line * stride as usize + column;
                let n = (row as usize - column).min(chunk - payload.len());
                payload.extend_from_slice(&block[from..from + n]);
            }
            let cost = COPY_OUT_COST;
            let cycles = if started { 0 } else { u64::from(cost.fixed) }
                + u64::from(cost.per_byte_q8) * chunk as u64 / 256;
            let begin = t.max(at);
            let ready = if timed { begin + cycles } else { 0 };
            if timed {
                self.kernel_clock = ready;
            }
            let last = left as usize == chunk;
            let tag = (last && context.trace.is_some()).then_some(serial);
            let stream = context.streams.get_mut(&s).expect("a stream");
            let c = stream.copying.as_mut().expect("a copy");
            c.sent += chunk as u32;
            c.left -= chunk as u32;
            c.started = true;
            if last {
                stream.copying = None;
            }
            stream.cycles += cycles;
            wire::enqueue(
                &mut self.outbox,
                Message {
                    kind: wire::KIND_READ_DATA,
                    status: status::NO_ERR,
                    request,
                    payload,
                    ready,
                    tag,
                    owner: ctx,
                },
            );
            progressed = true;
            if last {
                stream.handled += 1;
                stream.last_done = stream.last_done.max(ready);
                if let Some(tr) = context.trace.as_mut() {
                    tr.update(serial, |r| {
                        r.ended = Some(ready);
                        r.waiting = true;
                    });
                }
                return true;
            }
        }
    }

    /// The next stream after the one that ran last that has a launch running
    fn next_runnable(&self) -> Option<(u32, u32)> {
        let mut ready = self.contexts.iter().flat_map(|(&c, ctx)| {
            ctx.streams
                .iter()
                .filter_map(move |(&s, st)| st.running.is_some().then_some((c, s)))
        });
        let first = ready.next();
        match self.last_run {
            Some(last) => first.into_iter().chain(ready).find(|&k| k > last).or(first),
            None => first,
        }
    }

    /// Runs kernels for at most about `budget` instructions in all, and gives true when a
    /// kernel could still run. Streams take turns a slice at a time.
    pub fn run(&mut self, budget: u32) -> bool {
        self.advance_all();
        let mut left = budget;
        if let Some(t) = self.config.timing {
            // Work that a request started can't begin before the firmware has handled it.
            if self.next_runnable().is_some() {
                self.kernel_clock = self.kernel_clock.max(self.now + u64::from(t.request_cycles));
            }
        }
        loop {
            let Some((c, s)) = self.next_runnable() else {
                return false;
            };
            if left == 0 {
                return true;
            }
            if let Some(t) = self.config.timing {
                if self.kernel_clock >= self.now + t.lookahead_cycles {
                    return true;
                }
            }
            let slice = self.config.slice.min(left);
            left -= slice;
            self.last_run = Some((c, s));
            self.run_slice(c, s, slice);
            self.advance_all();
        }
    }

    /// Runs kernels until none can run. A kernel that never returns keeps this from returning,
    /// so a device should call [`Runtime::run`] with a budget instead.
    pub fn run_until_idle(&mut self) {
        while self.run(u32::MAX) {}
    }

    fn run_slice(&mut self, c: u32, s: u32, slice: u32) {
        let free = self.memory_free() as usize;
        let context = self.contexts.get_mut(&c).expect("a runnable context");
        let stream = context.streams.get_mut(&s).expect("a runnable stream");
        let mut running = stream.running.take().expect("a running launch");
        let cycles_before = self.executor.launch_cycles(&running.exec);
        let now_ms = match self.config.timing {
            Some(t) => (self.kernel_clock / u64::from((t.clock_hz / 1000).max(1))) as u32,
            None => self.executor.ticks(),
        };
        let mut host = LaunchHost {
            registry: &self.builtins,
            space: &mut context.space,
            created: &mut running.created,
            room: free,
            log: self.config.log,
            now_ms,
            env_call_cycles: self.config.timing.map_or(0, |t| u64::from(t.env_call_cycles)),
            builtin_cycles: 0,
            env_cycles: 0,
        };
        let step = self.executor.run(&mut running.exec, &mut host, slice);
        let (builtin_cycles, env_cycles) = (host.builtin_cycles, host.env_cycles);
        let kernel_cycles = self.executor.launch_cycles(&running.exec) - cycles_before + env_cycles;
        if self.config.timing.is_some() {
            self.kernel_clock += kernel_cycles + builtin_cycles;
        }
        let stream = self
            .contexts
            .get_mut(&c)
            .and_then(|ctx| ctx.streams.get_mut(&s))
            .expect("a runnable stream");
        stream.cycles += kernel_cycles + builtin_cycles;
        let ended = self.kernel_clock;
        let st = match step {
            Step::Yielded => {
                stream.running = Some(running);
                return;
            }
            Step::Returned(v) => v as Status,
            Step::Faulted(f) => {
                if self.faults.len() >= MAX_FAULTS {
                    self.faults.pop_front();
                }
                self.faults.push_back(FaultRecord {
                    context: c,
                    stream: s,
                    kind: f.kind,
                    address: f.address,
                });
                status::KERNEL_FAULT
            }
        };
        stream.handled += 1;
        stream.last_done = stream.last_done.max(ended);
        self.launches += 1;
        let (request, serial) = (running.request, running.serial);
        drop(running);
        if let Some(tr) = self.contexts.get_mut(&c).and_then(|ctx| ctx.trace.as_mut()) {
            tr.update(serial, |r| r.ended = Some(ended));
        }
        if st != status::NO_ERR {
            self.fail_stream(c, s, st, request);
        }
    }
}

fn be32(p: &[u8], i: usize) -> u32 {
    u32::from_be_bytes([p[i], p[i + 1], p[i + 2], p[i + 3]])
}
