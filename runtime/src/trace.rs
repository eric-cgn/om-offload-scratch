//! What the runtime keeps to date a stream's work: events and the optional trace

use alloc::collections::VecDeque;
use alloc::vec::Vec;

/// The length of a trace record on the wire
pub const RECORD_LEN: usize = 40;
/// The most records one trace read gives
pub const READ_MAX: usize = 64;

/// An event that a stream's work so far leads up to
pub struct Event {
    pub stream: u32,
    /// The device clock cycle at which the firmware had handled the request that made it
    pub at: u64,
    /// The device clock cycle at which the event happened
    pub time: Option<u64>,
    /// The host freed it. It stays until it has happened and no queued step waits for it.
    pub freed: bool,
}

/// What the trace knows about one launch
pub struct Record {
    pub serial: u64,
    pub stream: u32,
    pub request: u32,
    pub arrived: u64,
    pub started: Option<u64>,
    pub ended: Option<u64>,
    pub taken: Option<u64>,
    /// A result was queued and the host hasn't read it yet
    pub waiting: bool,
}

impl Record {
    fn complete(&self) -> bool {
        self.ended.is_some() && !self.waiting
    }
}

/// A ring of records for one context
pub struct Trace {
    pub capacity: usize,
    pub ring: VecDeque<Record>,
    /// The records dropped to make room since the trace was turned on
    pub dropped: u32,
}

impl Trace {
    pub fn new(capacity: usize) -> Self {
        Self { capacity, ring: VecDeque::new(), dropped: 0 }
    }

    /// The memory the trace takes
    pub fn size(&self) -> usize {
        self.capacity * RECORD_LEN
    }

    pub fn add(&mut self, r: Record) {
        if self.ring.len() >= self.capacity {
            self.ring.pop_front();
            self.dropped += 1;
        }
        self.ring.push_back(r);
    }

    /// Changes the record with this serial, if the ring still has it.
    pub fn update(&mut self, serial: u64, f: impl FnOnce(&mut Record)) {
        if let Some(r) = self.ring.iter_mut().rev().find(|r| r.serial == serial) {
            f(r);
        }
    }

    /// Removes the records that are complete, oldest first, and encodes them. The reply starts
    /// with the dropped count and the number of records.
    pub fn read(&mut self) -> Vec<u8> {
        let mut records = Vec::new();
        let mut n = 0u32;
        while n < READ_MAX as u32 && self.ring.front().is_some_and(Record::complete) {
            let r = self.ring.pop_front().unwrap();
            records.extend_from_slice(&r.stream.to_be_bytes());
            records.extend_from_slice(&r.request.to_be_bytes());
            for t in [Some(r.arrived), r.started, r.ended, r.taken] {
                records.extend_from_slice(&t.unwrap_or(0).to_be_bytes());
            }
            n += 1;
        }
        let mut out = self.dropped.to_be_bytes().to_vec();
        out.extend_from_slice(&n.to_be_bytes());
        out.extend_from_slice(&records);
        out
    }
}
