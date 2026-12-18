//! Top-level framing of one reassembled stream.
//!
//! A faithful port of `FrameCollectorScanner` in `_framing.py`. The wire
//! header is five bytes: little-endian u16 total length, one flag byte,
//! little-endian u16 opcode.

use crate::counters::{Counters, C};

pub const MAX_MESSAGE_LENGTH: usize = 0xFFFF;
const MAX_UNSYNCHRONIZED_BUFFER: usize = MAX_MESSAGE_LENGTH + 4;

/// A set of 16-bit opcodes.
pub struct OpcodeSet {
    bits: Box<[u64; 1024]>,
    pub all: bool,
    pub empty: bool,
}

impl OpcodeSet {
    pub fn none() -> Self {
        Self {
            bits: Box::new([0u64; 1024]),
            all: false,
            empty: true,
        }
    }

    pub fn everything() -> Self {
        Self {
            bits: Box::new([u64::MAX; 1024]),
            all: true,
            empty: false,
        }
    }

    pub fn from_opcodes(opcodes: &[u16]) -> Self {
        let mut set = Self::none();
        for &opcode in opcodes {
            set.bits[(opcode >> 6) as usize] |= 1u64 << (opcode & 63);
            set.empty = false;
        }
        set
    }

    #[inline]
    pub fn contains(&self, opcode: u16) -> bool {
        self.bits[(opcode >> 6) as usize] & (1u64 << (opcode & 63)) != 0
    }
}

pub enum Record {
    Frame {
        generation: u64,
        index: u64,
        stream_sequence: i64,
        timestamp: f64,
        /// Range of the message inside `Output::arena`.
        start: usize,
        length: usize,
        standalone: bool,
        /// Frames found so far, wanted or not, this one included.
        frames_seen: u64,
    },
    FlowStart {
        generation: u64,
        source_ip: u32,
        source_port: u16,
        destination_ip: u32,
        destination_port: u16,
        timestamp: f64,
        syn: bool,
    },
    Gap {
        generation: u64,
        resume_sequence: i64,
        lost_bytes: i64,
        cause: &'static str,
        frames_seen: u64,
    },
    Evicted {
        generation: u64,
        frames_seen: u64,
    },
    FlowClose {
        generation: u64,
        cause: &'static str,
        frames_seen: u64,
    },
    Rejected {
        reason: &'static str,
        timestamp: f64,
        source_port: u16,
    },
    End,
}

#[derive(Default)]
pub struct Output {
    pub records: Vec<Record>,
    pub arena: Vec<u8>,
}

/// Everything a flow needs while it processes one call.
pub struct Env<'a> {
    pub out: &'a mut Output,
    pub wanted: &'a OpcodeSet,
    pub hints: &'a OpcodeSet,
    pub counters: &'a Counters,
}

#[derive(Clone, Copy)]
pub struct Context {
    pub timestamp: f64,
    pub generation: u64,
    pub stream_start: i64,
}

#[inline]
fn le16(data: &[u8], at: usize) -> usize {
    u16::from_le_bytes([data[at], data[at + 1]]) as usize
}

#[derive(Default)]
pub struct Framer {
    buffer: Vec<u8>,
    /// Consumed prefix of `buffer`; the live bytes are `buffer[head..]`.
    head: usize,
    buffer_start_sequence: Option<i64>,
    frame_index: u64,
    synchronized: bool,
    framed_stream_start: Option<i64>,
}

impl Framer {
    #[inline]
    fn live(&self) -> &[u8] {
        &self.buffer[self.head..]
    }

    #[inline]
    fn live_len(&self) -> usize {
        self.buffer.len() - self.head
    }

    pub fn buffered(&self) -> usize {
        self.live_len()
    }

    pub fn reset(&mut self, counters: &Counters) {
        counters.add(C::bytes_unframed, self.live_len() as u64);
        self.buffer.clear();
        self.head = 0;
        self.buffer_start_sequence = None;
        self.synchronized = false;
        self.framed_stream_start = None;
    }

    /// Is byte zero of `data` an evidence-backed frame boundary?
    pub fn can_anchor_at_start(data: &[u8], hints: &OpcodeSet) -> bool {
        if data.len() < 5 {
            return false;
        }
        let first_length = le16(data, 0);
        if first_length < 5 {
            return false;
        }
        if hints.contains(le16(data, 3) as u16) {
            return true;
        }
        if first_length == data.len() {
            return true;
        }
        if first_length + 5 > data.len() {
            return false;
        }
        let second_length = le16(data, first_length);
        second_length >= 5 && first_length + second_length <= data.len()
    }

    pub fn feed(&mut self, data: &[u8], context: Context, env: &mut Env) {
        if data.is_empty() {
            return;
        }
        if self.live_len() == 0 {
            self.buffer.clear();
            self.head = 0;
            self.buffer_start_sequence = Some(context.stream_start);
        }
        self.buffer.extend_from_slice(data);
        self.scan(context, env, false);
    }

    /// Recover frames from retransmitted bytes ahead of the first framed byte.
    pub fn scan_standalone(&mut self, data: &[u8], context: Context, env: &mut Env) {
        if data.is_empty() {
            return;
        }
        let mut data = data;
        if let Some(framed_start) = self.framed_stream_start {
            // Bytes inside the framed region must not gain new boundaries.
            let prefix_length = framed_start - context.stream_start;
            if prefix_length <= 0 {
                return;
            }
            if (prefix_length as u64) < data.len() as u64 {
                data = &data[..prefix_length as usize];
            }
        }
        let saved_buffer = std::mem::replace(&mut self.buffer, data.to_vec());
        let saved_head = std::mem::replace(&mut self.head, 0);
        let saved_start = self.buffer_start_sequence.replace(context.stream_start);
        let saved_synchronized = std::mem::replace(&mut self.synchronized, false);
        let saved_framed_start = self.framed_stream_start;
        self.scan(context, env, true);
        self.buffer = saved_buffer;
        self.head = saved_head;
        self.buffer_start_sequence = saved_start;
        self.synchronized = saved_synchronized;
        self.framed_stream_start = saved_framed_start;
    }

    fn discard_prefix(&mut self, byte_count: usize) {
        if byte_count == 0 {
            return;
        }
        self.head += byte_count;
        if let Some(start) = self.buffer_start_sequence.as_mut() {
            *start += byte_count as i64;
        }
        if self.head >= self.buffer.len() {
            self.buffer.clear();
            self.head = 0;
            self.buffer_start_sequence = None;
        } else if self.head >= 1 << 16 && self.head * 2 >= self.buffer.len() {
            self.buffer.drain(..self.head);
            self.head = 0;
        }
    }

    fn scan(&mut self, context: Context, env: &mut Env, standalone: bool) {
        while self.live_len() >= 5 {
            if !self.synchronized {
                let Some(candidate_start) = self.find_synchronization_candidate(env.hints) else {
                    let excess = self.live_len().saturating_sub(MAX_UNSYNCHRONIZED_BUFFER);
                    if excess > 0 {
                        if !standalone {
                            env.counters.add(C::bytes_unframed, excess as u64);
                        }
                        self.discard_prefix(excess);
                    }
                    return;
                };
                if candidate_start > 0 {
                    if !standalone {
                        env.counters.add(C::bytes_unframed, candidate_start as u64);
                    }
                    self.discard_prefix(candidate_start);
                }
                self.synchronized = true;
                if self.framed_stream_start.is_none() {
                    self.framed_stream_start = self.buffer_start_sequence;
                }
            }

            let message_length = le16(self.live(), 0);
            if message_length < 5 {
                // A synchronized stream met an impossible length.
                self.synchronized = false;
                if !standalone {
                    env.counters.inc(C::desyncs);
                    env.counters.inc(C::bytes_unframed);
                }
                self.discard_prefix(1);
                continue;
            }
            if message_length > self.live_len() {
                // A frame split across segments is normal once a boundary is proven.
                return;
            }

            let index = self.frame_index;
            self.frame_index += 1;
            let message = &self.buffer[self.head..self.head + message_length];
            let opcode = le16(message, 3) as u16;
            env.counters.inc(C::frames);
            if standalone {
                env.counters.inc(C::frames_standalone);
            } else {
                env.counters.add(C::bytes_framed, message_length as u64);
            }
            if env.wanted.all || env.wanted.contains(opcode) {
                env.counters.inc(C::frames_delivered);
                let start = env.out.arena.len();
                env.out.arena.extend_from_slice(message);
                env.out.records.push(Record::Frame {
                    generation: context.generation,
                    index,
                    // Set whenever the buffer is non-empty.
                    stream_sequence: self.buffer_start_sequence.unwrap_or(context.stream_start),
                    timestamp: context.timestamp,
                    start,
                    length: message_length,
                    standalone,
                    frames_seen: env.counters.get(C::frames),
                });
            } else {
                env.counters.inc(C::frames_unwanted);
            }
            self.discard_prefix(message_length);
        }
    }

    /// The earliest defensible frame boundary in the buffer.
    fn find_synchronization_candidate(&self, hints: &OpcodeSet) -> Option<usize> {
        let buffer = self.live();
        let length = buffer.len();
        if length < 5 {
            return None;
        }
        for start in 0..length - 4 {
            let first_length = le16(buffer, start);
            if first_length < 5 {
                continue;
            }
            let first_end = start + first_length;
            if first_end > length {
                continue;
            }
            if !hints.empty && hints.contains(le16(buffer, start + 3) as u16) {
                return Some(start);
            }
            // One frame that exactly fills the buffer from byte zero.
            if start == 0 && first_end == length {
                return Some(start);
            }
            if first_end + 5 <= length {
                let second_length = le16(buffer, first_end);
                if second_length >= 5 && first_end + second_length <= length {
                    return Some(start);
                }
            }
        }
        None
    }
}
