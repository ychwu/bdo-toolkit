//! Top-level framing of one reassembled stream.
//!
//! A faithful port of `FrameCollectorScanner` in `_framing.py`; read its
//! description first. The wire header is five bytes: little-endian u16
//! total length, one flag byte, little-endian u16 opcode.

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{BuildHasherDefault, Hasher};

use crate::counters::{Counters, C};

pub const MAX_MESSAGE_LENGTH: usize = 0xFFFF;
/// Evidence a chain needs before its messages are delivered.
const PROOF_POINTS: u32 = 3;
/// A chain that began at a segment edge and meets another within this many
/// segments is taken to have begun on a boundary.
const BIRTH_SEGMENTS: u64 = 4;
/// At a gap or the end of the connection no more evidence can arrive.
const FLUSH_POINTS: u32 = 2;
/// Unproven bytes held so that a chain proven late still has its messages.
const MAX_HELD_BYTES: usize = 8 * 1024 * 1024;
const MAX_HELD_SEGMENTS: usize = 8192;
const HELD_SEGMENT_SLACK: usize = 512;
const NONE: u64 = u64::MAX;

/// Stream offsets are spread evenly already; one multiplication is enough.
#[derive(Default, Clone, Copy)]
pub struct OffsetHasher(u64);

impl Hasher for OffsetHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.0 = (self.0 ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01B3);
        }
    }

    fn write_u32(&mut self, value: u32) {
        self.write_u64(u64::from(value));
    }

    fn write_u64(&mut self, value: u64) {
        self.0 = (value ^ (value >> 32)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    }
}

type Fast = BuildHasherDefault<OffsetHasher>;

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

/// Opcodes after which a connection's next messages are delivered whether
/// wanted or not, and how many.
#[derive(Default)]
pub struct Windows {
    counts: Vec<(u16, u32)>,
}

impl Windows {
    pub fn new(mut counts: Vec<(u16, u32)>) -> Self {
        counts.retain(|&(_, count)| count > 0);
        Self { counts }
    }

    #[inline]
    fn after(&self, opcode: u16) -> u32 {
        // A handful of opcodes at most.
        self.counts
            .iter()
            .filter(|&&(trigger, _)| trigger == opcode)
            .map(|&(_, count)| count)
            .max()
            .unwrap_or(0)
    }
}

/// What a connection remembers about every frame it found, delivered or
/// not: four scalars, however much traffic passes.
#[derive(Default, Clone, Copy)]
struct Delivery {
    /// Messages still to deliver after a trigger opcode.
    window_left: u32,
    /// The call (one packet, one service, the finish) in which a trigger
    /// was last framed. Whatever else that call frames on the connection
    /// is delivered too: the module cannot ask for more until it returns.
    trigger_call: u64,
    /// The end of the furthest frame; a frame that starts before it
    /// repeats bytes the stream already passed.
    frontier: Option<i64>,
    /// The latest timestamp of any frame.
    latest: f64,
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
        /// It starts before the end of a frame found earlier.
        behind: bool,
        /// The latest timestamp of any frame of its connection so far.
        flow_latest: f64,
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
    /// A frame was delivered because a module wanted it or a window
    /// covered it, not merely because delivery was widened.
    pub owed: bool,
}

/// Everything a flow needs while it processes one call.
pub struct Env<'a> {
    pub out: &'a mut Output,
    pub wanted: &'a OpcodeSet,
    /// Deliver every frame for now, whatever is wanted; see
    /// `FrameCore::set_widening`.
    pub wide: bool,
    pub windows: &'a Windows,
    /// Which call this is; never zero.
    pub call: u64,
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

/// One chain of length fields that has not been disproven.
#[derive(Clone, Copy)]
struct Chain {
    points: u32,
    /// Where the chain began. Never moves, so it says which chain is older.
    origin: u64,
    /// The first boundary from which the chain is proven, or `NONE`.
    evidenced: u64,
    /// Start of the chain's last frame.
    last: u64,
    /// Did that frame's own header count as evidence?
    counted: bool,
    /// The chain's first boundary whose bytes are still held.
    held_from: u64,
    /// Frames so far.
    frames: u32,
    /// Did the chain begin at a segment edge? That point is not counted
    /// when two chains meet.
    born_at_edge: bool,
    /// The last boundary where it beat a chain that may have been the
    /// stream's own.
    contested: u64,
    /// Segments fed before the edge it began at.
    born_segment: u64,
}

impl Chain {
    fn fresh(position: u64) -> Self {
        Self {
            points: 0,
            origin: position,
            evidenced: NONE,
            last: position,
            counted: false,
            held_from: position,
            frames: 0,
            born_at_edge: false,
            contested: 0,
            born_segment: 0,
        }
    }

    /// Evidence from before the last frame's header, less the birth edge.
    fn earlier_points(&self) -> u32 {
        self.points - u32::from(self.counted) - u32::from(self.born_at_edge)
    }

    fn at_segment_edge(position: u64, segments: u64) -> Self {
        Self {
            points: 1,
            born_at_edge: true,
            born_segment: segments,
            ..Self::fresh(position)
        }
    }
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
    /// Headers of proven frames: flag << 16 | opcode.
    seen: HashSet<u32, Fast>,
    /// The search for a boundary. Offsets count stream bytes this framer
    /// was fed and never go back; `base` is the offset of `buffer[head]`.
    base: u64,
    position: u64,
    resume: u64,
    fed_since_reset: bool,
    /// Offset of the first byte after a start or gap, while the search
    /// that began there goes on; segments searched so far.
    first_byte: Option<u64>,
    segments: u64,
    /// Boundary -> the best chain that ends a frame there.
    chains: HashMap<u64, Chain, Fast>,
    /// One bit per boundary in `chains`, by its low 16 bits: boundaries
    /// ahead of `position` lie within one maximum message of each other.
    occupied: Vec<u64>,
    /// (end offset, timestamp) of each segment still held.
    segment_ends: VecDeque<(u64, f64)>,
    /// Framing one retransmitted segment for `scan_standalone`.
    standalone: bool,
    delivery: Delivery,
}

impl Framer {
    /// Count stream bytes that will not be framed.
    fn unframed(&self, bytes: usize, env: &mut Env) {
        if !self.standalone {
            env.counters.add(C::bytes_unframed, bytes as u64);
        }
    }

    #[inline]
    fn live_len(&self) -> usize {
        self.buffer.len() - self.head
    }

    pub fn buffered(&self) -> usize {
        self.live_len()
    }

    /// Bytes were lost: deliver what is proven enough, then start over.
    pub fn reset(&mut self, generation: u64, env: &mut Env) {
        self.flush(generation, env);
        self.unframed(self.live_len(), env);
        self.base += self.live_len() as u64;
        self.buffer.clear();
        self.head = 0;
        self.buffer_start_sequence = None;
        self.synchronized = false;
        self.framed_stream_start = None;
        self.restart_search();
        self.fed_since_reset = false;
    }

    /// Bytes were lost before `resume`: no window reaches across them.
    pub fn close_windows(&mut self, resume: i64) {
        self.delivery.window_left = 0;
        self.delivery.frontier = Some(match self.delivery.frontier {
            Some(frontier) if frontier > resume => frontier,
            _ => resume,
        });
    }

    /// The connection is over: no more evidence will arrive.
    pub fn finish(&mut self, generation: u64, env: &mut Env) {
        self.reset(generation, env);
    }

    /// The next byte fed is the first of the connection (a SYN was seen).
    pub fn start_at_boundary(&mut self) {
        if self.live_len() == 0 {
            self.synchronized = true;
            self.fed_since_reset = true;
        }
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
        if !self.fed_since_reset {
            // The first byte after a gap or a midstream start begins a segment.
            self.fed_since_reset = true;
            let start = self.base + self.live_len() as u64;
            self.first_byte = Some(start);
            self.put(start, Chain::at_segment_edge(start, self.segments));
        }
        self.buffer.extend_from_slice(data);
        if self.synchronized {
            self.scan(context, env);
        } else {
            self.search(context, env);
        }
    }

    /// Frame retransmitted bytes from before the first byte in the stream.
    ///
    /// They are judged as a stream of their own that ends at once: one
    /// segment, delivered if a chain fills it exactly or has the evidence
    /// `flush` asks for.
    pub fn scan_standalone(&mut self, data: &[u8], context: Context, env: &mut Env) {
        if data.is_empty() {
            return;
        }
        let mut data = data;
        // Bytes the stream already holds must not gain new boundaries when
        // a retransmission cuts into an outer frame: neither framed bytes
        // nor held ones. Only an earlier prefix can be recovered by itself.
        let stream_start = self.framed_stream_start.or(if self.live_len() > 0 {
            self.buffer_start_sequence
        } else {
            None
        });
        if let Some(framed_start) = stream_start {
            let prefix_length = framed_start - context.stream_start;
            if prefix_length <= 0 {
                return;
            }
            if (prefix_length as u64) < data.len() as u64 {
                data = &data[..prefix_length as usize];
            }
        }
        let mut probe = Framer {
            standalone: true,
            seen: std::mem::take(&mut self.seen),
            frame_index: self.frame_index,
            delivery: self.delivery,
            ..Framer::default()
        };
        probe.feed(data, context, env);
        probe.finish(context.generation, env);
        self.seen = std::mem::take(&mut probe.seen);
        self.frame_index = probe.frame_index;
        self.delivery = probe.delivery;
    }

    fn discard_prefix(&mut self, byte_count: usize) {
        if byte_count == 0 {
            return;
        }
        self.head += byte_count;
        self.base += byte_count as u64;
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

    fn restart_search(&mut self) {
        self.chains.clear();
        self.occupied.clear();
        self.segment_ends.clear();
        self.position = self.base;
        self.resume = self.base;
        self.first_byte = None;
    }

    #[inline]
    fn is_occupied(&self, boundary: u64) -> bool {
        let slot = (boundary & 0xFFFF) as usize;
        self.occupied
            .get(slot >> 6)
            .is_some_and(|word| word & (1u64 << (slot & 63)) != 0)
    }

    fn put(&mut self, boundary: u64, chain: Chain) {
        if self.occupied.is_empty() {
            self.occupied.resize(1024, 0);
        }
        let slot = (boundary & 0xFFFF) as usize;
        self.occupied[slot >> 6] |= 1u64 << (slot & 63);
        self.chains.insert(boundary, chain);
    }

    fn take(&mut self, boundary: u64) -> Option<Chain> {
        if !self.is_occupied(boundary) {
            return None;
        }
        let slot = (boundary & 0xFFFF) as usize;
        self.occupied[slot >> 6] &= !(1u64 << (slot & 63));
        self.chains.remove(&boundary)
    }

    /// Count one frame and hand it over if someone wants its opcode.
    #[allow(clippy::too_many_arguments)]
    fn push_frame(
        &mut self,
        message: &[u8],
        stream_sequence: i64,
        generation: u64,
        timestamp: f64,
        standalone: bool,
        env: &mut Env,
    ) {
        let index = self.frame_index;
        self.frame_index += 1;
        let opcode = le16(message, 3) as u16;
        env.counters.inc(C::frames);
        if standalone {
            env.counters.inc(C::frames_standalone);
        } else {
            env.counters.add(C::bytes_framed, message.len() as u64);
        }
        // The window is delivery only: it never changes where a frame
        // begins, and it is counted on every frame, wanted or not.
        let delivery = &mut self.delivery;
        let behind = delivery
            .frontier
            .is_some_and(|frontier| stream_sequence < frontier);
        if !behind {
            delivery.frontier = Some(stream_sequence + message.len() as i64);
        }
        if timestamp > delivery.latest {
            delivery.latest = timestamp;
        }
        let flow_latest = delivery.latest;
        let inside = delivery.window_left > 0 || delivery.trigger_call == env.call;
        if delivery.window_left > 0 && !behind {
            // A repeated frame is delivered with the window but is not
            // one of the messages that follow the trigger.
            delivery.window_left -= 1;
        }
        let after = env.windows.after(opcode);
        if after > 0 {
            delivery.trigger_call = env.call;
            if after > delivery.window_left {
                delivery.window_left = after;
            }
        }
        let owed = inside || env.wanted.all || env.wanted.contains(opcode);
        if owed {
            env.out.owed = true;
        }
        if owed || env.wide {
            // Counts what leaves the core. While delivery is widened that
            // includes frames no module wanted, which the hub then drops.
            env.counters.inc(C::frames_delivered);
            let start = env.out.arena.len();
            env.out.arena.extend_from_slice(message);
            env.out.records.push(Record::Frame {
                generation,
                index,
                stream_sequence,
                timestamp,
                start,
                length: message.len(),
                standalone,
                behind,
                flow_latest,
                frames_seen: env.counters.get(C::frames),
            });
        } else {
            env.counters.inc(C::frames_unwanted);
        }
    }

    /// Deliver the frame at the head of the buffer and remember its header.
    fn emit(&mut self, length: usize, generation: u64, timestamp: f64, env: &mut Env) {
        let buffer = std::mem::take(&mut self.buffer);
        let message = &buffer[self.head..self.head + length];
        self.seen
            .insert(u32::from(message[2]) << 16 | le16(message, 3) as u32);
        // Set whenever the buffer is non-empty.
        let sequence = self.buffer_start_sequence.unwrap_or(0);
        if self.framed_stream_start.is_none() {
            self.framed_stream_start = self.buffer_start_sequence;
        }
        self.push_frame(
            message,
            sequence,
            generation,
            timestamp,
            self.standalone,
            env,
        );
        self.buffer = buffer;
    }

    /// Frame from a proven boundary.
    fn scan(&mut self, context: Context, env: &mut Env) {
        while self.live_len() >= 5 {
            let length = le16(&self.buffer, self.head);
            if length < 5 {
                // No message is this short, so the boundary was lost. Look
                // again from the next byte, with nothing taken on trust.
                self.synchronized = false;
                if !self.standalone {
                    env.counters.inc(C::desyncs);
                }
                self.unframed(1, env);
                self.discard_prefix(1);
                self.restart_search();
                self.search(context, env);
                return;
            }
            if length > self.live_len() {
                // A frame split across segments is normal once a boundary
                // is proven. Bytes inside it are never read as a header.
                return;
            }
            self.emit(length, context.generation, context.timestamp, env);
            self.discard_prefix(length);
        }
    }

    /// Follow every chain of length fields through the new bytes.
    fn search(&mut self, context: Context, env: &mut Env) {
        let end = self.base + self.live_len() as u64;
        self.segment_ends.push_back((end, context.timestamp));
        self.segments += 1;
        let mut position = self.position;
        let early = self.resume + MAX_MESSAGE_LENGTH as u64;
        while position + 5 <= end {
            let index = self.head + (position - self.base) as usize;
            let length = le16(&self.buffer, index) as u64;
            if length < 5 {
                // No chain continues here, and none starts.
                self.take(position);
                position += 1;
                continue;
            }
            let mut chain = match self.take(position) {
                Some(mut chain) => {
                    chain.last = position;
                    chain.counted = false;
                    chain
                }
                None => Chain::fresh(position),
            };
            chain.frames += 1;
            let opcode = le16(&self.buffer, index + 3) as u16;
            let header = u32::from(self.buffer[index + 2]) << 16 | u32::from(opcode);
            if self.seen.contains(&header) || (!env.hints.empty && env.hints.contains(opcode)) {
                chain.points += 1;
                chain.counted = true;
                if chain.evidenced == NONE {
                    chain.evidenced = position;
                }
                if chain.points >= PROOF_POINTS {
                    self.commit(chain, position, context.generation, env);
                    self.scan(context, env);
                    return;
                }
            }
            let target = position + length;
            if self.is_occupied(target) {
                if let Some(other) = self.chains.get_mut(&target) {
                    *other = meeting(chain, *other, target, early);
                }
            } else {
                self.put(target, chain);
            }
            position += 1;
        }
        self.position = position;
        // This segment ends here: evidence for a chain with a boundary here.
        if self.is_occupied(end) {
            let mut proven = None;
            let (segments, first_byte) = (self.segments, self.first_byte);
            if let Some(chain) = self.chains.get_mut(&end) {
                // A chain from a false start rarely meets a segment edge,
                // and then mostly far on. One that began at an edge and
                // meets another this soon began on a boundary.
                let since_birth = segments - chain.born_segment;
                let near =
                    chain.born_at_edge && chain.evidenced == NONE && since_birth <= BIRTH_SEGMENTS;
                chain.points += 1;
                chain.last = end;
                chain.counted = false;
                if chain.evidenced == NONE {
                    chain.evidenced = if near { chain.origin } else { end };
                }
                // The second case, from the first byte after a start or
                // gap: no other chain had that edge, so the one meeting is
                // enough.
                if chain.points >= PROOF_POINTS || (near && Some(chain.origin) == first_byte) {
                    proven = Some(*chain);
                }
            }
            if let Some(chain) = proven {
                self.take(end);
                self.commit(chain, end, context.generation, env);
                return;
            }
        } else {
            self.put(end, Chain::at_segment_edge(end, self.segments));
        }
        self.bound_held_bytes(MAX_HELD_BYTES, env);
    }

    /// Deliver the proven chain's held messages and frame on from `boundary`.
    ///
    /// The chain is proven from its first evidence on. So is any part more
    /// than one maximum message after the point where the search began and
    /// after the last boundary where it beat a chain that may have been
    /// the stream's own: a chain that began inside a cut message has met
    /// the stream's own by then. Earlier held messages are delivered only as far back as each
    /// carries a flag and opcode the proven part, or the connection before
    /// it, also shows; the first one that does not ends it.
    fn commit(&mut self, chain: Chain, boundary: u64, generation: u64, env: &mut Env) {
        let held_from = if chain.held_from < self.base {
            boundary
        } else {
            chain.held_from
        };
        let skipped = (held_from - self.base) as usize;
        self.unframed(skipped, env);
        self.discard_prefix(skipped);
        let base = self.base;
        let proven_from = chain
            .evidenced
            .min(chain.contested.max(self.resume + MAX_MESSAGE_LENGTH as u64));
        let header_at = |framer: &Self, position: u64| {
            let index = framer.head + (position - base) as usize;
            let length = le16(&framer.buffer, index) as u64;
            let opcode = le16(&framer.buffer, index + 3) as u16;
            let header = u32::from(framer.buffer[index + 2]) << 16 | u32::from(opcode);
            (length, opcode, header)
        };
        let mut deliver_from = base;
        if proven_from > base {
            let mut shown: HashSet<u32, Fast> = HashSet::default();
            let mut position = proven_from.min(boundary);
            // The unproven part ends on a boundary of the chain.
            let mut at = base;
            while at < proven_from && at < boundary {
                at += header_at(self, at).0;
            }
            position = position.max(at);
            let unproven_end = position;
            while position < boundary {
                let (length, _, header) = header_at(self, position);
                shown.insert(header);
                position += length;
            }
            let mut position = base;
            while position < unproven_end {
                let (length, opcode, header) = header_at(self, position);
                let known = shown.contains(&header)
                    || self.seen.contains(&header)
                    || (!env.hints.empty && env.hints.contains(opcode));
                if !known {
                    deliver_from = position + length;
                }
                position += length;
            }
        }
        while self.base < boundary {
            let position = self.base;
            let length = le16(&self.buffer, self.head);
            if position >= deliver_from {
                let finished = position + length as u64;
                while self
                    .segment_ends
                    .front()
                    .is_some_and(|&(segment_end, _)| segment_end < finished)
                {
                    self.segment_ends.pop_front();
                }
                let timestamp = self.segment_ends.front().map_or(0.0, |&(_, at)| at);
                self.emit(length, generation, timestamp, env);
            } else {
                self.unframed(length, env);
            }
            self.discard_prefix(length);
        }
        self.synchronized = true;
        self.restart_search();
    }

    /// Deliver the best unproven chain if two things speak for it.
    fn flush(&mut self, generation: u64, env: &mut Env) {
        if self.synchronized || self.live_len() == 0 {
            return;
        }
        let end = self.base + self.live_len() as u64;
        let mut best: Option<(Chain, u64)> = None;
        for (&target, chain) in &self.chains {
            let boundary = if target <= end { target } else { chain.last };
            if chain.points < FLUSH_POINTS || chain.held_from >= boundary {
                continue;
            }
            let better = best.is_none_or(|(current, _)| {
                chain.points > current.points
                    || (chain.points == current.points && chain.origin < current.origin)
            });
            if better {
                best = Some((*chain, boundary));
            }
        }
        if let Some((chain, boundary)) = best {
            self.commit(chain, boundary, generation, env);
            self.synchronized = false;
        }
    }

    /// Keep the held bytes and segments within their limits.
    fn bound_held_bytes(&mut self, limit: usize, env: &mut Env) {
        let mut drop = self.live_len().saturating_sub(limit);
        if drop <= MAX_MESSAGE_LENGTH {
            drop = 0;
        }
        let segments = self.segment_ends.len();
        if segments > MAX_HELD_SEGMENTS + HELD_SEGMENT_SLACK {
            let oldest_kept = self.segment_ends[segments - MAX_HELD_SEGMENTS - 1].0;
            drop = drop.max((oldest_kept - self.base) as usize);
        }
        self.drop_held(drop, env);
    }

    fn drop_held(&mut self, drop: usize, env: &mut Env) {
        if drop == 0 {
            return;
        }
        let base = self.base;
        let new_base = base + drop as u64;
        let (buffer, head) = (&self.buffer, self.head);
        for (&target, chain) in self.chains.iter_mut() {
            // A chain that began in the bytes now dropped keeps its
            // messages from its first boundary that is still held.
            let mut at = chain.held_from;
            if at >= new_base {
                continue;
            }
            while at < new_base && at < chain.last {
                at += le16(buffer, head + (at - base) as usize) as u64;
            }
            chain.held_from = if at >= new_base { at } else { target };
        }
        self.unframed(drop, env);
        self.discard_prefix(drop);
        while self
            .segment_ends
            .front()
            .is_some_and(|&(segment_end, _)| segment_end <= new_base)
        {
            self.segment_ends.pop_front();
        }
    }

    /// Give up held bytes because the core as a whole holds too much.
    pub fn shed_held(&mut self, env: &mut Env) {
        if !self.synchronized {
            let drop = self.live_len().saturating_sub(MAX_MESSAGE_LENGTH);
            self.drop_held(drop, env);
        }
    }

    /// Unproven bytes held for a chain that may still be proven.
    pub fn held(&self) -> usize {
        if self.synchronized {
            0
        } else {
            self.live_len()
        }
    }
}

/// Two frames end at `target`: which chain goes on from there?
///
/// At most one is the stream's. Two more points of evidence decide it; one
/// point is too often chance. Otherwise the chain that began earlier wins:
/// a run of nested records begins inside the message that holds it. The
/// exception is a chain that began inside a cut message, before the
/// stream's own could: of two chains that began within one maximum message
/// of where the search started, neither inside the other's last frame, one
/// with over twice the frames wins. Evidence here is what a chain had
/// before this frame, less the edge it began at. The winner keeps the
/// better score.
fn meeting(chain: Chain, other: Chain, target: u64, early: u64) -> Chain {
    let mine = chain.earlier_points();
    let theirs = other.earlier_points();
    let chain_is_older = chain.origin < other.origin;
    let (older, younger) = if chain_is_older {
        (chain, other)
    } else {
        (other, chain)
    };
    // A chain that began inside the older one's last frame may be a run of
    // records in that message.
    let nested = younger.origin > older.last;
    let (older_wins, doubt) = if mine.abs_diff(theirs) >= 2 {
        ((mine > theirs) == chain_is_older, !nested)
    } else if !nested && younger.origin <= early && younger.frames >= 2 * older.frames + 2 {
        (false, false)
    } else {
        (true, !nested && older.frames < 2 * younger.frames + 2)
    };
    let (mut winner, loser) = if older_wins {
        (older, younger)
    } else {
        (younger, older)
    };
    winner.points = winner.points.max(loser.points);
    if doubt && loser.origin <= early {
        // The loser is old enough to be the stream's own and was not
        // clearly outnumbered: what the winner held before this boundary
        // is in doubt.
        winner.contested = target;
    }
    winner
}
