//! Per-flow TCP reassembly feeding the framer.
//!
//! A faithful port of `TCPFlowState` and `FlowManager` in `_reassembly.py`.
//! Sequence numbers are unwrapped to signed 64-bit values so a stream that
//! crosses the 32-bit wrap stays ordered.

use std::collections::BTreeMap;

use crate::counters::C;
use crate::framer::{Context, Env, Framer, Record, MAX_MESSAGE_LENGTH};
use crate::parse::Segment;

pub const GAP_RESET_SECONDS: f64 = 1.5;
pub const INITIAL_REORDER_GRACE_SECONDS: f64 = 0.25;
const INITIAL_ANCHOR_PROBE_BYTES: usize = MAX_MESSAGE_LENGTH * 2 + 5;
const SEQUENCE_MODULUS: i64 = 1 << 32;
const SEQUENCE_HALF_RANGE: i64 = SEQUENCE_MODULUS >> 1;
const SEQUENCE_MASK: i64 = SEQUENCE_MODULUS - 1;

pub struct Limits {
    pub max_flows: usize,
    pub max_pending_segments: usize,
    pub max_pending_bytes: Option<usize>,
    /// Out-of-order bytes held by all flows together. The Python path has
    /// no such bound.
    pub max_total_pending_bytes: Option<usize>,
    pub idle_seconds: Option<f64>,
    /// True for the "service" clock: packets never expire a gap.
    pub defer_gap_timeouts: bool,
}

/// Map a 32-bit TCP sequence to the absolute value nearest to `reference`.
fn unwrap_sequence(sequence: i64, reference: i64) -> i64 {
    let raw = sequence & SEQUENCE_MASK;
    let mut candidate = (reference & !SEQUENCE_MASK) | raw;
    if candidate - reference > SEQUENCE_HALF_RANGE {
        candidate -= SEQUENCE_MODULUS;
    } else if reference - candidate > SEQUENCE_HALF_RANGE {
        candidate += SEQUENCE_MODULUS;
    }
    candidate
}

struct Pending {
    data: Vec<u8>,
    timestamp: f64,
}

#[derive(Default)]
struct SegmentMap {
    segments: BTreeMap<i64, Pending>,
    bytes: usize,
}

impl SegmentMap {
    /// Keep the longer copy when one sequence arrives twice.
    fn insert_longer(&mut self, sequence: i64, data: &[u8], timestamp: f64) -> bool {
        match self.segments.get_mut(&sequence) {
            Some(previous) if data.len() <= previous.data.len() => false,
            Some(previous) => {
                self.bytes = self.bytes - previous.data.len() + data.len();
                *previous = Pending {
                    data: data.to_vec(),
                    timestamp,
                };
                false
            }
            None => {
                self.bytes += data.len();
                self.segments.insert(
                    sequence,
                    Pending {
                        data: data.to_vec(),
                        timestamp,
                    },
                );
                true
            }
        }
    }

    fn pop_first(&mut self) -> Option<(i64, Pending)> {
        let entry = self.segments.pop_first()?;
        self.bytes -= entry.1.data.len();
        Some(entry)
    }

    fn exceeds(&self, limits: &Limits) -> bool {
        self.segments.len() > limits.max_pending_segments
            || limits
                .max_pending_bytes
                .is_some_and(|limit| self.bytes > limit)
    }

    fn is_empty(&self) -> bool {
        self.segments.is_empty()
    }
}

pub struct FlowState {
    framer: Framer,
    pub generation: u64,
    next_sequence: Option<i64>,
    pending: SegmentMap,
    /// Segments seen before any credible stream start, keyed by raw sequence.
    unanchored: SegmentMap,
    /// The first raw sequence stored since the last commit.
    unanchored_reference: Option<i64>,
    unanchored_started_at: Option<f64>,
    gap_started_at: Option<f64>,
    pub last_activity_at: Option<f64>,
    fin_sequence: Option<i64>,
    fin_observed_at: Option<f64>,
}

impl FlowState {
    fn new(generation: u64) -> Self {
        Self {
            framer: Framer::default(),
            generation,
            next_sequence: None,
            pending: SegmentMap::default(),
            unanchored: SegmentMap::default(),
            unanchored_reference: None,
            unanchored_started_at: None,
            gap_started_at: None,
            last_activity_at: None,
            fin_sequence: None,
            fin_observed_at: None,
        }
    }

    pub fn pending_segments(&self) -> usize {
        self.pending.segments.len() + self.unanchored.segments.len()
    }

    pub fn pending_bytes(&self) -> usize {
        self.pending.bytes + self.unanchored.bytes
    }

    fn context(&self, timestamp: f64, stream_start: i64) -> Context {
        Context {
            timestamp,
            generation: self.generation,
            stream_start,
        }
    }

    /// Record a credible next-payload sequence without delivering bytes.
    fn anchor_sequence(&mut self, sequence: i64, limits: &Limits, env: &mut Env) {
        if self.next_sequence.is_none() {
            // The byte after a SYN is the first of the connection, so it
            // starts a message: the framer need not prove that boundary.
            self.framer.start_at_boundary();
            if !self.unanchored.is_empty() {
                self.commit_unanchored(Some(sequence & SEQUENCE_MASK), limits, env);
            } else {
                self.next_sequence = Some(sequence & SEQUENCE_MASK);
            }
        }
    }

    fn add_segment(
        &mut self,
        sequence: i64,
        payload: &[u8],
        timestamp: f64,
        limits: &Limits,
        env: &mut Env,
    ) {
        if payload.is_empty() {
            return;
        }
        if self.next_sequence.is_none() {
            self.add_unanchored_segment(sequence, payload, timestamp, limits, env);
        } else {
            self.add_anchored_segment(sequence, payload, timestamp, true, limits, env);
        }
    }

    /// Remember the first sequence after all payload preceding FIN.
    fn mark_fin(&mut self, sequence: i64, timestamp: f64) {
        self.fin_sequence = Some(sequence & SEQUENCE_MASK);
        self.fin_observed_at = Some(timestamp);
        self.start_fin_gap_timer_if_needed();
    }

    fn start_fin_gap_timer_if_needed(&mut self) {
        let (Some(fin), Some(observed), Some(next)) =
            (self.fin_sequence, self.fin_observed_at, self.next_sequence)
        else {
            return;
        };
        if !self.unanchored.is_empty() || !self.pending.is_empty() {
            return;
        }
        if next < unwrap_sequence(fin, next) && self.gap_started_at.is_none() {
            self.gap_started_at = Some(observed);
        }
    }

    /// Is every observed range through FIN now contiguous?
    fn fin_is_reassembled(&self) -> bool {
        let (Some(fin), Some(next)) = (self.fin_sequence, self.next_sequence) else {
            return false;
        };
        if !self.unanchored.is_empty() || !self.pending.is_empty() {
            return false;
        }
        next >= unwrap_sequence(fin, next)
    }

    /// Establish a credible stream origin when no SYN was captured.
    fn add_unanchored_segment(
        &mut self,
        sequence: i64,
        payload: &[u8],
        timestamp: f64,
        limits: &Limits,
        env: &mut Env,
    ) {
        let sequence = sequence & SEQUENCE_MASK;
        if self.unanchored.insert_longer(sequence, payload, timestamp)
            && self.unanchored_reference.is_none()
        {
            self.unanchored_reference = Some(sequence);
        }
        if self.unanchored_started_at.is_none() {
            self.unanchored_started_at = Some(timestamp);
        }

        let ordered = self.ordered_unanchored();
        let (start_sequence, probe) = self.contiguous_unanchored_probe(&ordered);
        if Framer::can_anchor_at_start(&probe, env.hints) || self.unanchored.exceeds(limits) {
            // Under capacity pressure the earliest observed byte is the
            // least-bad origin; the framer's resynchronisation stays active.
            self.commit_unanchored(Some(start_sequence), limits, env);
        }
    }

    /// (ordered sequence, raw key) pairs, earliest first.
    fn ordered_unanchored(&self) -> Vec<(i64, i64)> {
        let Some(reference) = self.unanchored_reference else {
            return Vec::new();
        };
        let mut ordered: Vec<(i64, i64)> = self
            .unanchored
            .segments
            .keys()
            .map(|&raw| (unwrap_sequence(raw, reference), raw))
            .collect();
        ordered.sort_unstable();
        if ordered.first().is_some_and(|first| first.0 < 0) {
            for entry in &mut ordered {
                entry.0 += SEQUENCE_MODULUS;
            }
        }
        ordered
    }

    fn contiguous_unanchored_probe(&self, ordered: &[(i64, i64)]) -> (i64, Vec<u8>) {
        let start_sequence = ordered[0].0;
        let mut cursor = start_sequence;
        let mut probe: Vec<u8> = Vec::new();
        for &(sequence, raw) in ordered {
            if sequence > cursor {
                break;
            }
            let data = &self.unanchored.segments[&raw].data;
            let overlap = (cursor - sequence) as usize;
            if overlap >= data.len() {
                continue;
            }
            let remaining = &data[overlap..];
            let capacity = INITIAL_ANCHOR_PROBE_BYTES.saturating_sub(probe.len());
            if capacity == 0 {
                break;
            }
            probe.extend_from_slice(&remaining[..remaining.len().min(capacity)]);
            cursor = cursor.max(sequence + data.len() as i64);
            if remaining.len() > capacity {
                break;
            }
        }
        (start_sequence, probe)
    }

    /// One-way: bytes already delivered cannot later join an older prefix.
    fn commit_unanchored(&mut self, sequence: Option<i64>, limits: &Limits, env: &mut Env) {
        if self.unanchored.is_empty() {
            return;
        }
        let ordered = self.ordered_unanchored();
        let sequence = sequence.unwrap_or(ordered[0].0);
        let mut segments = std::mem::take(&mut self.unanchored).segments;
        self.unanchored_reference = None;
        self.unanchored_started_at = None;
        self.next_sequence = Some(sequence);
        for (segment_sequence, raw) in ordered {
            if let Some(segment) = segments.remove(&raw) {
                self.add_anchored_segment(
                    segment_sequence,
                    &segment.data,
                    segment.timestamp,
                    false,
                    limits,
                    env,
                );
            }
        }
    }

    fn add_anchored_segment(
        &mut self,
        sequence: i64,
        payload: &[u8],
        timestamp: f64,
        scan_retransmission: bool,
        limits: &Limits,
        env: &mut Env,
    ) {
        let Some(next) = self.next_sequence else {
            return;
        };
        let mut sequence = unwrap_sequence(sequence, next);
        let mut payload = payload;

        // Bytes already delivered by an earlier copy or retransmission.
        if sequence < next {
            let overlap = next - sequence;
            let context = self.context(timestamp, sequence);
            if overlap >= payload.len() as i64 {
                env.counters
                    .add(C::bytes_retransmitted, payload.len() as u64);
                if scan_retransmission {
                    self.framer.scan_standalone(payload, context, env);
                }
                return;
            }
            let overlap = overlap as usize;
            env.counters.add(C::bytes_retransmitted, overlap as u64);
            if scan_retransmission {
                self.framer
                    .scan_standalone(&payload[..overlap], context, env);
            }
            payload = &payload[overlap..];
            sequence = next;
        }

        if sequence > next {
            self.pending.insert_longer(sequence, payload, timestamp);
            if self.gap_started_at.is_none() {
                self.gap_started_at = Some(timestamp);
            }
            if self.pending.exceeds(limits) {
                // One restart may expose another gap; keep making bounded
                // progress until the retained map is back within both limits.
                while self.pending.exceeds(limits) {
                    self.resume_after_gap("capacity", limits, env);
                }
            } else if !limits.defer_gap_timeouts {
                self.service_gaps(timestamp, limits, env);
            }
            return;
        }

        self.deliver(payload, timestamp, env);
        self.flush_pending(env);
    }

    fn deliver(&mut self, payload: &[u8], timestamp: f64, env: &mut Env) {
        let Some(next) = self.next_sequence else {
            return;
        };
        let context = self.context(timestamp, next);
        env.counters.add(C::bytes_in_order, payload.len() as u64);
        self.framer.feed(payload, context, env);
        self.next_sequence = Some(next + payload.len() as i64);
        self.gap_started_at = None;
    }

    fn flush_pending(&mut self, env: &mut Env) {
        loop {
            let Some(next) = self.next_sequence else {
                return;
            };
            let Some((&sequence, _)) = self.pending.segments.first_key_value() else {
                return;
            };
            if sequence > next {
                if self.gap_started_at.is_none() {
                    self.gap_started_at = self
                        .pending
                        .segments
                        .values()
                        .map(|segment| segment.timestamp)
                        .reduce(|earliest, timestamp| {
                            if timestamp < earliest {
                                timestamp
                            } else {
                                earliest
                            }
                        });
                }
                return;
            }
            let Some((_, segment)) = self.pending.pop_first() else {
                return;
            };
            let mut data = &segment.data[..];
            if sequence < next {
                let overlap = (next - sequence) as usize;
                if overlap >= data.len() {
                    continue;
                }
                data = &data[overlap..];
            }
            self.deliver(data, segment.timestamp, env);
        }
    }

    /// Release gaps whose timeout elapsed at `now`.
    fn service_gaps(&mut self, now: f64, limits: &Limits, env: &mut Env) {
        if !self.unanchored.is_empty()
            && self
                .unanchored_started_at
                .is_some_and(|started| now - started >= INITIAL_REORDER_GRACE_SECONDS)
        {
            self.commit_unanchored(None, limits, env);
        }
        while !self.pending.is_empty()
            && self
                .gap_started_at
                .is_some_and(|started| now - started >= GAP_RESET_SECONDS)
        {
            self.resume_after_gap("timeout", limits, env);
        }
        self.start_fin_gap_timer_if_needed();
        if self.pending.is_empty()
            && self.unanchored.is_empty()
            && self.fin_sequence.is_some()
            && self.next_sequence.is_some()
            && self
                .gap_started_at
                .is_some_and(|started| now - started >= GAP_RESET_SECONDS)
        {
            self.resume_after_fin_gap(env);
        }
    }

    /// When `service_gaps` next has something to do, on the owner's clock.
    fn next_deadline(&self) -> Option<f64> {
        if !self.unanchored.is_empty() {
            return self
                .unanchored_started_at
                .map(|started| started + INITIAL_REORDER_GRACE_SECONDS);
        }
        if !self.pending.is_empty() {
            return self
                .gap_started_at
                .map(|started| started + GAP_RESET_SECONDS);
        }
        // A FIN ahead of the received bytes: its timer starts at the FIN.
        let (Some(fin), Some(next)) = (self.fin_sequence, self.next_sequence) else {
            return None;
        };
        if next >= unwrap_sequence(fin, next) {
            return None;
        }
        self.gap_started_at
            .or(self.fin_observed_at)
            .map(|started| started + GAP_RESET_SECONDS)
    }

    fn record_gap(&mut self, resume: i64, cause: &'static str, env: &mut Env) {
        let lost = resume - self.next_sequence.unwrap_or(resume);
        self.framer.reset(self.generation, env);
        self.framer.close_windows(resume);
        env.counters.inc(C::tcp_gap_resets);
        env.counters.inc(match cause {
            "timeout" => C::gap_timeout,
            "capacity" => C::gap_capacity,
            "fin" => C::gap_fin,
            _ => C::gap_drain,
        });
        if lost > 0 {
            env.counters.add(C::bytes_lost, lost as u64);
        }
        env.out.records.push(Record::Gap {
            generation: self.generation,
            resume_sequence: resume,
            lost_bytes: lost,
            cause,
            frames_seen: env.counters.get(C::frames),
        });
    }

    /// Report bytes a FIN proves missing, once pending payload is drained.
    fn resume_after_fin_gap(&mut self, env: &mut Env) -> bool {
        let (Some(fin), Some(next)) = (self.fin_sequence, self.next_sequence) else {
            return false;
        };
        let fin_sequence = unwrap_sequence(fin, next);
        if next >= fin_sequence {
            return false;
        }
        self.record_gap(fin_sequence, "fin", env);
        self.next_sequence = Some(fin_sequence);
        self.gap_started_at = None;
        true
    }

    fn resume_after_gap(&mut self, cause: &'static str, _limits: &Limits, env: &mut Env) {
        let Some((sequence, segment)) = self.pending.pop_first() else {
            return;
        };
        self.record_gap(sequence, cause, env);
        self.next_sequence = Some(sequence);
        self.gap_started_at = None;
        self.deliver(&segment.data, segment.timestamp, env);
        self.flush_pending(env);
    }

    /// Drain what is still waiting. End of capture alone proves no loss;
    /// an observed FIN ahead of the drained stream does.
    fn finish(&mut self, limits: &Limits, env: &mut Env) {
        self.commit_unanchored(None, limits, env);
        while !self.pending.is_empty() {
            self.resume_after_gap("drain", limits, env);
        }
        self.resume_after_fin_gap(env);
        // No more bytes will come: let the framer decide on what it holds.
        self.framer.finish(self.generation, env);
    }

    /// Give up the oldest hole because the core as a whole holds too much.
    /// Always releases at least one stored segment.
    fn shed_for_total_cap(&mut self, limits: &Limits, env: &mut Env) {
        if self.framer.held() > self.pending_bytes() {
            // Most of it is unproven bytes: keep one maximum message of them.
            let before = self.framer.held();
            self.framer.shed_held(env);
            if self.framer.held() < before {
                return;
            }
        }
        if self.pending_bytes() == 0 {
            return;
        }
        if !self.unanchored.is_empty() {
            // No stream position exists yet, so there is no gap to report:
            // start at the earliest byte seen, as capacity pressure on one
            // flow already does.
            self.commit_unanchored(None, limits, env);
        } else {
            env.counters.inc(C::gap_capacity_total);
            self.resume_after_gap("capacity", limits, env);
        }
    }

    /// Account for bytes still buffered when the state is dropped.
    fn retire(&mut self, env: &mut Env) {
        env.counters
            .add(C::bytes_unframed, self.framer.buffered() as u64);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct FlowKey {
    source_ip: u32,
    source_port: u16,
    destination_ip: u32,
    destination_port: u16,
}

pub struct FlowManager {
    /// Least recently active first.
    flows: Vec<(FlowKey, FlowState)>,
    next_generation: u64,
    pub limits: Limits,
}

impl FlowManager {
    /// `generations` is how many connections an earlier core numbered;
    /// this one continues after them.
    pub fn new(limits: Limits, generations: u64) -> Self {
        Self {
            flows: Vec::new(),
            next_generation: generations,
            limits,
        }
    }

    pub fn gauges(&self) -> (usize, usize, usize) {
        let segments = self
            .flows
            .iter()
            .map(|(_, state)| state.pending_segments())
            .sum();
        let bytes = self
            .flows
            .iter()
            .map(|(_, state)| state.pending_bytes())
            .sum();
        (self.flows.len(), segments, bytes)
    }

    fn position(&self, key: &FlowKey) -> Option<usize> {
        self.flows
            .iter()
            .position(|(candidate, _)| candidate == key)
    }

    fn close(&mut self, index: usize, cause: &'static str, env: &mut Env) {
        let (_, mut state) = self.flows.remove(index);
        state.finish(&self.limits, env);
        state.retire(env);
        env.counters.inc(C::flows_closed);
        env.out.records.push(Record::FlowClose {
            generation: state.generation,
            cause,
            frames_seen: env.counters.get(C::frames),
        });
    }

    pub fn process(&mut self, segment: &Segment, timestamp: f64, env: &mut Env) {
        let key = FlowKey {
            source_ip: segment.source_ip,
            source_port: segment.source_port,
            destination_ip: segment.destination_ip,
            destination_port: segment.destination_port,
        };
        let known = self.position(&key);

        // An ACK or late FIN/RST for a connection with no state cannot
        // contribute bytes, so it must not take or evict a flow slot.
        if known.is_none() && segment.payload.is_empty() && !segment.syn {
            env.counters.inc(C::skip_no_state);
            return;
        }
        env.counters.inc(C::segments_accepted);
        env.counters
            .add(C::payload_bytes, segment.payload.len() as u64);

        if known.is_none() && self.flows.len() >= self.limits.max_flows {
            let generation = self.flows[0].1.generation;
            env.counters.inc(C::flow_state_evictions);
            env.out.records.push(Record::Evicted {
                generation,
                frames_seen: env.counters.get(C::frames),
            });
            self.close(0, "evicted", env);
        }

        if segment.syn {
            if let Some(index) = self.position(&key) {
                self.close(index, "reopened", env);
            }
        }

        let index = match self.position(&key) {
            Some(index) => index,
            None => {
                self.next_generation += 1;
                env.counters.inc(C::flows_started);
                env.out.records.push(Record::FlowStart {
                    generation: self.next_generation,
                    source_ip: key.source_ip,
                    source_port: key.source_port,
                    destination_ip: key.destination_ip,
                    destination_port: key.destination_port,
                    timestamp,
                    syn: segment.syn,
                });
                self.flows.push((key, FlowState::new(self.next_generation)));
                self.flows.len() - 1
            }
        };

        // Most recently active goes last.
        let entry = self.flows.remove(index);
        self.flows.push(entry);
        let index = self.flows.len() - 1;
        let limits = &self.limits;
        let state = &mut self.flows[index].1;
        state.last_activity_at = Some(timestamp);

        let sequence = segment.sequence as i64;
        let syn_offset = i64::from(segment.syn);
        if segment.syn {
            // SYN consumes one sequence number even with no payload.
            state.anchor_sequence(sequence + 1, limits, env);
        }
        if !segment.payload.is_empty() {
            state.add_segment(
                sequence + syn_offset,
                segment.payload,
                timestamp,
                limits,
                env,
            );
        }

        // Only the flow just touched can have grown.
        let holding = state.pending_bytes() > 0 || state.framer.held() > 0;

        if !segment.rst && state.fin_sequence.is_some() && state.fin_is_reassembled() {
            self.close(index, "fin", env);
            return;
        }

        if segment.rst {
            // An abortive close: drain what is available and drop the state.
            self.close(index, "rst", env);
            return;
        }
        if segment.fin {
            // FIN can race ahead of earlier payload; keep the state until
            // every byte through FIN is contiguous.
            let fin_sequence = sequence + syn_offset + segment.payload.len() as i64;
            state.mark_fin(fin_sequence, timestamp);
            if state.fin_is_reassembled() {
                self.close(index, "fin", env);
                return;
            }
        }
        if holding {
            self.enforce_total_cap(env);
        }
    }

    /// Record the peaks and, above the total cap, reset the flow holding
    /// the most out-of-order bytes until the total is back under it.
    fn enforce_total_cap(&mut self, env: &mut Env) {
        loop {
            let mut total = 0usize;
            let mut largest = 0usize;
            let mut holder = 0usize;
            let mut pending_total = 0usize;
            let mut pending_largest = 0usize;
            for (index, (_, state)) in self.flows.iter().enumerate() {
                // Out-of-order segments, and bytes the framer holds unproven.
                let pending = state.pending_bytes();
                let bytes = pending + state.framer.held();
                total += bytes;
                pending_total += pending;
                pending_largest = pending_largest.max(pending);
                // Ties go to the least recently active flow.
                if bytes > largest {
                    largest = bytes;
                    holder = index;
                }
            }
            env.counters
                .raise(C::peak_pending_bytes, pending_total as u64);
            env.counters
                .raise(C::peak_flow_pending_bytes, pending_largest as u64);
            let over = self
                .limits
                .max_total_pending_bytes
                .is_some_and(|limit| total > limit);
            if !over || largest == 0 {
                return;
            }
            let limits = &self.limits;
            let state = &mut self.flows[holder].1;
            state.shed_for_total_cap(limits, env);
            if state.pending_bytes() + state.framer.held() >= largest {
                // Nothing more can be given up.
                return;
            }
            if state.fin_is_reassembled() {
                self.close(holder, "fin", env);
            }
        }
    }

    /// The earliest time at which `service` would do anything.
    pub fn next_deadline(&self) -> Option<f64> {
        let idle = self.limits.idle_seconds;
        self.flows
            .iter()
            .flat_map(|(_, state)| {
                let expiry = match (idle, state.last_activity_at) {
                    (Some(idle), Some(last)) => Some(last + idle),
                    _ => None,
                };
                [state.next_deadline(), expiry]
            })
            .flatten()
            .reduce(f64::min)
    }

    /// Advance timers on the owner's clock ("service" clock only).
    pub fn service(&mut self, now: f64, env: &mut Env) {
        let limits = &self.limits;
        let mut completed: Vec<FlowKey> = Vec::new();
        for (key, state) in &mut self.flows {
            state.service_gaps(now, limits, env);
            if state.fin_is_reassembled() {
                completed.push(*key);
            }
        }
        for key in completed {
            if let Some(index) = self.position(&key) {
                self.close(index, "fin", env);
            }
        }
        if let Some(idle) = self.limits.idle_seconds {
            let expired: Vec<FlowKey> = self
                .flows
                .iter()
                .filter(|(_, state)| {
                    state
                        .last_activity_at
                        .is_some_and(|last| now - last >= idle)
                })
                .map(|(key, _)| *key)
                .collect();
            for key in expired {
                if let Some(index) = self.position(&key) {
                    self.close(index, "idle", env);
                }
            }
        }
    }

    pub fn finish(&mut self, env: &mut Env) {
        while !self.flows.is_empty() {
            self.close(0, "finish", env);
        }
    }
}
