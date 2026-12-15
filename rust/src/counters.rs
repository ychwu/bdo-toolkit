//! Lock-free counters so a health read never waits on reassembly state.

use std::sync::atomic::{AtomicU64, Ordering};

macro_rules! counters {
    ($($name:ident),* $(,)?) => {
        #[allow(non_camel_case_types)]
        #[derive(Clone, Copy)]
        #[repr(usize)]
        pub enum C { $($name),*, _Count }
        pub const NAMES: [&str; C::_Count as usize] = [$(stringify!($name)),*];
    };
}

counters!(
    packets,
    skip_link_type,
    skip_not_ipv4,
    skip_not_tcp,
    skip_no_tcp_header,
    skip_other_port,
    skip_no_state,
    reject_fragmented,
    reject_bad_header,
    reject_truncated,
    segments_accepted,
    payload_bytes,
    tcp_gap_resets,
    gap_timeout,
    gap_capacity,
    gap_capacity_total,
    gap_fin,
    gap_drain,
    flow_state_evictions,
    flows_started,
    flows_closed,
    bytes_in_order,
    bytes_retransmitted,
    bytes_lost,
    frames,
    frames_delivered,
    frames_unwanted,
    frames_standalone,
    bytes_framed,
    bytes_unframed,
    desyncs,
    active_flows,
    pending_segments,
    pending_bytes,
    peak_pending_bytes,
    peak_flow_pending_bytes,
);

pub struct Counters {
    values: [AtomicU64; C::_Count as usize],
}

impl Default for Counters {
    fn default() -> Self {
        Self {
            values: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }
}

impl Counters {
    #[inline]
    pub fn add(&self, counter: C, amount: u64) {
        self.values[counter as usize].fetch_add(amount, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc(&self, counter: C) {
        self.add(counter, 1);
    }

    pub fn set(&self, counter: C, value: u64) {
        self.values[counter as usize].store(value, Ordering::Relaxed);
    }

    pub fn raise(&self, counter: C, value: u64) {
        self.values[counter as usize].fetch_max(value, Ordering::Relaxed);
    }

    pub fn get(&self, counter: C) -> u64 {
        self.values[counter as usize].load(Ordering::Relaxed)
    }

    pub fn snapshot(&self) -> Vec<(&'static str, u64)> {
        NAMES
            .iter()
            .zip(self.values.iter())
            .map(|(name, value)| (*name, value.load(Ordering::Relaxed)))
            .collect()
    }
}
