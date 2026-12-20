//! Passive packet-to-frame core for bdo-toolkit.
//!
//! Raw captured packets go in; whole game frames and flow notices come out
//! as one ordered list. Nothing here opens an adapter, reads a file, sends a
//! packet or calls back into Python.

mod counters;
mod framer;
mod parse;
mod reassembly;

use std::net::Ipv4Addr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex};

use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList, PyTuple};

use counters::{Counters, C};
use framer::{Env, OpcodeSet, Output, Record, Windows};
use parse::{Parsed, PortSet};
use reassembly::{FlowManager, Limits};

/// Bumped whenever a record field, argument or meaning changes.
const INTERFACE_VERSION: u32 = 6;

pyo3::create_exception!(
    _framecore,
    CoreError,
    pyo3::exceptions::PyException,
    "The frame core failed internally and can no longer be used."
);

/// One whole top-level message.
#[pyclass(frozen, get_all, module = "bdo_toolkit._framecore")]
struct Frame {
    generation: u64,
    index: u64,
    stream_sequence: i64,
    timestamp: f64,
    flag: u8,
    opcode: u16,
    length: u16,
    message: Py<PyBytes>,
    standalone: bool,
    behind: bool,
    flow_latest: f64,
    frames_seen: u64,
}

#[pyclass(frozen, get_all, module = "bdo_toolkit._framecore")]
struct FlowStart {
    generation: u64,
    source_ip: String,
    source_port: u16,
    destination_ip: String,
    destination_port: u16,
    timestamp: f64,
    syn: bool,
}

#[pyclass(frozen, get_all, module = "bdo_toolkit._framecore")]
struct Gap {
    generation: u64,
    resume_sequence: i64,
    lost_bytes: i64,
    cause: &'static str,
    frames_seen: u64,
}

#[pyclass(frozen, get_all, module = "bdo_toolkit._framecore")]
struct Evicted {
    generation: u64,
    frames_seen: u64,
}

#[pyclass(frozen, get_all, module = "bdo_toolkit._framecore")]
struct FlowClose {
    generation: u64,
    cause: &'static str,
    frames_seen: u64,
}

#[pyclass(frozen, get_all, module = "bdo_toolkit._framecore")]
struct Rejected {
    reason: &'static str,
    timestamp: f64,
    source_port: u16,
}

#[pyclass(frozen, module = "bdo_toolkit._framecore")]
struct End {}

struct Inner {
    manager: FlowManager,
    ports: PortSet,
    wanted: OpcodeSet,
    windows: Windows,
    /// Calls that framed so far; see `Env::call`.
    calls: u64,
    hints: OpcodeSet,
    service_clock: bool,
    /// Latest timestamp of any TCP segment from a server port.
    latest_segment: Option<f64>,
    out: Output,
    failed: bool,
}

impl Inner {
    fn feed_one(&mut self, link_type: u32, timestamp: f64, data: &[u8], counters: &Counters) {
        counters.inc(C::packets);
        match parse::parse(link_type, data, &self.ports) {
            Parsed::Skip(skip) => counters.inc(skip.counter()),
            Parsed::Reject {
                reason,
                source_port,
            } => {
                counters.inc(reason.counter());
                self.out.records.push(Record::Rejected {
                    reason: reason.name(),
                    timestamp,
                    source_port,
                });
            }
            Parsed::Segment(segment) => {
                self.calls += 1;
                let mut env = Env {
                    out: &mut self.out,
                    wanted: &self.wanted,
                    windows: &self.windows,
                    call: self.calls,
                    hints: &self.hints,
                    counters,
                };
                self.manager.process(&segment, timestamp, &mut env);
                self.latest_segment = Some(match self.latest_segment {
                    Some(latest) if latest >= timestamp => latest,
                    _ => timestamp,
                });
            }
        }
    }

    fn update_gauges(&self, counters: &Counters) {
        let (flows, segments, bytes) = self.manager.gauges();
        counters.set(C::active_flows, flows as u64);
        counters.set(C::pending_segments, segments as u64);
        counters.set(C::pending_bytes, bytes as u64);
    }
}

fn opcode_list(value: &Bound<'_, PyAny>, what: &str) -> PyResult<Vec<u16>> {
    let mut opcodes = Vec::new();
    for item in value.try_iter()? {
        let opcode: i64 = item?
            .extract()
            .map_err(|_| PyTypeError::new_err(format!("{what} must contain integers")))?;
        if !(0..=0xFFFF).contains(&opcode) {
            return Err(PyValueError::new_err(format!(
                "{what} out of range: {opcode}"
            )));
        }
        opcodes.push(opcode as u16);
    }
    Ok(opcodes)
}

fn records_to_python<'py>(py: Python<'py>, out: Output) -> PyResult<Bound<'py, PyList>> {
    let list = PyList::empty(py);
    for record in out.records {
        let object: Py<PyAny> = match record {
            Record::Frame {
                generation,
                index,
                stream_sequence,
                timestamp,
                start,
                length,
                standalone,
                behind,
                flow_latest,
                frames_seen,
            } => {
                let message = &out.arena[start..start + length];
                Py::new(
                    py,
                    Frame {
                        generation,
                        index,
                        stream_sequence,
                        timestamp,
                        flag: message[2],
                        opcode: u16::from_le_bytes([message[3], message[4]]),
                        length: length as u16,
                        message: PyBytes::new(py, message).unbind(),
                        standalone,
                        behind,
                        flow_latest,
                        frames_seen,
                    },
                )?
                .into_any()
            }
            Record::FlowStart {
                generation,
                source_ip,
                source_port,
                destination_ip,
                destination_port,
                timestamp,
                syn,
            } => Py::new(
                py,
                FlowStart {
                    generation,
                    source_ip: Ipv4Addr::from(source_ip).to_string(),
                    source_port,
                    destination_ip: Ipv4Addr::from(destination_ip).to_string(),
                    destination_port,
                    timestamp,
                    syn,
                },
            )?
            .into_any(),
            Record::Gap {
                generation,
                resume_sequence,
                lost_bytes,
                cause,
                frames_seen,
            } => Py::new(
                py,
                Gap {
                    generation,
                    resume_sequence,
                    lost_bytes,
                    cause,
                    frames_seen,
                },
            )?
            .into_any(),
            Record::Evicted {
                generation,
                frames_seen,
            } => Py::new(
                py,
                Evicted {
                    generation,
                    frames_seen,
                },
            )?
            .into_any(),
            Record::FlowClose {
                generation,
                cause,
                frames_seen,
            } => Py::new(
                py,
                FlowClose {
                    generation,
                    cause,
                    frames_seen,
                },
            )?
            .into_any(),
            Record::Rejected {
                reason,
                timestamp,
                source_port,
            } => Py::new(
                py,
                Rejected {
                    reason,
                    timestamp,
                    source_port,
                },
            )?
            .into_any(),
            Record::End => Py::new(py, End {})?.into_any(),
        };
        list.append(object)?;
    }
    Ok(list)
}

/// Packets in, ordered records out. See the capture hub plan for the contract.
#[pyclass(module = "bdo_toolkit._framecore")]
struct FrameCore {
    inner: Mutex<Inner>,
    counters: Arc<Counters>,
}

impl FrameCore {
    /// Run one call. A panic becomes `CoreError` and disables this core.
    fn run<R>(&self, work: impl FnOnce(&mut Inner, &Counters) -> R) -> PyResult<R> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| CoreError::new_err("frame core lock is poisoned"))?;
        if guard.failed {
            return Err(CoreError::new_err(
                "frame core failed earlier and cannot be used again",
            ));
        }
        let inner = &mut *guard;
        match catch_unwind(AssertUnwindSafe(|| work(inner, &self.counters))) {
            Ok(value) => Ok(value),
            Err(payload) => {
                inner.failed = true;
                inner.out = Output::default();
                let detail = payload
                    .downcast_ref::<&str>()
                    .map(|text| text.to_string())
                    .or_else(|| payload.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "unknown panic".to_string());
                Err(CoreError::new_err(format!(
                    "internal failure in the frame core: {detail}"
                )))
            }
        }
    }
}

#[pymethods]
impl FrameCore {
    #[new]
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (
        *,
        server_ports,
        clock = "packet",
        sync_hints = None,
        max_flows = 64,
        max_pending_segments = 2048,
        max_pending_bytes = Some(8 * 1024 * 1024),
        idle_seconds = None,
        max_total_pending_bytes = Some(64 * 1024 * 1024),
        first_generation = 0,
        frames_seen = 0,
    ))]
    fn new(
        server_ports: &Bound<'_, PyAny>,
        clock: &str,
        sync_hints: Option<&Bound<'_, PyAny>>,
        max_flows: i64,
        max_pending_segments: i64,
        max_pending_bytes: Option<i64>,
        idle_seconds: Option<f64>,
        max_total_pending_bytes: Option<i64>,
        first_generation: u64,
        frames_seen: u64,
    ) -> PyResult<Self> {
        let mut ports: Vec<u16> = Vec::new();
        for item in server_ports.try_iter()? {
            let port: i64 = item?
                .extract()
                .map_err(|_| PyTypeError::new_err("server port must be an integer"))?;
            if !(1..=65535).contains(&port) {
                return Err(PyValueError::new_err(format!(
                    "server port out of range: {port}"
                )));
            }
            ports.push(port as u16);
        }
        if ports.is_empty() {
            return Err(PyValueError::new_err(
                "at least one server port is required",
            ));
        }
        let service_clock = match clock {
            "packet" => false,
            "service" => true,
            other => {
                return Err(PyValueError::new_err(format!(
                    "clock must be 'packet' or 'service', got {other:?}"
                )))
            }
        };
        if max_flows <= 0 {
            return Err(PyValueError::new_err("max_flows must be positive"));
        }
        if max_pending_segments <= 0 {
            return Err(PyValueError::new_err(
                "max_pending_segments must be positive",
            ));
        }
        if max_pending_bytes.is_some_and(|limit| limit <= 0) {
            return Err(PyValueError::new_err(
                "max_pending_bytes must be positive or None",
            ));
        }
        if max_total_pending_bytes.is_some_and(|limit| limit <= 0) {
            return Err(PyValueError::new_err(
                "max_total_pending_bytes must be positive or None",
            ));
        }
        if idle_seconds.is_some_and(|idle| idle.is_nan() || idle <= 0.0) {
            return Err(PyValueError::new_err(
                "idle_seconds must be positive or None",
            ));
        }
        let hints = match sync_hints {
            Some(value) => OpcodeSet::from_opcodes(&opcode_list(value, "sync hint")?),
            None => OpcodeSet::none(),
        };
        let limits = Limits {
            max_flows: max_flows as usize,
            max_pending_segments: max_pending_segments as usize,
            max_pending_bytes: max_pending_bytes.map(|limit| limit as usize),
            max_total_pending_bytes: max_total_pending_bytes.map(|limit| limit as usize),
            idle_seconds,
            defer_gap_timeouts: service_clock,
        };
        // A core that takes over from an earlier one continues its
        // numbering: connection generations and the frame count stay
        // unique and rising for the owner.
        let counters = Counters::default();
        counters.set(C::frames, frames_seen);
        Ok(Self {
            inner: Mutex::new(Inner {
                manager: FlowManager::new(limits, first_generation),
                ports: PortSet::new(&ports),
                wanted: OpcodeSet::none(),
                windows: Windows::default(),
                calls: 0,
                hints,
                service_clock,
                latest_segment: None,
                out: Output::default(),
                failed: false,
            }),
            counters: Arc::new(counters),
        })
    }

    /// Replace the wanted opcodes. `None` wants every frame. Applies from
    /// the next frame and never changes where a boundary falls.
    #[pyo3(signature = (opcodes))]
    fn set_wanted(&self, opcodes: Option<&Bound<'_, PyAny>>) -> PyResult<()> {
        let wanted = match opcodes {
            Some(value) => OpcodeSet::from_opcodes(&opcode_list(value, "wanted opcode")?),
            None => OpcodeSet::everything(),
        };
        self.run(|inner, _| inner.wanted = wanted)
    }

    /// Replace the delivery windows: `(opcode, count)` pairs. After a frame
    /// with one of these opcodes the next `count` frames of its connection
    /// are delivered whether wanted or not. A window in progress keeps its
    /// count; a gap ends it. Never changes where a boundary falls.
    #[pyo3(signature = (windows))]
    fn set_windows(&self, windows: Option<&Bound<'_, PyAny>>) -> PyResult<()> {
        let mut counts = Vec::new();
        if let Some(value) = windows {
            for item in value.try_iter()? {
                let (opcode, count): (i64, i64) = item?.extract().map_err(|_| {
                    PyTypeError::new_err("a window must be an (opcode, count) pair of integers")
                })?;
                if !(0..=0xFFFF).contains(&opcode) {
                    return Err(PyValueError::new_err(format!(
                        "window opcode out of range: {opcode}"
                    )));
                }
                if !(0..=0xFFFF).contains(&count) {
                    return Err(PyValueError::new_err(format!(
                        "window count out of range: {count}"
                    )));
                }
                counts.push((opcode as u16, count as u32));
            }
        }
        self.run(|inner, _| inner.windows = Windows::new(counts))
    }

    /// Replace the synchronisation hints: opcodes that count as already
    /// seen on every connection. Consulted only while a stream is
    /// unsynchronised, so this affects later synchronisation only.
    #[pyo3(signature = (opcodes))]
    fn set_sync_hints(&self, opcodes: Option<&Bound<'_, PyAny>>) -> PyResult<()> {
        let hints = match opcodes {
            Some(value) => OpcodeSet::from_opcodes(&opcode_list(value, "sync hint")?),
            None => OpcodeSet::none(),
        };
        self.run(|inner, _| inner.hints = hints)
    }

    /// Process one captured packet and return the records it released.
    fn feed<'py>(
        &self,
        py: Python<'py>,
        link_type: u32,
        timestamp: f64,
        data: &[u8],
    ) -> PyResult<Bound<'py, PyList>> {
        let out = self.run(|inner, counters| {
            inner.feed_one(link_type, timestamp, data, counters);
            inner.update_gauges(counters);
            std::mem::take(&mut inner.out)
        })?;
        records_to_python(py, out)
    }

    /// Process `[(link_type, timestamp, data), ...]` in order.
    fn feed_many<'py>(
        &self,
        py: Python<'py>,
        packets: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyList>> {
        let mut batch: Vec<(u32, f64, Bound<'py, PyBytes>)> = Vec::new();
        for item in packets.try_iter()? {
            batch.push(item?.extract()?);
        }
        let out = self.run(|inner, counters| {
            for (link_type, timestamp, data) in &batch {
                inner.feed_one(*link_type, *timestamp, data.as_bytes(), counters);
            }
            inner.update_gauges(counters);
            std::mem::take(&mut inner.out)
        })?;
        records_to_python(py, out)
    }

    /// Advance timers on the owner's clock. Only with `clock="service"`.
    fn service<'py>(&self, py: Python<'py>, now: f64) -> PyResult<Bound<'py, PyList>> {
        let out = self.run(|inner, counters| {
            if !inner.service_clock {
                return None;
            }
            inner.calls += 1;
            let mut env = Env {
                out: &mut inner.out,
                wanted: &inner.wanted,
                windows: &inner.windows,
                call: inner.calls,
                hints: &inner.hints,
                counters,
            };
            inner.manager.service(now, &mut env);
            inner.update_gauges(counters);
            Some(std::mem::take(&mut inner.out))
        })?;
        match out {
            Some(out) => records_to_python(py, out),
            None => Err(PyValueError::new_err(
                "service() requires clock='service'; the packet clock expires gaps itself",
            )),
        }
    }

    /// End of input: drain every flow. Safe to call twice; the core stays usable.
    fn finish<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        let out = self.run(|inner, counters| {
            inner.calls += 1;
            let mut env = Env {
                out: &mut inner.out,
                wanted: &inner.wanted,
                windows: &inner.windows,
                call: inner.calls,
                hints: &inner.hints,
                counters,
            };
            inner.manager.finish(&mut env);
            inner.out.records.push(Record::End);
            inner.update_gauges(counters);
            std::mem::take(&mut inner.out)
        })?;
        records_to_python(py, out)
    }

    /// `(frames, clock)`: frames found so far, wanted or not, and the latest
    /// timestamp of any TCP segment from a server port.
    fn progress(&self) -> PyResult<(u64, Option<f64>)> {
        self.run(|inner, counters| (counters.get(C::frames), inner.latest_segment))
    }

    /// The earliest time at which `service` has something to do, or `None`.
    fn next_deadline(&self) -> PyResult<Option<f64>> {
        self.run(|inner, _| inner.manager.next_deadline())
    }

    /// A snapshot of every counter. Never waits on a running call.
    fn counters<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let dict = PyDict::new(py);
        for (name, value) in self.counters.snapshot() {
            dict.set_item(name, value)?;
        }
        Ok(dict)
    }

    /// Header parsing alone, for comparison against the Python handler.
    /// Returns `("skip", reason)`, `("reject", reason)` or `("segment",
    /// source_ip, source_port, destination_ip, destination_port, sequence,
    /// payload, syn, rst, fin)`.
    fn parse<'py>(
        &self,
        py: Python<'py>,
        link_type: u32,
        data: &[u8],
    ) -> PyResult<Bound<'py, PyTuple>> {
        enum Outcome {
            Skip(&'static str),
            Reject(&'static str),
            Segment(u32, u16, u32, u16, u32, Vec<u8>, bool, bool, bool),
        }
        let outcome = self.run(
            |inner, _| match parse::parse(link_type, data, &inner.ports) {
                Parsed::Skip(skip) => Outcome::Skip(skip.name()),
                Parsed::Reject { reason, .. } => Outcome::Reject(reason.name()),
                Parsed::Segment(segment) => Outcome::Segment(
                    segment.source_ip,
                    segment.source_port,
                    segment.destination_ip,
                    segment.destination_port,
                    segment.sequence,
                    segment.payload.to_vec(),
                    segment.syn,
                    segment.rst,
                    segment.fin,
                ),
            },
        )?;
        match outcome {
            Outcome::Skip(reason) => ("skip", reason).into_pyobject(py),
            Outcome::Reject(reason) => ("reject", reason).into_pyobject(py),
            Outcome::Segment(
                source,
                sport,
                destination,
                dport,
                sequence,
                payload,
                syn,
                rst,
                fin,
            ) => (
                "segment",
                Ipv4Addr::from(source).to_string(),
                sport,
                Ipv4Addr::from(destination).to_string(),
                dport,
                sequence,
                PyBytes::new(py, &payload),
                syn,
                rst,
                fin,
            )
                .into_pyobject(py),
        }
    }

    /// Test hook: fail inside the core to prove a panic surfaces as CoreError.
    fn _fail_for_test(&self) -> PyResult<()> {
        self.run(|_, _| panic!("requested test failure"))
    }
}

#[pymodule]
mod _framecore {
    use super::*;

    #[pymodule_export]
    use super::{CoreError, End, Evicted, FlowClose, FlowStart, Frame, FrameCore, Gap, Rejected};

    #[pymodule_init]
    fn init(module: &Bound<'_, PyModule>) -> PyResult<()> {
        module.add("INTERFACE_VERSION", INTERFACE_VERSION)?;
        module.add("__version__", env!("CARGO_PKG_VERSION"))?;
        Ok(())
    }
}
