//! Live capture: one thread reads the capture driver and feeds the frame
//! core without the interpreter lock.
//!
//! The thread that opens the adapter is the only one that reads it and the
//! one that closes it. Other threads only set its stop flag and wait.

use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use pyo3::exceptions::{PyOSError, PyPermissionError, PyRuntimeError, PyValueError};
use pyo3::prelude::*;

use crate::counters::Counters;
use crate::driver::{Driver, Handle, Kind, OpenConfig, Read, StartError, Stats};
use crate::parse::{self, PortSet};
use crate::save::{CaptureFile, Saved};
use crate::{FrameCore, Shared};

// What scapy 2.7.0 sets when it opens the adapter.
const SNAPSHOT_LENGTH: i32 = 0xFFFF;
const READ_TIMEOUT_MS: i32 = 100;

/// How often the counters are read from the driver.
const STATS_EVERY: Duration = Duration::from_millis(250);
/// The longest the thread waits for room or a release before it looks at
/// its stop flag again.
const WAIT_STEP: Duration = Duration::from_millis(50);

struct Options {
    interface: Option<String>,
    local_ip: Option<String>,
    auto_local_ip: bool,
    ports: Vec<u16>,
    use_bpf: bool,
    buffer_bytes: Option<i32>,
    require_buffer: bool,
    max_records: usize,
    max_bytes: usize,
    /// Where each packet read is saved, if anywhere.
    save: Option<Arc<Saved>>,
    /// How long an automatic adapter may be quiet before the default
    /// route is looked up again; `None` never looks.
    recheck: Option<Duration>,
}

struct Started {
    /// The device that was opened, and whether the default route chose it.
    device: String,
    automatic: bool,
    /// The address the filter names, when the automatic choice found it.
    automatic_address: Option<String>,
    interface: String,
    local_ip: Option<String>,
    filter: Option<String>,
    buffer_bytes: Option<i32>,
    buffer_error: Option<String>,
    link_type: u32,
}

#[derive(Default)]
struct Status {
    finished: bool,
    error: Option<String>,
    /// The latest read of the driver's counters; `None` when it failed.
    stats: Option<Stats>,
    /// The latest read that worked.
    last_stats: Option<Stats>,
}

#[derive(Default)]
struct State {
    stop: AtomicBool,
    /// Packets read from the driver that passed the filter.
    packets: AtomicU64,
    status: Mutex<Status>,
    done: Condvar,
}

/// The filter `use_bpf=False` applies after the read: what the kernel
/// filter would have let through.
struct LocalFilter {
    ports: PortSet,
    local_ip: Option<u32>,
}

impl LocalFilter {
    fn accepts(&self, link_type: u32, data: &[u8]) -> bool {
        match parse::tcp_endpoints(link_type, data) {
            Some((source_port, destination)) => {
                self.ports.contains(source_port)
                    && self.local_ip.is_none_or(|local| local == destination)
            }
            None => false,
        }
    }
}

/// The text `build_bpf_filter` gives in Python.
fn filter_text(ports: &[u16], local_ip: Option<&str>) -> String {
    let sources: Vec<String> = ports
        .iter()
        .map(|port| format!("src port {port}"))
        .collect();
    let mut text = format!("tcp and ({})", sources.join(" or "));
    if let Some(local_ip) = local_ip {
        text.push_str(&format!(" and dst host {local_ip}"));
    }
    text
}

type Opened = (Box<dyn Handle>, Started, Option<LocalFilter>);

fn open(driver: &dyn Driver, options: &Options) -> Result<Opened, StartError> {
    let automatic = options.interface.is_none();
    let mut automatic_address = None;
    let (device, interface, local_ip) = match &options.interface {
        Some(name) => (
            driver.resolve(name)?,
            name.clone(),
            options.local_ip.clone(),
        ),
        None => {
            let (device, address) = driver.default_route()?;
            let local_ip = match &options.local_ip {
                Some(given) => Some(given.clone()),
                None if options.auto_local_ip => {
                    automatic_address = address.clone();
                    address
                }
                None => None,
            };
            (device.clone(), device, local_ip)
        }
    };
    let filter = options
        .use_bpf
        .then(|| filter_text(&options.ports, local_ip.as_deref()));
    let handle = driver.open(
        &device,
        &OpenConfig {
            snapshot_length: SNAPSHOT_LENGTH,
            promiscuous: true,
            read_timeout_ms: READ_TIMEOUT_MS,
            buffer_bytes: options.buffer_bytes,
            filter: filter.clone(),
        },
    )?;
    let (buffer_bytes, buffer_error) = match handle.buffer() {
        Ok(bytes) => (bytes, None),
        Err(error) if options.require_buffer => {
            return Err(StartError::new(
                Kind::Buffer,
                format!("failed to configure the enlarged Npcap capture buffer: {error}"),
            ))
        }
        Err(error) => (None, Some(error)),
    };
    let link_type = handle.link_type();
    if !matches!(
        link_type,
        parse::LINKTYPE_NULL | parse::LINKTYPE_ETHERNET | parse::LINKTYPE_RAW
    ) {
        return Err(StartError::new(
            Kind::Other,
            format!(
                "the compiled capture does not read link type {link_type} of {interface}; \
                 set BDO_TOOLKIT_CAPTURE=python to capture it"
            ),
        ));
    }
    let local = if options.use_bpf {
        None
    } else {
        Some(LocalFilter {
            ports: PortSet::new(&options.ports),
            local_ip: local_ip
                .as_deref()
                .and_then(|text| text.parse::<Ipv4Addr>().ok())
                .map(u32::from),
        })
    };
    let started = Started {
        device,
        automatic,
        automatic_address,
        interface,
        local_ip,
        filter,
        buffer_bytes,
        buffer_error,
        link_type,
    };
    Ok((handle, started, local))
}

/// The capture thread. Returns the error that ended it, if one did.
fn capture(
    shared: &Shared,
    counters: &Counters,
    state: &State,
    driver: &dyn Driver,
    options: &Options,
    started: mpsc::SyncSender<Result<Started, StartError>>,
) -> Option<String> {
    let (mut handle, info, filter) = match open(driver, options) {
        Ok(opened) => opened,
        Err(error) => {
            let _ = started.send(Err(error));
            return None;
        }
    };
    let link_type = info.link_type;
    // Only an adapter the default route chose is looked up again.
    let recheck = options.recheck.filter(|_| info.automatic);
    let device = info.device.clone();
    let automatic_address = info.automatic_address.clone();
    // The counters are readable from the first moment.
    let first_stats = handle.stats();
    if let Ok(mut status) = state.status.lock() {
        status.stats = first_stats;
        status.last_stats = first_stats;
    }
    match shared.inner.lock() {
        Ok(mut inner) => inner.capturing = true,
        Err(_) => return Some("frame core lock is poisoned".to_string()),
    }
    if started.send(Ok(info)).is_err() {
        // Whoever started this capture has given up waiting.
        return None;
    }
    drop(started);

    let stopping = || state.stop.load(Ordering::Relaxed);
    let mut idle = false;
    let mut stats_read = Instant::now();
    let mut quiet_since = Instant::now();
    let mut error = None;
    'capture: while !stopping() {
        // Room first: while the reader is behind, packets stay in the
        // driver's buffer, and what it cannot hold the driver counts.
        {
            let Ok(mut inner) = shared.inner.lock() else {
                error = Some("frame core lock is poisoned".to_string());
                break;
            };
            loop {
                let (records, bytes) = inner.waiting();
                let full = records >= options.max_records || bytes >= options.max_bytes;
                if !(full || inner.held) {
                    break;
                }
                if stopping() {
                    break 'capture;
                }
                let Ok((guard, _)) = shared.space.wait_timeout(inner, WAIT_STEP) else {
                    error = Some("frame core lock is poisoned".to_string());
                    break 'capture;
                };
                inner = guard;
            }
        }
        match handle.read() {
            Read::Packet {
                seconds,
                micros,
                data,
            } => {
                if filter
                    .as_ref()
                    .is_some_and(|filter| !filter.accepts(link_type, data))
                {
                    // Not ours, but the driver's counters are still read
                    // on time: drops must show on a busy adapter too.
                    if stats_read.elapsed() >= STATS_EVERY {
                        stats_read = Instant::now();
                        let stats = handle.stats();
                        if let Ok(mut status) = state.status.lock() {
                            status.stats = stats;
                            if stats.is_some() {
                                status.last_stats = stats;
                            }
                        }
                    }
                    continue;
                }
                state.packets.fetch_add(1, Ordering::Relaxed);
                quiet_since = Instant::now();
                if let Some(save) = &options.save {
                    // Saved before it is read, so the file keeps what was
                    // captured even when the readers have failed. A write
                    // that fails ends saving, not the capture.
                    save.write(link_type, seconds, micros, data);
                }
                // The same arithmetic scapy uses for the packet's time.
                let timestamp = seconds as f64 + micros as f64 / 1e6;
                let Ok(mut inner) = shared.inner.lock() else {
                    error = Some("frame core lock is poisoned".to_string());
                    break;
                };
                while inner.held {
                    if stopping() {
                        break 'capture;
                    }
                    let Ok((guard, _)) = shared.space.wait_timeout(inner, WAIT_STEP) else {
                        error = Some("frame core lock is poisoned".to_string());
                        break 'capture;
                    };
                    inner = guard;
                }
                if inner.failed {
                    error = Some("the frame core failed".to_string());
                    break;
                }
                inner.capture_one(link_type, timestamp, data, counters);
                let waiting = !inner.marks.is_empty();
                drop(inner);
                if waiting {
                    shared.ready.notify_all();
                }
                idle = false;
            }
            Read::Timeout => {
                if !idle {
                    idle = true;
                    if let Ok(mut inner) = shared.inner.lock() {
                        inner.idle = true;
                    }
                }
                if recheck.is_some_and(|quiet| quiet_since.elapsed() >= quiet) {
                    // Quiet for a while: the traffic may have moved to
                    // another adapter. Reading the route sends nothing. A
                    // lookup that fails changes nothing.
                    quiet_since = Instant::now();
                    if let Ok((now, _)) = driver.default_route() {
                        if now != device {
                            error = Some(format!(
                                "the default route moved from {device} to {now} \
                                 while the capture was quiet"
                            ));
                            break;
                        }
                        // The same adapter with another address: the
                        // filter still names the old one and passes
                        // nothing. An adapter with no address at the
                        // moment is left alone, like a failed lookup.
                        if let Some(old) = &automatic_address {
                            if let Ok(addresses) = driver.addresses(&device) {
                                if !addresses.is_empty() && !addresses.contains(old) {
                                    error = Some(format!(
                                        "the local address of {device} changed from {old} to {} \
                                         while the capture was quiet",
                                        addresses.join(", ")
                                    ));
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            Read::Failed(text) => {
                error = Some(text);
                break;
            }
        }
        if stats_read.elapsed() >= STATS_EVERY {
            stats_read = Instant::now();
            let stats = handle.stats();
            if let Ok(mut status) = state.status.lock() {
                status.stats = stats;
                if stats.is_some() {
                    status.last_stats = stats;
                }
            }
        }
    }
    let stats = handle.stats();
    if let Ok(mut status) = state.status.lock() {
        if stats.is_some() {
            status.last_stats = stats;
        }
        status.stats = status.last_stats;
    }
    // Closes the adapter, on the thread that read it.
    drop(handle);
    error
}

fn run(
    shared: Arc<Shared>,
    counters: Arc<Counters>,
    state: Arc<State>,
    driver: Arc<dyn Driver>,
    options: Options,
    started: mpsc::SyncSender<Result<Started, StartError>>,
) {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        capture(
            &shared,
            &counters,
            &state,
            driver.as_ref(),
            &options,
            started,
        )
    }));
    let error = match outcome {
        Ok(error) => error,
        Err(payload) => {
            let detail = payload
                .downcast_ref::<&str>()
                .map(|text| text.to_string())
                .or_else(|| payload.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "unknown panic".to_string());
            Some(format!("internal failure in the capture thread: {detail}"))
        }
    };
    if let Ok(mut inner) = shared.inner.lock() {
        inner.capturing = false;
        // The reader must notice the end without waiting out its timeout.
        inner.woken = true;
    }
    shared.ready.notify_all();
    let mut status = match state.status.lock() {
        Ok(status) => status,
        Err(poisoned) => poisoned.into_inner(),
    };
    status.error = error;
    status.finished = true;
    drop(status);
    state.done.notify_all();
}

/// A capture that is not installed on this platform.
#[cfg(not(windows))]
struct NoDriver;

#[cfg(not(windows))]
impl Driver for NoDriver {
    fn resolve(&self, _name: &str) -> Result<String, StartError> {
        Err(self.missing())
    }
    fn default_route(&self) -> Result<(String, Option<String>), StartError> {
        Err(self.missing())
    }
    fn addresses(&self, _device: &str) -> Result<Vec<String>, StartError> {
        Err(self.missing())
    }
    fn open(&self, _device: &str, _config: &OpenConfig) -> Result<Box<dyn Handle>, StartError> {
        Err(self.missing())
    }
    fn version(&self) -> Result<String, StartError> {
        Err(self.missing())
    }
}

#[cfg(not(windows))]
impl NoDriver {
    fn missing(&self) -> StartError {
        StartError::new(
            Kind::NoDriver,
            "the compiled capture reads Npcap and is available on Windows only",
        )
    }
}

fn system_driver() -> Arc<dyn Driver> {
    #[cfg(windows)]
    {
        Arc::new(crate::npcap::Npcap)
    }
    #[cfg(not(windows))]
    {
        Arc::new(NoDriver)
    }
}

fn start_error(error: StartError) -> PyErr {
    match error.kind {
        Kind::NoAdapter => PyValueError::new_err(error.message),
        Kind::Permission => PyPermissionError::new_err(error.message),
        // The type the Python capture raises for it.
        Kind::Buffer => PyRuntimeError::new_err(error.message),
        Kind::NoDriver | Kind::Other => PyOSError::new_err(error.message),
    }
}

/// One live capture feeding one `FrameCore`. Single-use.
#[pyclass(module = "bdo_toolkit._framecore")]
pub struct LiveCapture {
    shared: Arc<Shared>,
    counters: Arc<Counters>,
    state: Arc<State>,
    driver: Arc<dyn Driver>,
    options: Mutex<Option<Options>>,
    thread: Mutex<Option<JoinHandle<()>>>,
    started: AtomicBool,
}

#[pymethods]
impl LiveCapture {
    #[new]
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (
        core,
        *,
        ports,
        interface = None,
        local_ip = None,
        auto_local_ip = true,
        use_bpf = true,
        buffer_bytes = None,
        require_buffer = false,
        max_records = 32768,
        max_bytes = 32 * 1024 * 1024,
        driver = None,
        save = None,
        recheck_seconds = None,
    ))]
    fn new(
        core: &FrameCore,
        ports: Vec<u16>,
        interface: Option<String>,
        local_ip: Option<String>,
        auto_local_ip: bool,
        use_bpf: bool,
        buffer_bytes: Option<i32>,
        require_buffer: bool,
        max_records: usize,
        max_bytes: usize,
        driver: Option<&ScriptedDriver>,
        save: Option<&CaptureFile>,
        recheck_seconds: Option<f64>,
    ) -> PyResult<Self> {
        if recheck_seconds.is_some_and(|seconds| !(seconds.is_finite() && seconds > 0.0)) {
            return Err(PyValueError::new_err(
                "recheck_seconds must be positive or None",
            ));
        }
        if ports.is_empty() {
            return Err(PyValueError::new_err(
                "at least one server port is required",
            ));
        }
        if max_records == 0 || max_bytes == 0 {
            return Err(PyValueError::new_err(
                "max_records and max_bytes must be positive",
            ));
        }
        if buffer_bytes.is_some_and(|bytes| bytes <= 0) {
            return Err(PyValueError::new_err(
                "buffer_bytes must be positive or None",
            ));
        }
        let driver: Arc<dyn Driver> = match driver {
            Some(scripted) => scripted.driver(),
            None => system_driver(),
        };
        Ok(Self {
            shared: Arc::clone(&core.shared),
            counters: Arc::clone(&core.counters),
            state: Arc::new(State::default()),
            driver,
            options: Mutex::new(Some(Options {
                interface,
                local_ip,
                auto_local_ip,
                ports,
                use_bpf,
                buffer_bytes,
                require_buffer,
                max_records,
                max_bytes,
                save: save.map(|file| Arc::clone(&file.saved)),
                recheck: recheck_seconds.map(Duration::from_secs_f64),
            })),
            thread: Mutex::new(None),
            started: AtomicBool::new(false),
        })
    }

    /// Open the adapter and start reading. Returns `(interface, local_ip,
    /// bpf_filter, buffer_bytes, buffer_error, link_type)`.
    #[allow(clippy::type_complexity)]
    fn start(
        &self,
        py: Python<'_>,
        timeout: f64,
    ) -> PyResult<(
        String,
        Option<String>,
        Option<String>,
        Option<i32>,
        Option<String>,
        u32,
    )> {
        let options = self
            .options
            .lock()
            .ok()
            .and_then(|mut options| options.take())
            .ok_or_else(|| PyRuntimeError::new_err("live packet capture is single-use"))?;
        let (sender, receiver) = mpsc::sync_channel(1);
        let (shared, counters) = (Arc::clone(&self.shared), Arc::clone(&self.counters));
        let (state, driver) = (Arc::clone(&self.state), Arc::clone(&self.driver));
        let thread = std::thread::Builder::new()
            .name("bdo-toolkit-capture".to_string())
            .spawn(move || run(shared, counters, state, driver, options, sender))
            .map_err(|error| {
                PyRuntimeError::new_err(format!("could not start the capture thread: {error}"))
            })?;
        if let Ok(mut slot) = self.thread.lock() {
            *slot = Some(thread);
        }
        let wait = Duration::try_from_secs_f64(timeout).unwrap_or(Duration::ZERO);
        match py.detach(move || receiver.recv_timeout(wait)) {
            Ok(Ok(info)) => {
                self.started.store(true, Ordering::Relaxed);
                Ok((
                    info.interface,
                    info.local_ip,
                    info.filter,
                    info.buffer_bytes,
                    info.buffer_error,
                    info.link_type,
                ))
            }
            Ok(Err(error)) => Err(start_error(error)),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.state.stop.store(true, Ordering::Relaxed);
                Err(PyRuntimeError::new_err(
                    "timed out while opening the live capture interface",
                ))
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(PyRuntimeError::new_err(
                "live capture thread ended during startup",
            )),
        }
    }

    /// Ask the thread to end and wait up to `timeout` seconds. True once it
    /// has ended and closed the adapter; False means: call again.
    fn stop(&self, py: Python<'_>, timeout: f64) -> bool {
        self.state.stop.store(true, Ordering::Relaxed);
        self.shared.space.notify_all();
        let state = Arc::clone(&self.state);
        let wait = Duration::try_from_secs_f64(timeout).unwrap_or(Duration::ZERO);
        let finished = py.detach(move || {
            let deadline = Instant::now() + wait;
            let mut status = match state.status.lock() {
                Ok(status) => status,
                Err(poisoned) => poisoned.into_inner(),
            };
            while !status.finished {
                let now = Instant::now();
                if now >= deadline {
                    return false;
                }
                status = match state.done.wait_timeout(status, deadline - now) {
                    Ok((status, _)) => status,
                    Err(poisoned) => poisoned.into_inner().0,
                };
            }
            true
        });
        if finished {
            let thread = self.thread.lock().ok().and_then(|mut slot| slot.take());
            if let Some(thread) = thread {
                // It has signalled its end; this returns at once.
                let _ = py.detach(move || thread.join());
            }
        }
        finished
    }

    /// The thread has ended and the adapter is closed.
    #[getter]
    fn finished(&self) -> bool {
        match self.thread.lock() {
            Ok(slot) if slot.is_none() => true,
            _ => self.status(|status| status.finished),
        }
    }

    #[getter]
    fn running(&self) -> bool {
        self.started.load(Ordering::Relaxed) && !self.status(|status| status.finished)
    }

    /// Why the capture ended by itself, if it did.
    #[getter]
    fn error(&self) -> Option<String> {
        self.status(|status| status.error.clone())
    }

    /// `(received, dropped, interface_dropped)` as last read from the
    /// driver, or `None` when that read failed.
    fn stats(&self) -> Option<(u32, u32, u32)> {
        self.status(|status| status.stats)
            .map(|stats| (stats.received, stats.dropped, stats.interface_dropped))
    }

    /// Packets read from the driver that passed the filter.
    #[getter]
    fn packets(&self) -> u64 {
        self.state.packets.load(Ordering::Relaxed)
    }
}

impl LiveCapture {
    fn status<R>(&self, read: impl FnOnce(&Status) -> R) -> R {
        match self.state.status.lock() {
            Ok(status) => read(&status),
            Err(poisoned) => read(&poisoned.into_inner()),
        }
    }
}

impl Drop for LiveCapture {
    fn drop(&mut self) {
        // A capture nobody stopped must not read on for ever.
        self.state.stop.store(true, Ordering::Relaxed);
    }
}

// The scripted driver: what the tests hand in instead of Npcap -------------

enum Step {
    Packet(i64, i64, Vec<u8>),
    Fail(String),
}

struct ScriptState {
    steps: VecDeque<Step>,
    default: Result<(String, Option<String>), StartError>,
    addresses: Option<Result<Vec<String>, StartError>>,
    names: HashMap<String, String>,
    open_error: Option<StartError>,
    buffer_error: Option<String>,
    link_type: u32,
    stats: Option<Stats>,
    hang: bool,
    opened: Vec<(String, Option<String>, Option<i32>)>,
    closed: u32,
    route_lookups: u32,
}

pub struct Script {
    state: Mutex<ScriptState>,
    changed: Condvar,
}

impl Script {
    fn lock(&self) -> std::sync::MutexGuard<'_, ScriptState> {
        match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

struct ScriptedHandle {
    script: Arc<Script>,
    link_type: u32,
    buffer: Result<Option<i32>, String>,
    current: Vec<u8>,
}

impl Handle for ScriptedHandle {
    fn link_type(&self) -> u32 {
        self.link_type
    }

    fn buffer(&self) -> Result<Option<i32>, String> {
        self.buffer.clone()
    }

    fn read(&mut self) -> Read<'_> {
        let mut state = self.script.lock();
        while state.hang {
            state = match self.script.changed.wait_timeout(state, WAIT_STEP) {
                Ok((state, _)) => state,
                Err(poisoned) => poisoned.into_inner().0,
            };
        }
        if state.steps.is_empty() {
            // A read timeout, short so that tests are quick.
            state = match self
                .script
                .changed
                .wait_timeout(state, Duration::from_millis(5))
            {
                Ok((state, _)) => state,
                Err(poisoned) => poisoned.into_inner().0,
            };
        }
        match state.steps.pop_front() {
            Some(Step::Packet(seconds, micros, data)) => {
                drop(state);
                self.current = data;
                Read::Packet {
                    seconds,
                    micros,
                    data: &self.current,
                }
            }
            Some(Step::Fail(text)) => Read::Failed(text),
            None => Read::Timeout,
        }
    }

    fn stats(&mut self) -> Option<Stats> {
        self.script.lock().stats
    }
}

impl Drop for ScriptedHandle {
    fn drop(&mut self) {
        self.script.lock().closed += 1;
    }
}

/// The driver side of a script; it hands its handles the script itself.
struct ScriptDriver {
    script: Arc<Script>,
}

impl Driver for ScriptDriver {
    fn resolve(&self, name: &str) -> Result<String, StartError> {
        self.script.lock().names.get(name).cloned().ok_or_else(|| {
            StartError::new(Kind::NoAdapter, format!("Interface '{name}' not found !"))
        })
    }

    fn default_route(&self) -> Result<(String, Option<String>), StartError> {
        let mut state = self.script.lock();
        state.route_lookups += 1;
        state.default.clone()
    }

    fn addresses(&self, device: &str) -> Result<Vec<String>, StartError> {
        let state = self.script.lock();
        if let Some(addresses) = &state.addresses {
            return addresses.clone();
        }
        // Unless scripted otherwise: the default adapter's one address.
        match &state.default {
            Ok((name, address)) if name == device => Ok(address.iter().cloned().collect()),
            Ok(_) => Ok(Vec::new()),
            Err(error) => Err(error.clone()),
        }
    }

    fn open(&self, device: &str, config: &OpenConfig) -> Result<Box<dyn Handle>, StartError> {
        let mut state = self.script.lock();
        if let Some(error) = state.open_error.clone() {
            return Err(error);
        }
        state.opened.push((
            device.to_string(),
            config.filter.clone(),
            config.buffer_bytes,
        ));
        let buffer = match &state.buffer_error {
            Some(error) => Err(error.clone()),
            None => Ok(config.buffer_bytes),
        };
        Ok(Box::new(ScriptedHandle {
            script: Arc::clone(&self.script),
            link_type: state.link_type,
            buffer,
            current: Vec::new(),
        }))
    }

    fn version(&self) -> Result<String, StartError> {
        Ok("scripted driver".to_string())
    }
}

fn kind_named(kind: &str) -> PyResult<Kind> {
    match kind {
        "no_driver" => Ok(Kind::NoDriver),
        "no_adapter" => Ok(Kind::NoAdapter),
        "permission" => Ok(Kind::Permission),
        "other" => Ok(Kind::Other),
        _ => Err(PyValueError::new_err(
            "kind must be no_driver, no_adapter, permission or other",
        )),
    }
}

/// A capture driver that plays a script, for tests on machines without one.
#[pyclass(module = "bdo_toolkit._framecore")]
pub struct ScriptedDriver {
    script: Arc<Script>,
}

impl ScriptedDriver {
    fn driver(&self) -> Arc<dyn Driver> {
        Arc::new(ScriptDriver {
            script: Arc::clone(&self.script),
        })
    }
}

#[pymethods]
impl ScriptedDriver {
    #[new]
    #[pyo3(signature = (device = "scripted0", local_ip = None, link_type = 1))]
    fn new(device: &str, local_ip: Option<String>, link_type: u32) -> Self {
        Self {
            script: Arc::new(Script {
                state: Mutex::new(ScriptState {
                    steps: VecDeque::new(),
                    default: Ok((device.to_string(), local_ip)),
                    addresses: None,
                    names: HashMap::new(),
                    open_error: None,
                    buffer_error: None,
                    link_type,
                    stats: Some(Stats {
                        received: 0,
                        dropped: 0,
                        interface_dropped: 0,
                    }),
                    hang: false,
                    opened: Vec::new(),
                    closed: 0,
                    route_lookups: 0,
                }),
                changed: Condvar::new(),
            }),
        }
    }

    /// The next read returns this packet.
    fn packet(&self, seconds: i64, micros: i64, data: Vec<u8>) {
        self.script
            .lock()
            .steps
            .push_back(Step::Packet(seconds, micros, data));
        self.script.changed.notify_all();
    }

    /// The next read fails with this text, as a lost adapter does.
    fn fail(&self, text: String) {
        self.script.lock().steps.push_back(Step::Fail(text));
        self.script.changed.notify_all();
    }

    /// What the default route resolves to from now on.
    #[pyo3(signature = (device, local_ip = None))]
    fn set_default(&self, device: String, local_ip: Option<String>) {
        self.script.lock().default = Ok((device, local_ip));
    }

    fn fail_default(&self, kind: &str, message: String) -> PyResult<()> {
        self.script.lock().default = Err(StartError::new(kind_named(kind)?, message));
        Ok(())
    }

    /// The addresses every adapter reports from now on; `None` goes back
    /// to the default adapter's one address.
    #[pyo3(signature = (addresses = None))]
    fn set_addresses(&self, addresses: Option<Vec<String>>) {
        self.script.lock().addresses = addresses.map(Ok);
    }

    fn fail_addresses(&self, message: String) {
        self.script.lock().addresses = Some(Err(StartError::new(Kind::Other, message)));
    }

    /// An `interface=` name and the device it stands for.
    fn add_name(&self, name: String, device: String) {
        self.script.lock().names.insert(name, device);
    }

    #[pyo3(signature = (kind = None, message = None))]
    fn fail_open(&self, kind: Option<&str>, message: Option<String>) -> PyResult<()> {
        let error = match kind {
            Some(kind) => Some(StartError::new(
                kind_named(kind)?,
                message.unwrap_or_default(),
            )),
            None => None,
        };
        self.script.lock().open_error = error;
        Ok(())
    }

    #[pyo3(signature = (text = None))]
    fn fail_buffer(&self, text: Option<String>) {
        self.script.lock().buffer_error = text;
    }

    fn set_link_type(&self, link_type: u32) {
        self.script.lock().link_type = link_type;
    }

    /// The driver's counters; `None` makes reading them fail.
    #[pyo3(signature = (stats = None))]
    fn set_stats(&self, stats: Option<(u32, u32, u32)>) {
        self.script.lock().stats = stats.map(|(received, dropped, interface_dropped)| Stats {
            received,
            dropped,
            interface_dropped,
        });
    }

    /// While true, a read does not return.
    fn hang(&self, hang: bool) {
        self.script.lock().hang = hang;
        self.script.changed.notify_all();
    }

    /// `(device, filter, buffer_bytes)` of every open, in order.
    #[getter]
    fn opened(&self) -> Vec<(String, Option<String>, Option<i32>)> {
        self.script.lock().opened.clone()
    }

    #[getter]
    fn closed(&self) -> u32 {
        self.script.lock().closed
    }

    #[getter]
    fn route_lookups(&self) -> u32 {
        self.script.lock().route_lookups
    }

    /// Steps not read yet.
    #[getter]
    fn pending(&self) -> usize {
        self.script.lock().steps.len()
    }
}

/// The capture library's own version line; raises when it cannot be loaded.
#[pyfunction]
pub fn capture_driver_version() -> PyResult<String> {
    system_driver().version().map_err(start_error)
}

/// `(device, local_ip)` an automatic adapter choice gives now.
#[pyfunction]
pub fn capture_default_route() -> PyResult<(String, Option<String>)> {
    system_driver().default_route().map_err(start_error)
}

/// The device an `interface=` name stands for.
#[pyfunction]
pub fn capture_resolve(name: &str) -> PyResult<String> {
    system_driver().resolve(name).map_err(start_error)
}
