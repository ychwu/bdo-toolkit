//! The capture file of a live capture: the bytes the driver gave, the
//! driver's timestamps and the link type. Nothing is rebuilt.
//!
//! Both formats are written as scapy's raw writers write them, so a file
//! saved here reads like one saved by the Python capture.

use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

const ETHERNET: u32 = 1;
/// The snapshot length scapy's writers put in each format's header.
const PCAP_SNAPSHOT: u32 = 0xFFFF;
const PCAPNG_SNAPSHOT: u32 = 262_144;

enum Output {
    /// Unbuffered: every packet is in the file once written, so the file
    /// is usable even if the process dies before a normal stop.
    Pcap(File),
    Pcapng(BufWriter<File>),
}

struct State {
    output: Option<Output>,
    link_type: Option<u32>,
    stopped_because: Option<String>,
    /// Makes the next write fail; for tests.
    fail_next: bool,
}

/// Shared by the capture thread, which writes, and Python, which closes.
pub struct Saved {
    state: Mutex<State>,
}

fn block(kind: u32, body: &[u8]) -> Vec<u8> {
    let padding = (4 - body.len() % 4) % 4;
    let total = (12 + body.len() + padding) as u32;
    let mut out = Vec::with_capacity(total as usize);
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&total.to_le_bytes());
    out.extend_from_slice(body);
    out.extend(std::iter::repeat_n(0u8, padding));
    out.extend_from_slice(&total.to_le_bytes());
    out
}

fn begin(output: &mut Output, link_type: u32) -> io::Result<()> {
    match output {
        Output::Pcap(file) => {
            let mut header = Vec::with_capacity(24);
            header.extend_from_slice(&0xA1B2_C3D4u32.to_le_bytes());
            header.extend_from_slice(&2u16.to_le_bytes());
            header.extend_from_slice(&4u16.to_le_bytes());
            header.extend_from_slice(&0u32.to_le_bytes());
            header.extend_from_slice(&0u32.to_le_bytes());
            header.extend_from_slice(&PCAP_SNAPSHOT.to_le_bytes());
            header.extend_from_slice(&link_type.to_le_bytes());
            file.write_all(&header)
        }
        Output::Pcapng(file) => {
            let mut section = Vec::with_capacity(16);
            section.extend_from_slice(&0x1A2B_3C4Du32.to_le_bytes());
            section.extend_from_slice(&1u16.to_le_bytes());
            section.extend_from_slice(&0u16.to_le_bytes());
            section.extend_from_slice(&(-1i64).to_le_bytes());
            file.write_all(&block(0x0A0D_0D0A, &section))?;
            let mut interface = Vec::with_capacity(8);
            interface.extend_from_slice(&(link_type as u16).to_le_bytes());
            interface.extend_from_slice(&0u16.to_le_bytes());
            interface.extend_from_slice(&PCAPNG_SNAPSHOT.to_le_bytes());
            file.write_all(&block(1, &interface))
        }
    }
}

fn packet(output: &mut Output, seconds: i64, micros: i64, data: &[u8]) -> io::Result<()> {
    let length = data.len() as u32;
    match output {
        Output::Pcap(file) => {
            let mut record = Vec::with_capacity(16 + data.len());
            record.extend_from_slice(&(seconds as u32).to_le_bytes());
            record.extend_from_slice(&(micros as u32).to_le_bytes());
            record.extend_from_slice(&length.to_le_bytes());
            record.extend_from_slice(&length.to_le_bytes());
            record.extend_from_slice(data);
            file.write_all(&record)
        }
        Output::Pcapng(file) => {
            let stamp = (seconds as u64)
                .wrapping_mul(1_000_000)
                .wrapping_add(micros as u64);
            let mut body = Vec::with_capacity(20 + data.len());
            body.extend_from_slice(&0u32.to_le_bytes());
            body.extend_from_slice(&((stamp >> 32) as u32).to_le_bytes());
            body.extend_from_slice(&(stamp as u32).to_le_bytes());
            body.extend_from_slice(&length.to_le_bytes());
            body.extend_from_slice(&length.to_le_bytes());
            body.extend_from_slice(data);
            file.write_all(&block(6, &body))
        }
    }
}

impl Saved {
    fn lock(&self) -> MutexGuard<'_, State> {
        match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// One packet from the capture thread. A link type other than the one
    /// the file began with, or a write that fails (a full disk), ends
    /// saving and never the capture: the reason is kept for the owner.
    pub fn write(&self, link_type: u32, seconds: i64, micros: i64, data: &[u8]) {
        let mut state = self.lock();
        if state.stopped_because.is_some() {
            return;
        }
        if let Err(failure) = Self::write_one(&mut state, link_type, seconds, micros, data) {
            state.stopped_because = Some(format!(
                "saving stopped: could not write the capture file: {failure}"
            ));
        }
    }

    fn write_one(
        state: &mut State,
        link_type: u32,
        seconds: i64,
        micros: i64,
        data: &[u8],
    ) -> io::Result<()> {
        if state.fail_next {
            state.fail_next = false;
            return Err(io::Error::other("requested test failure"));
        }
        match state.link_type {
            None => {
                let Some(output) = state.output.as_mut() else {
                    return Ok(());
                };
                begin(output, link_type)?;
                state.link_type = Some(link_type);
            }
            Some(first) if first != link_type => {
                state.stopped_because = Some(format!(
                    "saving stopped: one capture file cannot hold link types {first} and {link_type}"
                ));
                return Ok(());
            }
            Some(_) => {}
        }
        match state.output.as_mut() {
            Some(output) => packet(output, seconds, micros, data),
            None => Ok(()),
        }
    }

    fn close(&self) -> io::Result<()> {
        let mut state = self.lock();
        let Some(mut output) = state.output.take() else {
            return Ok(());
        };
        if state.link_type.is_none() {
            // Nothing was captured: still leave a readable, empty file.
            begin(&mut output, ETHERNET)?;
            state.link_type = Some(ETHERNET);
        }
        match output {
            Output::Pcap(mut file) => file.flush(),
            Output::Pcapng(mut file) => file.flush(),
        }
    }
}

/// A capture file a `LiveCapture` writes; it outlives a reopened capture.
#[pyclass(module = "bdo_toolkit._framecore")]
pub struct CaptureFile {
    pub saved: Arc<Saved>,
}

#[pymethods]
impl CaptureFile {
    /// Create the file; one that exists is never overwritten.
    #[new]
    fn new(path: PathBuf) -> PyResult<Self> {
        let extension = path
            .extension()
            .and_then(|extension| extension.to_str())
            .map(str::to_lowercase);
        let next_generation = match extension.as_deref() {
            Some("pcap") => false,
            Some("pcapng") => true,
            _ => {
                return Err(PyValueError::new_err(
                    "save_pcap must end in .pcap or .pcapng",
                ))
            }
        };
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        let output = if next_generation {
            Output::Pcapng(BufWriter::with_capacity(4096, file))
        } else {
            Output::Pcap(file)
        };
        Ok(Self {
            saved: Arc::new(Saved {
                state: Mutex::new(State {
                    output: Some(output),
                    link_type: None,
                    stopped_because: None,
                    fail_next: false,
                }),
            }),
        })
    }

    /// Why saving stopped before the capture did, if it did.
    #[getter]
    fn stopped_because(&self) -> Option<String> {
        self.saved.lock().stopped_because.clone()
    }

    #[getter]
    fn closed(&self) -> bool {
        self.saved.lock().output.is_none()
    }

    fn _fail_for_test(&self) {
        self.saved.lock().fail_next = true;
    }

    /// Finish the file. Call it once the capture that writes it has ended.
    fn close(&self) -> PyResult<()> {
        Ok(self.saved.close()?)
    }
}
