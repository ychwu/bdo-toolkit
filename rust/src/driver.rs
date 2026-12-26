//! The seam between the capture thread and a capture library.
//!
//! The thread only ever opens, configures, reads, asks for counters and
//! closes. Nothing here, and nothing behind this trait, can send a packet.

/// Every function taken from the capture library. Nothing else is declared,
/// looked up or called; a test fails when another name appears in the crate.
pub const PCAP_FUNCTIONS: [&str; 19] = [
    "pcap_create",
    "pcap_set_snaplen",
    "pcap_set_promisc",
    "pcap_set_timeout",
    "pcap_activate",
    "pcap_setmintocopy",
    "pcap_setbuff",
    "pcap_datalink",
    "pcap_compile",
    "pcap_setfilter",
    "pcap_freecode",
    "pcap_next_ex",
    "pcap_stats",
    "pcap_findalldevs",
    "pcap_freealldevs",
    "pcap_close",
    "pcap_geterr",
    "pcap_statustostr",
    "pcap_lib_version",
];

/// Why a capture could not be opened; chooses the Python exception.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// The capture driver is not installed or could not be loaded.
    NoDriver,
    NoAdapter,
    Permission,
    /// A buffer the caller required could not be set.
    Buffer,
    Other,
}

#[derive(Clone, Debug)]
pub struct StartError {
    pub kind: Kind,
    pub message: String,
}

impl StartError {
    pub fn new(kind: Kind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

/// How the adapter is opened: what scapy 2.7.0 sets today.
// Read by the Npcap driver only; the scripted one records the rest.
#[cfg_attr(not(windows), allow(dead_code))]
pub struct OpenConfig {
    pub snapshot_length: i32,
    pub promiscuous: bool,
    pub read_timeout_ms: i32,
    /// The kernel buffer to ask for, where the driver has one to enlarge.
    pub buffer_bytes: Option<i32>,
    pub filter: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stats {
    pub received: u32,
    pub dropped: u32,
    pub interface_dropped: u32,
}

pub enum Read<'a> {
    Packet {
        seconds: i64,
        micros: i64,
        data: &'a [u8],
    },
    /// The read timeout passed without a packet.
    Timeout,
    /// The driver reported an error: the capture is over.
    Failed(String),
}

/// One open adapter. Created, read and dropped on the capture thread only;
/// dropping it closes the adapter.
pub trait Handle {
    fn link_type(&self) -> u32;
    /// The enlarged kernel buffer in use, or why it could not be set.
    fn buffer(&self) -> Result<Option<i32>, String>;
    fn read(&mut self) -> Read<'_>;
    fn stats(&mut self) -> Option<Stats>;
}

pub trait Driver: Send + Sync {
    /// The device for an `interface=` name.
    fn resolve(&self, name: &str) -> Result<String, StartError>;
    /// The device the default route uses and its first IPv4 address.
    /// Must not send anything.
    fn default_route(&self) -> Result<(String, Option<String>), StartError>;
    /// The IPv4 addresses a device has now. Must not send anything.
    fn addresses(&self, device: &str) -> Result<Vec<String>, StartError>;
    fn open(&self, device: &str, config: &OpenConfig) -> Result<Box<dyn Handle>, StartError>;
    fn version(&self) -> Result<String, StartError>;
}
