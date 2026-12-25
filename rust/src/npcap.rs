//! Npcap, the capture driver scapy uses on Windows, through its `wpcap.dll`.
//!
//! The library is loaded at run time by its full path in the system's Npcap
//! directory; nothing is linked at build time and nothing of Npcap ships
//! with this crate. The declarations below are written for this crate. Only
//! the functions in `PCAP_FUNCTIONS` are looked up: open, set options,
//! filter, read, counters, list adapters, close and error text. No function
//! that sends exists here.
//!
//! The Windows calls besides loading the library are lookups in the routing
//! table and in the list of interfaces. None of them sends a packet, changes
//! a setting or names another process.

use std::ffi::{c_char, c_int, c_uint, c_void, CStr, CString};
use std::sync::Mutex;

use crate::driver::{Driver, Handle, Kind, OpenConfig, Read, StartError, Stats, PCAP_FUNCTIONS};

type Pcap = c_void;

const ERROR_BUFFER: usize = 256;
const STATUS_NO_SUCH_DEVICE: c_int = -5;
const STATUS_PERMISSION_DENIED: c_int = -8;
const NETMASK_UNKNOWN: c_uint = 0xFFFF_FFFF;
const AF_INET: u16 = 2;
const LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR: u32 = 0x0000_0100;
const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

#[repr(C)]
struct PacketHeader {
    seconds: i32,
    micros: i32,
    captured: u32,
    length: u32,
}

#[repr(C)]
struct Program {
    length: c_uint,
    instructions: *mut c_void,
}

/// The three counters, with room for the fields some builds add after them.
#[repr(C)]
struct RawStats {
    received: c_uint,
    dropped: c_uint,
    interface_dropped: c_uint,
    reserved: [c_uint; 5],
}

#[repr(C)]
struct Device {
    next: *mut Device,
    name: *const c_char,
    description: *const c_char,
    addresses: *mut Address,
    flags: c_uint,
}

#[repr(C)]
struct Address {
    next: *mut Address,
    address: *const SocketAddress,
    netmask: *const SocketAddress,
    broadcast: *const SocketAddress,
    destination: *const SocketAddress,
}

/// An IPv4 socket address; other families are told apart by `family`.
#[repr(C)]
struct SocketAddress {
    family: u16,
    port: u16,
    ipv4: [u8; 4],
    zero: [u8; 8],
}

#[repr(C)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

#[link(name = "kernel32")]
extern "system" {
    fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    fn LoadLibraryExW(name: *const u16, file: *mut c_void, flags: u32) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const c_char) -> *mut c_void;
    fn GetLastError() -> u32;
}

#[link(name = "iphlpapi")]
extern "system" {
    fn GetBestInterfaceEx(destination: *const SocketAddress, index: *mut u32) -> u32;
    fn ConvertInterfaceIndexToLuid(index: u32, luid: *mut u64) -> u32;
    fn ConvertInterfaceLuidToGuid(luid: *const u64, guid: *mut Guid) -> u32;
    fn ConvertInterfaceAliasToLuid(alias: *const u16, luid: *mut u64) -> u32;
    fn GetIfEntry2(row: *mut InterfaceRow) -> u32;
}

/// Windows' `MIB_IF_ROW2`, as bytes. Only three of its fields are used:
/// the LUID at the start, and the two names at their documented places.
#[repr(C, align(8))]
struct InterfaceRow([u8; 1352]);

const ROW_ALIAS: usize = 28;
const ROW_DESCRIPTION: usize = 542;
const ROW_NAME_UNITS: usize = 257;
/// Windows gives its loopback interface this index.
const LOOPBACK_INDEX: u32 = 1;

fn row_text(row: &InterfaceRow, offset: usize) -> String {
    let units: Vec<u16> = row.0[offset..offset + ROW_NAME_UNITS * 2]
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|&unit| unit != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

/// The Windows connection name and description of the loopback interface.
fn windows_loopback() -> Option<(String, String)> {
    let mut luid = 0u64;
    // SAFETY: a valid place for the result.
    if unsafe { ConvertInterfaceIndexToLuid(LOOPBACK_INDEX, &mut luid) } != 0 {
        return None;
    }
    let mut row = InterfaceRow([0; 1352]);
    row.0[..8].copy_from_slice(&luid.to_le_bytes());
    // SAFETY: the buffer has the size and alignment of the structure
    // Windows fills, and names the interface by its LUID.
    if unsafe { GetIfEntry2(&mut row) } != 0 {
        return None;
    }
    Some((row_text(&row, ROW_ALIAS), row_text(&row, ROW_DESCRIPTION)))
}

/// Declares the library's functions. Each is looked up by the name at its
/// place in `PCAP_FUNCTIONS`, so nothing outside that list can be loaded.
macro_rules! api {
    ($($index:literal $name:ident: fn($($argument:ty),*) -> $result:ty;)*) => {
        struct Api {
            $($name: unsafe extern "C" fn($($argument),*) -> $result,)*
        }

        impl Api {
            unsafe fn load(library: *mut c_void) -> Result<Self, String> {
                Ok(Self {
                    $($name: {
                        let listed = PCAP_FUNCTIONS[$index];
                        if listed != concat!("pcap_", stringify!($name)) {
                            return Err(format!("the function table is out of order at {listed}"));
                        }
                        let symbol = CString::new(listed).map_err(|error| error.to_string())?;
                        let address = GetProcAddress(library, symbol.as_ptr());
                        if address.is_null() {
                            return Err(format!("wpcap.dll has no function {listed}"));
                        }
                        std::mem::transmute::<
                            *mut c_void,
                            unsafe extern "C" fn($($argument),*) -> $result,
                        >(address)
                    },)*
                })
            }
        }
    };
}

api! {
    0 create: fn(*const c_char, *mut c_char) -> *mut Pcap;
    1 set_snaplen: fn(*mut Pcap, c_int) -> c_int;
    2 set_promisc: fn(*mut Pcap, c_int) -> c_int;
    3 set_timeout: fn(*mut Pcap, c_int) -> c_int;
    4 activate: fn(*mut Pcap) -> c_int;
    5 setmintocopy: fn(*mut Pcap, c_int) -> c_int;
    6 setbuff: fn(*mut Pcap, c_int) -> c_int;
    7 datalink: fn(*mut Pcap) -> c_int;
    8 compile: fn(*mut Pcap, *mut Program, *const c_char, c_int, c_uint) -> c_int;
    9 setfilter: fn(*mut Pcap, *mut Program) -> c_int;
    10 freecode: fn(*mut Program) -> ();
    11 next_ex: fn(*mut Pcap, *mut *mut PacketHeader, *mut *const u8) -> c_int;
    12 stats: fn(*mut Pcap, *mut RawStats) -> c_int;
    13 findalldevs: fn(*mut *mut Device, *mut c_char) -> c_int;
    14 freealldevs: fn(*mut Device) -> ();
    15 close: fn(*mut Pcap) -> ();
    16 geterr: fn(*mut Pcap) -> *const c_char;
    17 statustostr: fn(c_int) -> *const c_char;
    18 lib_version: fn() -> *const c_char;
}

/// The loaded library. Kept for the life of the process once it loads; a
/// failed load is tried again at the next start.
static API: Mutex<Option<&'static Api>> = Mutex::new(None);

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn library_path() -> Result<String, String> {
    let mut buffer = [0u16; 260];
    // SAFETY: the buffer is as long as the size passed.
    let length = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if length == 0 || length >= buffer.len() {
        return Err("Windows did not give its system directory".to_string());
    }
    Ok(format!(
        "{}\\Npcap\\wpcap.dll",
        String::from_utf16_lossy(&buffer[..length])
    ))
}

fn api() -> Result<&'static Api, StartError> {
    let mut loaded = match API.lock() {
        Ok(loaded) => loaded,
        Err(poisoned) => poisoned.into_inner(),
    };
    if let Some(api) = *loaded {
        return Ok(api);
    }
    let missing = |detail: String| {
        StartError::new(
            Kind::NoDriver,
            format!(
                "live capture needs Npcap, and it could not be loaded ({detail}). \
                 Install Npcap from https://npcap.com; the toolkit installs nothing itself"
            ),
        )
    };
    let path = library_path().map_err(missing)?;
    let name = wide(&path);
    // SAFETY: a null-terminated full path. With these flags Windows looks
    // for what the library imports in its own folder and the system folder
    // only: never the current directory, the program's folder or PATH.
    let library = unsafe {
        LoadLibraryExW(
            name.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if library.is_null() {
        // SAFETY: reads the calling thread's last error code.
        let code = unsafe { GetLastError() };
        return Err(missing(format!("{path}: Windows error {code}")));
    }
    // SAFETY: each function is declared with the signature libpcap documents.
    let api = unsafe { Api::load(library) }.map_err(missing)?;
    let api: &'static Api = Box::leak(Box::new(api));
    *loaded = Some(api);
    Ok(api)
}

/// Text the library returned; empty for a null pointer.
unsafe fn text(pointer: *const c_char) -> String {
    if pointer.is_null() {
        return String::new();
    }
    CStr::from_ptr(pointer).to_string_lossy().trim().to_string()
}

fn buffer_text(buffer: &[c_char; ERROR_BUFFER]) -> String {
    let bytes: Vec<u8> = buffer
        .iter()
        .take_while(|&&byte| byte != 0)
        .map(|&byte| byte as u8)
        .collect();
    String::from_utf8_lossy(&bytes).trim().to_string()
}

struct Listed {
    name: String,
    description: String,
    ipv4: Vec<String>,
}

fn devices(api: &Api) -> Result<Vec<Listed>, StartError> {
    let mut first: *mut Device = std::ptr::null_mut();
    let mut error = [0 as c_char; ERROR_BUFFER];
    // SAFETY: both pointers are valid for the call; the list is freed below.
    if unsafe { (api.findalldevs)(&mut first, error.as_mut_ptr()) } < 0 {
        return Err(StartError::new(
            Kind::Other,
            format!("Npcap could not list the adapters: {}", buffer_text(&error)),
        ));
    }
    let mut listed = Vec::new();
    let mut device = first;
    // SAFETY: the library's own list, read before it is freed.
    unsafe {
        while !device.is_null() {
            let mut ipv4 = Vec::new();
            let mut address = (*device).addresses;
            while !address.is_null() {
                let socket = (*address).address;
                if !socket.is_null() && (*socket).family == AF_INET {
                    let [a, b, c, d] = (*socket).ipv4;
                    if [a, b, c, d] != [0, 0, 0, 0] {
                        ipv4.push(format!("{a}.{b}.{c}.{d}"));
                    }
                }
                address = (*address).next;
            }
            listed.push(Listed {
                name: text((*device).name),
                description: text((*device).description),
                ipv4,
            });
            device = (*device).next;
        }
        (api.freealldevs)(first);
    }
    Ok(listed)
}

fn device_of_luid(luid: u64) -> Option<String> {
    let mut guid = Guid {
        data1: 0,
        data2: 0,
        data3: 0,
        data4: [0; 8],
    };
    // SAFETY: both pointers are valid for the call.
    if unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid) } != 0 {
        return None;
    }
    let d = guid.data4;
    Some(format!(
        "\\Device\\NPF_{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        guid.data1, guid.data2, guid.data3, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]
    ))
}

const LOOPBACK_DEVICE: &str = "\\Device\\NPF_Loopback";

fn find<'a>(listed: &'a [Listed], device: &str) -> Option<&'a Listed> {
    listed
        .iter()
        .find(|entry| entry.name.eq_ignore_ascii_case(device))
}

pub struct Npcap;

impl Driver for Npcap {
    /// The forms scapy accepts, in its order: the Windows connection name,
    /// the adapter description, the device name. Only adapters Npcap lists.
    fn resolve(&self, name: &str) -> Result<String, StartError> {
        let listed = devices(api()?)?;
        let alias = wide(name);
        let mut luid = 0u64;
        // SAFETY: a null-terminated name and a valid place for the result.
        if unsafe { ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid) } == 0 {
            // Scapy lets a Windows interface with "Loopback" in its name
            // stand for Npcap's loopback device.
            let device = if name.contains("Loopback") {
                Some(LOOPBACK_DEVICE.to_string())
            } else {
                device_of_luid(luid)
            };
            if let Some(entry) = device.and_then(|device| find(&listed, &device)) {
                return Ok(entry.name.clone());
            }
        }
        if let Some(entry) = listed.iter().find(|entry| entry.description == name) {
            return Ok(entry.name.clone());
        }
        // The loopback device carries Npcap's own description; scapy also
        // knows it by the description Windows gives its loopback interface.
        if let Some((alias, description)) = windows_loopback() {
            if alias.contains("Loopback") && description == name {
                if let Some(entry) = find(&listed, LOOPBACK_DEVICE) {
                    return Ok(entry.name.clone());
                }
            }
        }
        if let Some(entry) = listed.iter().find(|entry| entry.name == name) {
            return Ok(entry.name.clone());
        }
        Err(StartError::new(
            Kind::NoAdapter,
            format!("Interface '{name}' not found !"),
        ))
    }

    /// The IPv4 addresses Npcap lists for the adapter now.
    fn addresses(&self, device: &str) -> Result<Vec<String>, StartError> {
        let listed = devices(api()?)?;
        match find(&listed, device) {
            Some(entry) => Ok(entry.ipv4.clone()),
            None => Err(StartError::new(
                Kind::NoAdapter,
                format!("Npcap no longer lists {device}"),
            )),
        }
    }

    /// Asks Windows which interface it would use for 8.8.8.8. This reads
    /// the routing table; nothing is sent.
    fn default_route(&self) -> Result<(String, Option<String>), StartError> {
        let listed = devices(api()?)?;
        let destination = SocketAddress {
            family: AF_INET,
            port: 0,
            ipv4: [8, 8, 8, 8],
            zero: [0; 8],
        };
        let mut index = 0u32;
        // SAFETY: both pointers are valid for the call.
        let status = unsafe { GetBestInterfaceEx(&destination, &mut index) };
        if status != 0 {
            return Err(StartError::new(
                Kind::NoAdapter,
                format!("Windows has no route to the internet to choose an adapter by (error {status}); pass interface="),
            ));
        }
        let mut luid = 0u64;
        // SAFETY: a valid place for the result.
        let device = if unsafe { ConvertInterfaceIndexToLuid(index, &mut luid) } == 0 {
            device_of_luid(luid)
        } else {
            None
        };
        let Some(device) = device else {
            return Err(StartError::new(
                Kind::NoAdapter,
                format!("Windows did not name the adapter of interface {index}; pass interface="),
            ));
        };
        match find(&listed, &device) {
            Some(entry) => Ok((entry.name.clone(), entry.ipv4.first().cloned())),
            None => Err(StartError::new(
                Kind::NoAdapter,
                format!(
                    "the default route uses {device}, which Npcap does not list; pass interface="
                ),
            )),
        }
    }

    fn open(&self, device: &str, config: &OpenConfig) -> Result<Box<dyn Handle>, StartError> {
        let api = api()?;
        let other = |message: String| StartError::new(Kind::Other, message);
        let name = CString::new(device).map_err(|error| other(error.to_string()))?;
        let mut error = [0 as c_char; ERROR_BUFFER];
        // SAFETY: a null-terminated name and an error buffer of the size
        // the library expects.
        let pcap = unsafe { (api.create)(name.as_ptr(), error.as_mut_ptr()) };
        if pcap.is_null() {
            return Err(other(format!("{device}: {}", buffer_text(&error))));
        }
        // From here the handle closes the adapter on every way out.
        let mut handle = NpcapHandle {
            api,
            pcap,
            link_type: 0,
            buffer: Ok(None),
        };
        // SAFETY: `pcap` is open and used by this thread only.
        unsafe {
            if (api.set_snaplen)(pcap, config.snapshot_length) != 0 {
                return Err(other(format!(
                    "{device}: could not set the snapshot length"
                )));
            }
            if (api.set_promisc)(pcap, c_int::from(config.promiscuous)) != 0 {
                return Err(other(format!("{device}: could not set promiscuous mode")));
            }
            if (api.set_timeout)(pcap, config.read_timeout_ms) != 0 {
                return Err(other(format!("{device}: could not set the read timeout")));
            }
            let status = (api.activate)(pcap);
            if status < 0 {
                let reason = text((api.statustostr)(status));
                let detail = text((api.geterr)(pcap));
                let kind = match status {
                    STATUS_NO_SUCH_DEVICE => Kind::NoAdapter,
                    STATUS_PERMISSION_DENIED => Kind::Permission,
                    _ => Kind::Other,
                };
                let message = if detail.is_empty() {
                    format!("{device}: {reason}")
                } else {
                    format!("{device}: {reason} ({detail})")
                };
                return Err(StartError::new(kind, message));
            }
            // As scapy: a read returns as soon as one packet is there.
            (api.setmintocopy)(pcap, 0);
            if let Some(filter) = &config.filter {
                let expression =
                    CString::new(filter.as_str()).map_err(|error| other(error.to_string()))?;
                let mut program = Program {
                    length: 0,
                    instructions: std::ptr::null_mut(),
                };
                if (api.compile)(pcap, &mut program, expression.as_ptr(), 1, NETMASK_UNKNOWN) < 0 {
                    return Err(other(format!(
                        "Cannot set filter: {}",
                        text((api.geterr)(pcap))
                    )));
                }
                let set = (api.setfilter)(pcap, &mut program);
                let detail = if set < 0 {
                    text((api.geterr)(pcap))
                } else {
                    String::new()
                };
                (api.freecode)(&mut program);
                if set < 0 {
                    return Err(other(format!("Cannot set filter: {detail}")));
                }
            }
            if let Some(bytes) = config.buffer_bytes {
                handle.buffer = if (api.setbuff)(pcap, bytes) == 0 {
                    Ok(Some(bytes))
                } else {
                    Err(format!(
                        "Npcap rejected the requested {bytes}-byte capture buffer"
                    ))
                };
            }
            handle.link_type = (api.datalink)(pcap) as u32;
        }
        Ok(Box::new(handle))
    }

    fn version(&self) -> Result<String, StartError> {
        let api = api()?;
        // SAFETY: returns a static string.
        Ok(unsafe { text((api.lib_version)()) })
    }
}

struct NpcapHandle {
    api: &'static Api,
    pcap: *mut Pcap,
    link_type: u32,
    buffer: Result<Option<i32>, String>,
}

impl Handle for NpcapHandle {
    fn link_type(&self) -> u32 {
        self.link_type
    }

    fn buffer(&self) -> Result<Option<i32>, String> {
        self.buffer.clone()
    }

    fn read(&mut self) -> Read<'_> {
        let mut header: *mut PacketHeader = std::ptr::null_mut();
        let mut data: *const u8 = std::ptr::null();
        // SAFETY: `pcap` is open and read by this thread only; the packet
        // stays valid until the next read, which needs `&mut self`.
        unsafe {
            match (self.api.next_ex)(self.pcap, &mut header, &mut data) {
                1 if !header.is_null() && !data.is_null() => Read::Packet {
                    seconds: i64::from((*header).seconds),
                    micros: i64::from((*header).micros),
                    data: std::slice::from_raw_parts(data, (*header).captured as usize),
                },
                0 => Read::Timeout,
                result => {
                    // Any other result is the driver's error; a lost
                    // adapter arrives here. It is never "no packet".
                    let detail = text((self.api.geterr)(self.pcap));
                    Read::Failed(if detail.is_empty() {
                        format!("the capture driver's read returned {result}")
                    } else {
                        detail
                    })
                }
            }
        }
    }

    fn stats(&mut self) -> Option<Stats> {
        let mut raw = RawStats {
            received: 0,
            dropped: 0,
            interface_dropped: 0,
            reserved: [0; 5],
        };
        // SAFETY: `pcap` is open; the structure is at least as long as any
        // the library writes.
        if unsafe { (self.api.stats)(self.pcap, &mut raw) } != 0 {
            return None;
        }
        Some(Stats {
            received: raw.received,
            dropped: raw.dropped,
            interface_dropped: raw.interface_dropped,
        })
    }
}

impl Drop for NpcapHandle {
    fn drop(&mut self) {
        // SAFETY: open, and closed once, here, on the thread that read it.
        unsafe { (self.api.close)(self.pcap) };
    }
}
