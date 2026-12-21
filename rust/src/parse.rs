//! Link, IPv4 and TCP header parsing for one captured packet.
//!
//! Mirrors what `make_packet_handler` in `_capture_backend.py` accepts,
//! ignores and rejects. Every packet ends in exactly one outcome.

use crate::counters::C;

pub const LINKTYPE_NULL: u32 = 0;
pub const LINKTYPE_ETHERNET: u32 = 1;
pub const LINKTYPE_RAW: u32 = 101;

const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_VLAN: u16 = 0x8100;
const ETHERTYPE_QINQ: u16 = 0x88A8;
const MAX_VLAN_TAGS: usize = 2;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Skip {
    LinkType,
    NotIpv4,
    NotTcp,
    NoTcpHeader,
    OtherPort,
}

impl Skip {
    pub fn name(self) -> &'static str {
        match self {
            Skip::LinkType => "link_type",
            Skip::NotIpv4 => "not_ipv4",
            Skip::NotTcp => "not_tcp",
            Skip::NoTcpHeader => "no_tcp_header",
            Skip::OtherPort => "other_port",
        }
    }

    pub fn counter(self) -> C {
        match self {
            Skip::LinkType => C::skip_link_type,
            Skip::NotIpv4 => C::skip_not_ipv4,
            Skip::NotTcp => C::skip_not_tcp,
            Skip::NoTcpHeader => C::skip_no_tcp_header,
            Skip::OtherPort => C::skip_other_port,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reject {
    Fragmented,
    BadHeader,
    Truncated,
}

impl Reject {
    pub fn name(self) -> &'static str {
        match self {
            Reject::Fragmented => "fragmented",
            Reject::BadHeader => "bad_header",
            Reject::Truncated => "truncated",
        }
    }

    pub fn counter(self) -> C {
        match self {
            Reject::Fragmented => C::reject_fragmented,
            Reject::BadHeader => C::reject_bad_header,
            Reject::Truncated => C::reject_truncated,
        }
    }
}

#[derive(Debug)]
pub struct Segment<'a> {
    pub source_ip: u32,
    pub source_port: u16,
    pub destination_ip: u32,
    pub destination_port: u16,
    pub sequence: u32,
    pub payload: &'a [u8],
    pub syn: bool,
    pub rst: bool,
    pub fin: bool,
}

#[derive(Debug)]
pub enum Parsed<'a> {
    Skip(Skip),
    Reject { reason: Reject, source_port: u16 },
    Segment(Segment<'a>),
}

/// One bit per TCP port.
pub struct PortSet {
    bits: Box<[u64; 1024]>,
}

impl PortSet {
    pub fn new(ports: &[u16]) -> Self {
        let mut bits = Box::new([0u64; 1024]);
        for &port in ports {
            bits[(port >> 6) as usize] |= 1u64 << (port & 63);
        }
        Self { bits }
    }

    #[inline]
    pub fn contains(&self, port: u16) -> bool {
        self.bits[(port >> 6) as usize] & (1u64 << (port & 63)) != 0
    }
}

#[inline]
fn be16(data: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([data[at], data[at + 1]])
}

#[inline]
fn be32(data: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]])
}

/// Offset of the IPv4 header, or the reason there is none.
fn ipv4_offset(link_type: u32, data: &[u8]) -> Result<usize, Skip> {
    match link_type {
        LINKTYPE_ETHERNET => {
            if data.len() < 14 {
                return Err(Skip::NotIpv4);
            }
            let mut ethertype = be16(data, 12);
            let mut offset = 14;
            let mut tags = 0;
            while (ethertype == ETHERTYPE_VLAN || ethertype == ETHERTYPE_QINQ)
                && tags < MAX_VLAN_TAGS
            {
                if data.len() < offset + 4 {
                    return Err(Skip::NotIpv4);
                }
                ethertype = be16(data, offset + 2);
                offset += 4;
                tags += 1;
            }
            if ethertype == ETHERTYPE_IPV4 {
                Ok(offset)
            } else {
                Err(Skip::NotIpv4)
            }
        }
        LINKTYPE_NULL => {
            if data.len() < 4 {
                return Err(Skip::NotIpv4);
            }
            // The family is written in the capturing host's byte order.
            let family = be32(data, 0);
            if family == 2 || family == 2u32.swap_bytes() {
                Ok(4)
            } else {
                Err(Skip::NotIpv4)
            }
        }
        LINKTYPE_RAW => {
            if data.first().map(|byte| byte >> 4) == Some(4) {
                Ok(0)
            } else {
                Err(Skip::NotIpv4)
            }
        }
        _ => Err(Skip::LinkType),
    }
}

pub fn parse<'a>(link_type: u32, data: &'a [u8], ports: &PortSet) -> Parsed<'a> {
    let offset = match ipv4_offset(link_type, data) {
        Ok(offset) => offset,
        Err(skip) => return Parsed::Skip(skip),
    };
    let ip = &data[offset..];
    if ip.len() < 20 {
        return Parsed::Skip(Skip::NotIpv4);
    }
    let version = ip[0] >> 4;
    let header_words = (ip[0] & 0x0F) as usize;
    if ip[9] != 6 {
        return Parsed::Skip(Skip::NotTcp);
    }
    let flags_and_fragment = be16(ip, 6);
    if flags_and_fragment & 0x1FFF != 0 {
        // A later fragment carries no TCP header, so it has no port.
        return Parsed::Skip(Skip::NoTcpHeader);
    }
    let ip_header = header_words * 4;
    // A header length under five words is impossible; there is no place to
    // look for a TCP header, so the packet has no port. (The Python handler's
    // outcome for such a packet depends on how scapy dissects the garbage.)
    if header_words < 5 || ip_header > ip.len() {
        return Parsed::Skip(Skip::NoTcpHeader);
    }
    let total_length = be16(ip, 2) as usize;
    let rest = &ip[ip_header..];
    // Bytes the IP header declares as its payload; link padding lies beyond.
    let tcp = if total_length < ip_header {
        rest
    } else {
        &rest[..rest.len().min(total_length - ip_header)]
    };
    if tcp.len() < 20 {
        return Parsed::Skip(Skip::NoTcpHeader);
    }
    let source_port = be16(tcp, 0);
    if !ports.contains(source_port) {
        return Parsed::Skip(Skip::OtherPort);
    }

    // From here the packet belongs to a selected flow: problems are rejections.
    let reject = |reason| Parsed::Reject {
        reason,
        source_port,
    };
    if version != 4 {
        return reject(Reject::BadHeader);
    }
    if flags_and_fragment & 0x2000 != 0 {
        return reject(Reject::Fragmented);
    }
    let tcp_words = (tcp[12] >> 4) as usize;
    if tcp_words < 5 {
        return reject(Reject::BadHeader);
    }
    if ip.len() < total_length {
        return reject(Reject::Truncated);
    }
    let headers = ip_header + tcp_words * 4;
    if total_length < headers {
        return reject(Reject::BadHeader);
    }
    let declared = total_length - headers;
    let tcp_header = tcp_words * 4;
    if tcp.len() < tcp_header + declared {
        return reject(Reject::Truncated);
    }
    let flags = tcp[13];
    Parsed::Segment(Segment {
        source_ip: be32(ip, 12),
        source_port,
        destination_ip: be32(ip, 16),
        destination_port: be16(tcp, 2),
        sequence: be32(tcp, 4),
        payload: &tcp[tcp_header..tcp_header + declared],
        syn: flags & 0x02 != 0,
        rst: flags & 0x04 != 0,
        fin: flags & 0x01 != 0,
    })
}

/// The TCP source port and IPv4 destination of a packet that has both
/// headers: what a capture filter on port and host looks at.
pub fn tcp_endpoints(link_type: u32, data: &[u8]) -> Option<(u16, u32)> {
    let ip = &data[ipv4_offset(link_type, data).ok()?..];
    if ip.len() < 20 || ip[9] != 6 || be16(ip, 6) & 0x1FFF != 0 {
        return None;
    }
    let header = ((ip[0] & 0x0F) as usize) * 4;
    if header < 20 || ip.len() < header + 4 {
        return None;
    }
    Some((be16(ip, header), be32(ip, 16)))
}
