//! Zero-dependency L2/L3/L4 packet decoder for Npcap datalink frames:
//! - `DLT_EN10MB` (1): Ethernet + optional 802.1Q / 802.1ad VLAN + PPPoE Session (`0x8864` / PPP `0x0021`)
//! - `DLT_NULL` (0) & `DLT_LOOP` (108): Npcap `\Device\NPF_Loopback` 4-byte `AF_INET` header
//! - `DLT_RAW` (12) & `DLT_RAW_101` (101): Raw IPv4
//! - `DLT_LINUX_SLL` (113): 16-byte Linux cooked header

use std::net::Ipv4Addr;

pub const DLT_NULL: i32 = 0;
pub const DLT_EN10MB: i32 = 1;
pub const DLT_RAW: i32 = 12;
pub const DLT_RAW_101: i32 = 101;
pub const DLT_LOOP: i32 = 108;
pub const DLT_LINUX_SLL: i32 = 113;

const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_VLAN: u16 = 0x8100;
const ETHERTYPE_QINQ: u16 = 0x88A8;
const ETHERTYPE_PPPOE_SESSION: u16 = 0x8864;
const PPP_PROTO_IPV4: u16 = 0x0021;

const IP_PROTO_TCP: u8 = 6;
const IP_PROTO_UDP: u8 = 17;

#[derive(Debug, Clone)]
pub struct CapturedTcpPacket {
    pub frame: u64,
    pub observed_at_ms: i64,
    pub src_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_ip: Ipv4Addr,
    pub dst_port: u16,
    pub seq_raw: u32,
    pub flags: u8,
    pub payload: Vec<u8>,
}

impl CapturedTcpPacket {
    pub fn syn(&self) -> bool {
        (self.flags & 0x02) != 0
    }
    pub fn fin(&self) -> bool {
        (self.flags & 0x01) != 0
    }
    pub fn rst(&self) -> bool {
        (self.flags & 0x04) != 0
    }
}

#[derive(Debug, Clone)]
pub struct CapturedUdpPacket {
    pub frame: u64,
    pub observed_at_ms: i64,
    pub src_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_ip: Ipv4Addr,
    pub dst_port: u16,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone)]
pub enum ParsedL4Packet {
    Tcp(CapturedTcpPacket),
    Udp(CapturedUdpPacket),
}

/// Strip L2 framing according to libpcap datalink type and return the IPv4 slice.
pub fn extract_ipv4_slice(datalink: i32, frame: &[u8]) -> Option<&[u8]> {
    match datalink {
        DLT_NULL => {
            if frame.len() < 4 {
                return None;
            }
            let family = u32::from_ne_bytes(frame[0..4].try_into().ok()?);
            if family == 2 { Some(&frame[4..]) } else { None }
        }
        DLT_LOOP => {
            if frame.len() < 4 {
                return None;
            }
            let family = u32::from_be_bytes(frame[0..4].try_into().ok()?);
            if family == 2 { Some(&frame[4..]) } else { None }
        }
        DLT_RAW | DLT_RAW_101 => {
            if frame.first().is_some_and(|&b| (b >> 4) == 4) {
                Some(frame)
            } else {
                None
            }
        }
        DLT_LINUX_SLL => {
            if frame.len() < 16 {
                return None;
            }
            let ethertype = u16::from_be_bytes([frame[14], frame[15]]);
            unwrap_ethertype(ethertype, &frame[16..])
        }
        DLT_EN10MB => {
            if frame.len() < 14 {
                return None;
            }
            let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
            unwrap_ethertype(ethertype, &frame[14..])
        }
        _ => None,
    }
}

fn unwrap_ethertype(mut ethertype: u16, mut data: &[u8]) -> Option<&[u8]> {
    // Strip up to 2 stacked VLAN tags (802.1Q / 802.1ad)
    for _ in 0..2 {
        if ethertype == ETHERTYPE_VLAN || ethertype == ETHERTYPE_QINQ {
            if data.len() < 4 {
                return None;
            }
            ethertype = u16::from_be_bytes([data[2], data[3]]);
            data = &data[4..];
        } else {
            break;
        }
    }

    match ethertype {
        ETHERTYPE_IPV4 => Some(data),
        ETHERTYPE_PPPOE_SESSION => {
            // PPPoE Session header: 1B ver/type (0x11), 1B code (0x00), 2B session_id, 2B length
            // Followed by 2B PPP protocol (0x0021 for IPv4)
            if data.len() < 8 {
                return None;
            }
            let code = data[1];
            let pppoe_len = u16::from_be_bytes([data[4], data[5]]) as usize;
            let ppp_proto = u16::from_be_bytes([data[6], data[7]]);
            if code != 0x00 || ppp_proto != PPP_PROTO_IPV4 || pppoe_len < 2 {
                return None;
            }
            let ip_len = (pppoe_len - 2).min(data.len() - 8);
            Some(&data[8..8 + ip_len])
        }
        _ => None,
    }
}

/// Parse an L2 Npcap capture buffer into an IPv4 TCP or UDP packet.
pub fn parse_link_layer_packet(
    datalink: i32,
    raw: &[u8],
    observed_at_ms: i64,
    frame: u64,
) -> Option<ParsedL4Packet> {
    let ip = extract_ipv4_slice(datalink, raw)?;
    if ip.len() < 20 {
        return None;
    }
    let version = ip[0] >> 4;
    if version != 4 {
        return None;
    }
    let ihl = ((ip[0] & 0x0f) as usize) * 4;
    if ihl < 20 || ip.len() < ihl {
        return None;
    }
    let total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    if total_len < ihl || total_len > ip.len() {
        return None;
    }
    // Reject fragmented IPv4 packets (MF flag or non-zero fragment offset)
    let frag = u16::from_be_bytes([ip[6], ip[7]]);
    if (frag & 0x3fff) != 0 {
        return None;
    }

    let proto = ip[9];
    let src_ip = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
    let dst_ip = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
    let l4 = &ip[ihl..total_len];

    match proto {
        IP_PROTO_TCP => {
            if l4.len() < 20 {
                return None;
            }
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let seq_raw = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
            let data_off = ((l4[12] >> 4) as usize) * 4;
            if data_off < 20 || data_off > l4.len() {
                return None;
            }
            let flags = l4[13];
            let payload = l4[data_off..].to_vec();
            Some(ParsedL4Packet::Tcp(CapturedTcpPacket {
                frame,
                observed_at_ms,
                src_ip,
                src_port,
                dst_ip,
                dst_port,
                seq_raw,
                flags,
                payload,
            }))
        }
        IP_PROTO_UDP => {
            if l4.len() < 8 {
                return None;
            }
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let udp_len = u16::from_be_bytes([l4[4], l4[5]]) as usize;
            if udp_len < 8 || udp_len > l4.len() {
                return None;
            }
            let payload = l4[8..udp_len].to_vec();
            Some(ParsedL4Packet::Udp(CapturedUdpPacket {
                frame,
                observed_at_ms,
                src_ip,
                src_port,
                dst_ip,
                dst_port,
                payload,
            }))
        }
        _ => None,
    }
}
