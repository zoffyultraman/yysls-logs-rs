//! Dynamic `libloading` live packet capture engine over `wpcap.dll` (zero Npcap SDK dependency).

use crate::l2_l4::{ParsedL4Packet, parse_link_layer_packet};
use crate::probe::{load_wpcap_library, locate_wpcap_dll};
use anyhow::{Context, Result, bail};
use std::ffi::{CStr, CString, c_char, c_int, c_long, c_uchar, c_uint, c_void};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;

const PCAP_ERRBUF_SIZE: usize = 512;
const PCAP_NETMASK_UNKNOWN: u32 = 0xffff_ffff;
const DEFAULT_CAPTURE_BUFFER_BYTES: c_int = 16 * 1024 * 1024;
const DEFAULT_SNAPLEN: c_int = 65_535;
const DEFAULT_TIMEOUT_MS: c_int = 20;

#[repr(C)]
struct BpfProgram {
    bf_len: c_uint,
    bf_insns: *mut c_void,
}

#[repr(C)]
struct TimeVal {
    tv_sec: c_long,
    tv_usec: c_long,
}

#[repr(C)]
struct PcapPkthdr {
    ts: TimeVal,
    caplen: u32,
    len: u32,
}

type PcapHandle = *mut c_void;

struct PcapApi {
    _lib: libloading::Library,
    pcap_create: unsafe extern "C" fn(*const c_char, *mut c_char) -> PcapHandle,
    pcap_set_snaplen: unsafe extern "C" fn(PcapHandle, c_int) -> c_int,
    pcap_set_promisc: unsafe extern "C" fn(PcapHandle, c_int) -> c_int,
    pcap_set_buffer_size: unsafe extern "C" fn(PcapHandle, c_int) -> c_int,
    pcap_set_timeout: unsafe extern "C" fn(PcapHandle, c_int) -> c_int,
    pcap_set_immediate_mode: Option<unsafe extern "C" fn(PcapHandle, c_int) -> c_int>,
    pcap_activate: unsafe extern "C" fn(PcapHandle) -> c_int,
    pcap_datalink: unsafe extern "C" fn(PcapHandle) -> c_int,
    pcap_compile:
        unsafe extern "C" fn(PcapHandle, *mut BpfProgram, *const c_char, c_int, u32) -> c_int,
    pcap_setfilter: unsafe extern "C" fn(PcapHandle, *mut BpfProgram) -> c_int,
    pcap_freecode: unsafe extern "C" fn(*mut BpfProgram),
    pcap_next_ex:
        unsafe extern "C" fn(PcapHandle, *mut *mut PcapPkthdr, *mut *const c_uchar) -> c_int,
    pcap_breakloop: unsafe extern "C" fn(PcapHandle),
    pcap_close: unsafe extern "C" fn(PcapHandle),
    pcap_geterr: unsafe extern "C" fn(PcapHandle) -> *const c_char,
}

unsafe impl Send for PcapApi {}
unsafe impl Sync for PcapApi {}

impl PcapApi {
    fn load() -> Result<Self> {
        let dll = locate_wpcap_dll().context("未找到 Npcap (wpcap.dll)")?;
        unsafe {
            let lib = load_wpcap_library(&dll)
                .with_context(|| format!("failed to load {}", dll.display()))?;
            let pcap_create = *lib.get(b"pcap_create\0")?;
            let pcap_set_snaplen = *lib.get(b"pcap_set_snaplen\0")?;
            let pcap_set_promisc = *lib.get(b"pcap_set_promisc\0")?;
            let pcap_set_buffer_size = *lib.get(b"pcap_set_buffer_size\0")?;
            let pcap_set_timeout = *lib.get(b"pcap_set_timeout\0")?;
            let pcap_set_immediate_mode = lib.get(b"pcap_set_immediate_mode\0").ok().map(|s| *s);
            let pcap_activate = *lib.get(b"pcap_activate\0")?;
            let pcap_datalink = *lib.get(b"pcap_datalink\0")?;
            let pcap_compile = *lib.get(b"pcap_compile\0")?;
            let pcap_setfilter = *lib.get(b"pcap_setfilter\0")?;
            let pcap_freecode = *lib.get(b"pcap_freecode\0")?;
            let pcap_next_ex = *lib.get(b"pcap_next_ex\0")?;
            let pcap_breakloop = *lib.get(b"pcap_breakloop\0")?;
            let pcap_close = *lib.get(b"pcap_close\0")?;
            let pcap_geterr = *lib.get(b"pcap_geterr\0")?;
            Ok(Self {
                _lib: lib,
                pcap_create,
                pcap_set_snaplen,
                pcap_set_promisc,
                pcap_set_buffer_size,
                pcap_set_timeout,
                pcap_set_immediate_mode,
                pcap_activate,
                pcap_datalink,
                pcap_compile,
                pcap_setfilter,
                pcap_freecode,
                pcap_next_ex,
                pcap_breakloop,
                pcap_close,
                pcap_geterr,
            })
        }
    }

    unsafe fn last_err(&self, handle: PcapHandle) -> String {
        let ptr = unsafe { (self.pcap_geterr)(handle) };
        if ptr.is_null() {
            "unknown pcap error".to_string()
        } else {
            unsafe { CStr::from_ptr(ptr).to_string_lossy().into_owned() }
        }
    }
}

#[derive(Debug, Clone)]
pub enum CaptureEvent {
    Packet(ParsedL4Packet),
    Error(String),
    Closed,
}

/// Active single-interface Npcap capture worker handle.
pub struct LiveCaptureHandle {
    stop_flag: Arc<AtomicBool>,
    rx: async_channel::Receiver<CaptureEvent>,
    datalink: i32,
    join: Option<JoinHandle<()>>,
}

impl LiveCaptureHandle {
    /// Open one `\Device\NPF_...` interface with non-promiscuous mode, 16 MiB ring buffer,
    /// and a kernel-level BPF filter, streaming decoded L4 packets into an in-memory channel.
    pub fn open(device: &str, bpf_filter: &str) -> Result<Self> {
        if !device.starts_with("\\Device\\NPF_") {
            bail!("Exactly one Npcap interface (\\Device\\NPF_...) is required");
        }
        let api = Arc::new(PcapApi::load()?);
        let c_dev = CString::new(device)?;
        let c_filter = CString::new(bpf_filter)?;

        let (handle_addr, datalink) = unsafe {
            let mut errbuf = [0 as c_char; PCAP_ERRBUF_SIZE];
            let handle = (api.pcap_create)(c_dev.as_ptr(), errbuf.as_mut_ptr());
            if handle.is_null() {
                let msg = CStr::from_ptr(errbuf.as_ptr()).to_string_lossy();
                bail!("pcap_create failed for {device}: {msg}");
            }

            let _ = (api.pcap_set_snaplen)(handle, DEFAULT_SNAPLEN);
            let _ = (api.pcap_set_promisc)(handle, 0);
            let _ = (api.pcap_set_buffer_size)(handle, DEFAULT_CAPTURE_BUFFER_BYTES);
            let _ = (api.pcap_set_timeout)(handle, DEFAULT_TIMEOUT_MS);
            if let Some(imm) = api.pcap_set_immediate_mode {
                let _ = imm(handle, 1);
            }

            let rc = (api.pcap_activate)(handle);
            if rc < 0 {
                let msg = api.last_err(handle);
                (api.pcap_close)(handle);
                bail!("pcap_activate failed ({rc}) for {device}: {msg}");
            }

            let mut prog = BpfProgram {
                bf_len: 0,
                bf_insns: std::ptr::null_mut(),
            };
            if (api.pcap_compile)(handle, &mut prog, c_filter.as_ptr(), 1, PCAP_NETMASK_UNKNOWN) != 0 {
                let msg = api.last_err(handle);
                (api.pcap_close)(handle);
                bail!("pcap_compile failed for filter `{bpf_filter}`: {msg}");
            }
            if (api.pcap_setfilter)(handle, &mut prog) != 0 {
                let msg = api.last_err(handle);
                (api.pcap_freecode)(&mut prog);
                (api.pcap_close)(handle);
                bail!("pcap_setfilter failed: {msg}");
            }
            (api.pcap_freecode)(&mut prog);

            let dlt = (api.pcap_datalink)(handle);
            (handle as usize, dlt)
        };

        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop_flag);
        let (tx, rx) = async_channel::bounded::<CaptureEvent>(8192);
        let api_for_thread = Arc::clone(&api);

        let join = match std::thread::Builder::new()
            .name("yysls-npcap-rx".to_string())
            .spawn(move || {
                let handle = handle_addr as PcapHandle;
                let mut frame_no: u64 = 0;

                while !stop_clone.load(Ordering::Relaxed) {
                    let mut hdr: *mut PcapPkthdr = std::ptr::null_mut();
                    let mut data: *const c_uchar = std::ptr::null();
                    let rc = unsafe { (api_for_thread.pcap_next_ex)(handle, &mut hdr, &mut data) };
                    if rc == 1 && !hdr.is_null() && !data.is_null() {
                        frame_no += 1;
                        let (ts_ms, slice) = unsafe {
                            let h = &*hdr;
                            let ms = (h.ts.tv_sec as i64) * 1000 + (h.ts.tv_usec as i64) / 1000;
                            let bytes = std::slice::from_raw_parts(data, h.caplen as usize);
                            (ms, bytes)
                        };
                        if let Some(pkt) = parse_link_layer_packet(datalink, slice, ts_ms, frame_no) {
                            if tx.send_blocking(CaptureEvent::Packet(pkt)).is_err() {
                                break;
                            }
                        }
                    } else if rc == 0 {
                        // Read timeout expired; loop and re-check stop flag
                        continue;
                    } else if rc == -2 {
                        break;
                    } else {
                        let msg = unsafe { api_for_thread.last_err(handle) };
                        let _ = tx.send_blocking(CaptureEvent::Error(msg));
                        break;
                    }
                }

                unsafe {
                    (api_for_thread.pcap_breakloop)(handle);
                    (api_for_thread.pcap_close)(handle);
                }
                let _ = tx.send_blocking(CaptureEvent::Closed);
            }) {
            Ok(j) => j,
            Err(e) => {
                unsafe {
                    (api.pcap_close)(handle_addr as PcapHandle);
                }
                return Err(e.into());
            }
        };

        Ok(Self {
            stop_flag,
            rx,
            datalink,
            join: Some(join),
        })
    }

    pub fn datalink(&self) -> i32 {
        self.datalink
    }

    pub fn receiver(&self) -> &async_channel::Receiver<CaptureEvent> {
        &self.rx
    }

    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        // Close the bounded channel BEFORE joining so a full channel can never deadlock `send_blocking`.
        self.rx.close();
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for LiveCaptureHandle {
    fn drop(&mut self) {
        self.stop();
    }
}
