//! The C interface (include/xmitm.h).
//!
//! Every exported function catches panics, so none unwinds into the host.

use std::ffi::{c_char, c_void, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::{Mutex, Once, Weak};

use crate::engine;
use crate::proxy::flow::{Chunk, HostBuffer, ReadResult};
use crate::proxy::host::{Close, Datagram, Host, Level, WriteBuffer};
use crate::proxy::rewrite::{self, Fault};
use crate::proxy::{Authority, Destination, Options, Proxy, Shared, UdpDestination};

fn guard<T>(fallback: T, body: impl FnOnce() -> T) -> T {
    catch_unwind(AssertUnwindSafe(body)).unwrap_or(fallback)
}

unsafe fn slice<'a>(data: *const u8, len: usize) -> &'a [u8] {
    if data.is_null() || len == 0 {
        &[]
    } else {
        std::slice::from_raw_parts(data, len)
    }
}

unsafe fn string(text: *const c_char) -> Option<String> {
    if text.is_null() {
        return None;
    }
    CStr::from_ptr(text).to_str().ok().map(str::to_string)
}

/// Copies `text` into `buf` NUL-terminated, truncating at a character boundary.
fn copy_string(text: &str, buf: &mut [c_char]) {
    if buf.is_empty() {
        return;
    }
    let mut n = text.len().min(buf.len() - 1);
    while !text.is_char_boundary(n) {
        n -= 1;
    }
    for (slot, byte) in buf.iter_mut().zip(text.as_bytes()[..n].iter()) {
        *slot = *byte as c_char;
    }
    buf[n] = 0;
}

// MARK: - Certificate authority

/// # Safety
/// `common_name` is NUL-terminated; each output buffer has its capacity writable and
/// each length pointer is writable.
#[no_mangle]
pub unsafe extern "C" fn xmitm_ca_generate(
    common_name: *const c_char,
    key_out: *mut u8,
    key_cap: usize,
    key_len: *mut usize,
    cert_out: *mut u8,
    cert_cap: usize,
    cert_len: *mut usize,
) -> i32 {
    guard(-1, || {
        if key_out.is_null() || cert_out.is_null() || key_len.is_null() || cert_len.is_null() {
            return -1;
        }
        let Some(name) = string(common_name) else { return -1 };
        let Ok(ca) = engine::generate_ca(&name) else { return -1 };
        *key_len = ca.key_pkcs8.len();
        *cert_len = ca.cert_der.len();
        if ca.key_pkcs8.len() > key_cap || ca.cert_der.len() > cert_cap {
            return -2;
        }
        std::ptr::copy_nonoverlapping(ca.key_pkcs8.as_ptr(), key_out, ca.key_pkcs8.len());
        std::ptr::copy_nonoverlapping(ca.cert_der.as_ptr(), cert_out, ca.cert_der.len());
        0
    })
}

// MARK: - Rules

/// # Safety
/// `rule` is NULL or points to `length` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn xmitm_rewrite_rule_check(rule: *const u8, length: usize) -> i32 {
    guard(Fault::Form as i32, || match rewrite::check(slice(rule, length)) {
        Ok(()) => 0,
        Err(fault) => fault as i32,
    })
}

// MARK: - Host

#[repr(C)]
#[derive(Clone, Copy)]
pub struct XmitmHost {
    pub context: *mut c_void,
    pub read: Option<unsafe extern "C" fn(context: *mut c_void, flow: u64)>,
    pub write:
        Option<unsafe extern "C" fn(context: *mut c_void, flow: u64, bytes: *const u8, length: usize, buffer: *mut c_void)>,
    pub close: Option<unsafe extern "C" fn(context: *mut c_void, flow: u64, how: u8)>,
    pub log: Option<unsafe extern "C" fn(context: *mut c_void, level: u8, message: *const c_char, length: usize)>,
    pub read_datagrams: Option<unsafe extern "C" fn(context: *mut c_void, flow: u64)>,
    pub write_datagrams:
        Option<unsafe extern "C" fn(context: *mut c_void, flow: u64, datagrams: *const XmitmDatagram, count: usize)>,
}

#[repr(C)]
pub struct XmitmDatagram {
    pub bytes: *const u8,
    pub length: usize,
    /// NUL-terminated: an address, or a host name.
    pub host: *const c_char,
    pub port: u16,
}

/// The host's callbacks. The header requires that they may be called from any thread,
/// which is what makes sharing the context pointer sound.
struct CHost(XmitmHost);

unsafe impl Send for CHost {}
unsafe impl Sync for CHost {}

impl Host for CHost {
    fn read(&self, flow: u64) {
        if let Some(read) = self.0.read {
            unsafe { read(self.0.context, flow) };
        }
    }

    fn write(&self, flow: u64, buffer: WriteBuffer) {
        let Some(write) = self.0.write else { return };
        let boxed = Box::new(buffer);
        let bytes = boxed.bytes().as_ptr();
        let length = boxed.bytes().len();
        let raw = Box::into_raw(boxed) as *mut c_void;
        unsafe { write(self.0.context, flow, bytes, length, raw) };
    }

    fn read_datagrams(&self, flow: u64) {
        if let Some(read) = self.0.read_datagrams {
            unsafe { read(self.0.context, flow) };
        }
    }

    fn write_datagrams(&self, flow: u64, datagrams: &[Datagram]) {
        let Some(write) = self.0.write_datagrams else { return };
        let hosts: Vec<CString> =
            datagrams.iter().map(|d| CString::new(d.host.replace('\0', "")).unwrap_or_default()).collect();
        let array: Vec<XmitmDatagram> = datagrams
            .iter()
            .zip(&hosts)
            .map(|(d, host)| XmitmDatagram { bytes: d.data.as_ptr(), length: d.data.len(), host: host.as_ptr(), port: d.port })
            .collect();
        unsafe { write(self.0.context, flow, array.as_ptr(), array.len()) };
    }

    fn close(&self, flow: u64, how: Close) {
        if let Some(close) = self.0.close {
            unsafe { close(self.0.context, flow, how as u8) };
        }
    }

    fn log(&self, level: Level, message: &str) {
        if let Some(log) = self.0.log {
            unsafe { log(self.0.context, level as u8, message.as_ptr() as *const c_char, message.len()) };
        }
    }
}

/// Where a panic is reported: the proxy started last.
static PANIC_LOG: Mutex<Option<Weak<Shared>>> = Mutex::new(None);
static PANIC_HOOK: Once = Once::new();

fn install_panic_hook(proxy: &Proxy) {
    *PANIC_LOG.lock().unwrap_or_else(|e| e.into_inner()) = Some(proxy.shared_weak());
    PANIC_HOOK.call_once(|| {
        std::panic::set_hook(Box::new(|info| {
            let shared = PANIC_LOG.try_lock().ok().and_then(|s| s.as_ref().and_then(Weak::upgrade));
            if let Some(shared) = shared {
                shared.log(Level::Error, &format!("panic: {info}"));
            }
        }));
    });
}

// MARK: - Proxy

/// # Safety
/// `host` points to a filled-in XmitmHost; `config` points to `config_length` readable
/// bytes; `data_directory` and `ca_common_name` are NUL-terminated or NULL; `ca_key`
/// points to `ca_key_length` readable bytes or is NULL.
#[no_mangle]
pub unsafe extern "C" fn xmitm_proxy_start(
    host: *const XmitmHost,
    config: *const u8,
    config_length: usize,
    data_directory: *const c_char,
    ca_key: *const u8,
    ca_key_length: usize,
    ca_common_name: *const c_char,
) -> *mut Proxy {
    guard(std::ptr::null_mut(), || {
        let Some(host) = host.as_ref() else { return std::ptr::null_mut() };
        let Some(directory) = string(data_directory) else { return std::ptr::null_mut() };
        let authority = match (slice(ca_key, ca_key_length), string(ca_common_name)) {
            (key, Some(common_name)) if !key.is_empty() => Some(Authority { key: key.to_vec(), common_name }),
            _ => None,
        };
        let started = Proxy::start(
            Box::new(CHost(*host)),
            slice(config, config_length),
            PathBuf::from(directory),
            authority,
            Options::default(),
        );
        match started {
            Ok(proxy) => {
                install_panic_hook(&proxy);
                Box::into_raw(Box::new(proxy))
            }
            Err(_) => std::ptr::null_mut(),
        }
    })
}

/// # Safety
/// `proxy` came from xmitm_proxy_start and was not freed.
#[no_mangle]
pub unsafe extern "C" fn xmitm_proxy_reload(proxy: *mut Proxy) {
    guard((), || {
        if let Some(proxy) = proxy.as_ref() {
            proxy.reload();
        }
    })
}

/// # Safety
/// `proxy` came from xmitm_proxy_start and was not freed.
#[no_mangle]
pub unsafe extern "C" fn xmitm_proxy_set_decrypt(proxy: *mut Proxy, on: u8) {
    guard((), || {
        if let Some(proxy) = proxy.as_ref() {
            proxy.set_decrypt(on != 0);
        }
    })
}

#[repr(C)]
#[derive(Default)]
pub struct XmitmSnapshot {
    pub footprint: u64,
    pub kernel_peak: u64,
    pub internal_bytes: u64,
    pub network: u64,
    pub available: u64,
    pub limit: u64,
    pub flows_active: u64,
    pub flows_total: u64,
    pub upstream_failures: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub largest_app_read: u64,
    pub headroom_pauses: u64,
    pub budget_limit: u64,
    pub budget_in_use: u64,
    pub budget_peak: u64,
    pub budget_overdraft_peak: u64,
    pub budget_waiting: u64,
    pub budget_waits: u64,
    pub decrypts_active: u64,
    pub decrypted: u64,
    pub passed_through: u64,
    pub decrypt_failures: u64,
    pub bypassed_hosts: u64,
    pub engine_heap: u64,
    pub engine_heap_peak: u64,
    pub certificates: u64,
    pub max_decrypts: u64,
    pub slot_waits: u64,
    pub evictions: u64,
    pub passed_busy: u64,
    pub passed_low_memory: u64,
    pub passed_unsupported: u64,
    pub passed_pinned: u64,
    pub passed_session_over: u64,
    pub capture_sessions: u64,
    pub passed_excluded: u64,
    pub passed_untrusted: u64,
    pub passed_client_certificate: u64,
    pub plain_http: u64,
    pub not_http: u64,
    pub server_first: u64,
    pub bypass_table: u64,
    pub udp_flows_active: u64,
    pub udp_flows_total: u64,
    pub quic_closed: u64,
    pub datagrams_up: u64,
    pub datagrams_down: u64,
    pub datagrams_dropped: u64,
    pub dns_queries: u64,
    pub dns_failures: u64,
    pub evictions_cut: u64,
    pub has_memory: u8,
    pub has_available: u8,
    pub decrypting: u8,
    pub capturing: u8,
    pub failed: u8,
}

/// # Safety
/// `proxy` came from xmitm_proxy_start and was not freed; `out` is writable.
#[no_mangle]
pub unsafe extern "C" fn xmitm_proxy_snapshot(proxy: *mut Proxy, out: *mut XmitmSnapshot) {
    guard((), || {
        let (Some(proxy), Some(out)) = (proxy.as_ref(), out.as_mut()) else { return };
        let s = proxy.snapshot();
        let m = s.memory.unwrap_or_default();
        *out = XmitmSnapshot {
            footprint: m.footprint,
            kernel_peak: m.kernel_peak,
            internal_bytes: m.internal,
            network: m.network,
            available: s.available.unwrap_or(0) as u64,
            limit: s.limit as u64,
            flows_active: s.stats.active_flows,
            flows_total: s.stats.total_flows,
            upstream_failures: s.stats.upstream_failures,
            bytes_up: s.stats.bytes_up,
            bytes_down: s.stats.bytes_down,
            largest_app_read: s.stats.largest_app_read,
            headroom_pauses: s.stats.headroom_pauses,
            budget_limit: s.budget.limit as u64,
            budget_in_use: s.budget.in_use as u64,
            budget_peak: s.budget.peak as u64,
            budget_overdraft_peak: s.budget.overdraft_peak as u64,
            budget_waiting: s.budget.waiting as u64,
            budget_waits: s.budget.waits,
            decrypts_active: s.stats.active_decrypts,
            decrypted: s.stats.decrypted,
            passed_through: s.stats.passed_through,
            decrypt_failures: s.stats.decrypt_failures,
            bypassed_hosts: s.stats.bypassed_hosts,
            engine_heap: s.heap.0 as u64,
            engine_heap_peak: s.heap.1 as u64,
            certificates: s.certificates,
            max_decrypts: s.max_decrypts as u64,
            slot_waits: s.stats.slot_waits,
            evictions: s.stats.evictions,
            passed_busy: s.stats.passed_busy,
            passed_low_memory: s.stats.passed_low_memory,
            passed_unsupported: s.stats.passed_unsupported,
            passed_pinned: s.stats.passed_pinned,
            passed_session_over: s.stats.passed_session_over,
            capture_sessions: s.stats.capture_sessions,
            passed_excluded: s.stats.passed_excluded,
            passed_untrusted: s.stats.passed_untrusted,
            passed_client_certificate: s.stats.passed_client_certificate,
            plain_http: s.stats.plain_http,
            not_http: s.stats.not_http,
            server_first: s.stats.server_first,
            bypass_table: s.bypass_table as u64,
            udp_flows_active: s.stats.udp_active,
            udp_flows_total: s.stats.udp_total,
            quic_closed: s.stats.quic_closed,
            datagrams_up: s.stats.datagrams_up,
            datagrams_down: s.stats.datagrams_down,
            datagrams_dropped: s.stats.datagrams_dropped,
            dns_queries: s.stats.dns_queries,
            dns_failures: s.stats.dns_failures,
            evictions_cut: s.stats.evictions_cut,
            has_memory: u8::from(s.memory.is_some()),
            has_available: u8::from(s.available.is_some()),
            decrypting: u8::from(s.decrypting),
            capturing: u8::from(s.capturing),
            failed: u8::from(s.failed),
        };
    })
}

/// # Safety
/// `proxy` came from xmitm_proxy_start and was not freed.
#[no_mangle]
pub unsafe extern "C" fn xmitm_proxy_reset_peaks(proxy: *mut Proxy) {
    guard((), || {
        if let Some(proxy) = proxy.as_ref() {
            proxy.reset_peaks();
        }
    })
}

#[repr(C)]
pub struct XmitmConnectionInfo {
    pub flow: u64,
    pub up: u64,
    pub down: u64,
    pub age_milliseconds: u64,
    pub port: u16,
    pub kind: u8,
    pub host: [c_char; 96],
}

/// # Safety
/// `proxy` came from xmitm_proxy_start and was not freed; `out` has room for `capacity`
/// entries, or is NULL.
#[no_mangle]
pub unsafe extern "C" fn xmitm_proxy_connections(
    proxy: *mut Proxy,
    out: *mut XmitmConnectionInfo,
    capacity: usize,
) -> usize {
    guard(0, || {
        let Some(proxy) = proxy.as_ref() else { return 0 };
        let list = proxy.connections();
        if !out.is_null() {
            for (i, c) in list.iter().take(capacity).enumerate() {
                let mut info = XmitmConnectionInfo {
                    flow: c.flow,
                    up: c.up,
                    down: c.down,
                    age_milliseconds: c.age.as_millis() as u64,
                    port: c.port,
                    kind: c.kind as u8,
                    host: [0; 96],
                };
                copy_string(&c.host, &mut info.host);
                out.add(i).write(info);
            }
        }
        list.len()
    })
}

/// # Safety
/// `proxy` came from xmitm_proxy_start and was not freed.
#[no_mangle]
pub unsafe extern "C" fn xmitm_proxy_stop(proxy: *mut Proxy) {
    guard((), || {
        if let Some(proxy) = proxy.as_ref() {
            proxy.stop();
        }
    })
}

/// # Safety
/// `proxy` came from xmitm_proxy_start and is not used again.
#[no_mangle]
pub unsafe extern "C" fn xmitm_proxy_free(proxy: *mut Proxy) {
    guard((), || {
        if !proxy.is_null() {
            drop(Box::from_raw(proxy));
        }
    })
}

// MARK: - Flows

/// # Safety
/// `proxy` came from xmitm_proxy_start and was not freed, or is NULL; `app` is
/// NUL-terminated or NULL.
#[no_mangle]
pub unsafe extern "C" fn xmitm_proxy_wants_flow(proxy: *mut Proxy, app: *const c_char, udp: u8, port: u16) -> u8 {
    guard(0, || {
        let Some(proxy) = proxy.as_ref() else { return 0 };
        u8::from(proxy.wants(&string(app).unwrap_or_default(), udp != 0, port))
    })
}

/// # Safety
/// `proxy` came from xmitm_proxy_start and was not freed; `host`, `address` and `app`
/// are NUL-terminated or NULL.
#[no_mangle]
pub unsafe extern "C" fn xmitm_flow_new(
    proxy: *mut Proxy,
    flow: u64,
    host: *const c_char,
    address: *const c_char,
    port: u16,
    app: *const c_char,
) {
    guard((), || {
        let Some(proxy) = proxy.as_ref() else { return };
        proxy.new_flow(Destination {
            id: flow,
            host: string(host).filter(|h| !h.is_empty()),
            address: string(address).unwrap_or_default(),
            port,
            app: string(app).unwrap_or_default(),
        });
    })
}

/// # Safety
/// `proxy` came from xmitm_proxy_start and was not freed, or is NULL; `bytes` points to
/// `length` readable bytes when `status` is 0, valid until `release(owner)` when
/// `release` is given and during the call otherwise.
#[no_mangle]
pub unsafe extern "C" fn xmitm_flow_read_done(
    proxy: *mut Proxy,
    flow: u64,
    bytes: *const u8,
    length: usize,
    status: i32,
    owner: *mut c_void,
    release: Option<unsafe extern "C" fn(owner: *mut c_void)>,
) {
    // Taken over first, so it is released however the call ends.
    let lent = release.map(|release| HostBuffer { bytes, length, owner, release });
    guard((), move || {
        let Some(proxy) = proxy.as_ref() else { return };
        let result = match (status, lent) {
            (0, _) if length == 0 => ReadResult::End,
            (0, Some(buffer)) => ReadResult::Data(Chunk::Host(buffer)),
            (0, None) => ReadResult::Data(Chunk::Owned(slice(bytes, length).to_vec())),
            (1, _) => ReadResult::End,
            (code, _) => ReadResult::Error(code),
        };
        proxy.read_done(flow, result);
    })
}

/// # Safety
/// `proxy` came from xmitm_proxy_start and was not freed.
#[no_mangle]
pub unsafe extern "C" fn xmitm_flow_write_done(proxy: *mut Proxy, flow: u64, status: i32) {
    guard((), || {
        if let Some(proxy) = proxy.as_ref() {
            proxy.write_done(flow, status);
        }
    })
}

/// # Safety
/// `proxy` came from xmitm_proxy_start and was not freed; `host`, `app` and `interface`
/// are NUL-terminated or NULL.
#[no_mangle]
pub unsafe extern "C" fn xmitm_udp_flow_new(
    proxy: *mut Proxy,
    flow: u64,
    host: *const c_char,
    app: *const c_char,
    interface: *const c_char,
) {
    guard((), || {
        let Some(proxy) = proxy.as_ref() else { return };
        proxy.new_udp_flow(UdpDestination {
            id: flow,
            host: string(host).filter(|h| !h.is_empty()),
            app: string(app).unwrap_or_default(),
            interface: string(interface).filter(|i| !i.is_empty()),
        });
    })
}

/// # Safety
/// `proxy` came from xmitm_proxy_start and was not freed, or is NULL; with status 0,
/// `datagrams` points to `count` entries whose bytes and hosts are readable during the
/// call.
#[no_mangle]
pub unsafe extern "C" fn xmitm_udp_read_done(
    proxy: *mut Proxy,
    flow: u64,
    datagrams: *const XmitmDatagram,
    count: usize,
    status: i32,
) {
    guard((), || {
        let Some(proxy) = proxy.as_ref() else { return };
        let result = match status {
            0 if datagrams.is_null() || count == 0 => Ok(None),
            0 => Ok(Some(
                std::slice::from_raw_parts(datagrams, count)
                    .iter()
                    .filter_map(|d| {
                        Some(Datagram { data: slice(d.bytes, d.length).to_vec(), host: string(d.host)?, port: d.port })
                    })
                    .collect(),
            )),
            1 => Ok(None),
            code => Err(code),
        };
        proxy.udp_read_done(flow, result);
    })
}

/// # Safety
/// `proxy` came from xmitm_proxy_start and was not freed.
#[no_mangle]
pub unsafe extern "C" fn xmitm_udp_write_done(proxy: *mut Proxy, flow: u64, status: i32) {
    guard((), || {
        if let Some(proxy) = proxy.as_ref() {
            proxy.write_done(flow, status);
        }
    })
}

/// # Safety
/// `buffer` came from a write callback and is released once.
#[no_mangle]
pub unsafe extern "C" fn xmitm_buffer_release(buffer: *mut c_void) {
    guard((), || {
        if !buffer.is_null() {
            drop(Box::from_raw(buffer as *mut WriteBuffer));
        }
    })
}
