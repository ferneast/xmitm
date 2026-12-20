//! The C interface (include/xmitm.h).
//!
//! Every function catches panics: a panic inside a connection fails that connection
//! (error XMITM_ERROR_INTERNAL), and the host process carries on.

use std::ffi::{c_char, CStr};
use std::panic::{catch_unwind, AssertUnwindSafe};

use crate::conn::{Conn, ErrorKind, Side, State};
use crate::engine::{self, Engine, ALPN_H2, ALPN_HTTP11};
use crate::heap;
use crate::http1::Capture;

fn guard<T>(fallback: T, body: impl FnOnce() -> T) -> T {
    catch_unwind(AssertUnwindSafe(body)).unwrap_or(fallback)
}

fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        format!("panic: {s}")
    } else if let Some(s) = payload.downcast_ref::<String>() {
        format!("panic: {s}")
    } else {
        "panic".to_string()
    }
}

/// Runs `body` on the connection; a panic fails the connection.
unsafe fn with_conn<T>(conn: *mut Conn, fallback: T, body: impl FnOnce(&mut Conn) -> T) -> T {
    let Some(conn) = conn.as_mut() else { return fallback };
    match catch_unwind(AssertUnwindSafe(|| body(conn))) {
        Ok(v) => v,
        Err(payload) => {
            let message = panic_message(payload.as_ref());
            let _ = catch_unwind(AssertUnwindSafe(|| conn.fail_internal(message)));
            fallback
        }
    }
}

unsafe fn slice<'a>(data: *const u8, len: usize) -> &'a [u8] {
    if data.is_null() || len == 0 {
        &[]
    } else {
        std::slice::from_raw_parts(data, len)
    }
}

/// Copies `text` into `buf` NUL-terminated, truncating; returns the full length.
unsafe fn copy_string(text: &str, buf: *mut c_char, cap: usize) -> usize {
    if !buf.is_null() && cap > 0 {
        let n = text.len().min(cap - 1);
        std::ptr::copy_nonoverlapping(text.as_ptr(), buf as *mut u8, n);
        *buf.add(n) = 0;
    }
    text.len()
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
        if common_name.is_null() || key_out.is_null() || cert_out.is_null() || key_len.is_null() || cert_len.is_null() {
            return -1;
        }
        let Ok(name) = CStr::from_ptr(common_name).to_str() else { return -1 };
        let Ok(ca) = engine::generate_ca(name) else { return -1 };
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

// MARK: - Engine

/// # Safety
/// `ca_key` points to `len` readable bytes and `ca_common_name` is NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn xmitm_engine_new(
    ca_key: *const u8,
    len: usize,
    ca_common_name: *const c_char,
    cache_capacity: usize,
) -> *mut Engine {
    guard(std::ptr::null_mut(), || {
        if ca_key.is_null() || ca_common_name.is_null() {
            return std::ptr::null_mut();
        }
        let Ok(name) = CStr::from_ptr(ca_common_name).to_str() else { return std::ptr::null_mut() };
        match Engine::new(slice(ca_key, len), name, cache_capacity) {
            Ok(e) => Box::into_raw(Box::new(e)),
            Err(_) => std::ptr::null_mut(),
        }
    })
}

/// # Safety
/// `engine` comes from `xmitm_engine_new` and is not used afterwards.
#[no_mangle]
pub unsafe extern "C" fn xmitm_engine_free(engine: *mut Engine) {
    guard((), || {
        if !engine.is_null() {
            drop(Box::from_raw(engine));
        }
    })
}

/// # Safety
/// `engine` is valid.
#[no_mangle]
pub unsafe extern "C" fn xmitm_engine_certs_minted(engine: *const Engine) -> u64 {
    guard(0, || engine.as_ref().map_or(0, |e| e.certs_minted()))
}

// MARK: - Connection

/// # Safety
/// `engine` is valid.
#[no_mangle]
pub unsafe extern "C" fn xmitm_conn_new(engine: *const Engine) -> *mut Conn {
    guard(std::ptr::null_mut(), || match engine.as_ref() {
        Some(e) => Box::into_raw(Box::new(Conn::new(e))),
        None => std::ptr::null_mut(),
    })
}

/// # Safety
/// `conn` comes from `xmitm_conn_new` and is not used afterwards.
#[no_mangle]
pub unsafe extern "C" fn xmitm_conn_free(conn: *mut Conn) {
    guard((), || {
        if !conn.is_null() {
            drop(Box::from_raw(conn));
        }
    })
}

/// # Safety
/// `conn` is valid and `data` points to `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn xmitm_conn_feed(conn: *mut Conn, from: u8, data: *const u8, len: usize) -> i32 {
    let Some(side) = Side::from_raw(from) else { return -1 };
    let data = slice(data, len);
    with_conn(conn, -1, |c| if c.feed(side, data).is_ok() { 0 } else { -1 })
}

/// # Safety
/// `conn` is valid.
#[no_mangle]
pub unsafe extern "C" fn xmitm_conn_eof(conn: *mut Conn, from: u8) -> i32 {
    let Some(side) = Side::from_raw(from) else { return -1 };
    with_conn(conn, -1, |c| {
        c.eof(side);
        if c.state() == State::Failed { -1 } else { 0 }
    })
}

/// # Safety
/// `conn` is valid.
#[no_mangle]
pub unsafe extern "C" fn xmitm_conn_state(conn: *mut Conn) -> u8 {
    with_conn(conn, State::Failed as u8, |c| c.state() as u8)
}

#[repr(C)]
pub struct XmitmHello {
    pub has_server_name: u8,
    pub offers_alpn: u8,
    pub offers_http11: u8,
    pub offers_h2: u8,
    pub offers_post_quantum: u8,
    pub interceptable: u8,
}

/// # Safety
/// `conn` and `out` are valid.
#[no_mangle]
pub unsafe extern "C" fn xmitm_conn_hello(conn: *mut Conn, out: *mut XmitmHello) -> i32 {
    if out.is_null() {
        return -1;
    }
    with_conn(conn, -1, |c| {
        let Some(h) = c.hello() else { return -1 };
        *out = XmitmHello {
            has_server_name: h.server_name.is_some() as u8,
            offers_alpn: h.offers_alpn() as u8,
            offers_http11: h.offers(ALPN_HTTP11) as u8,
            offers_h2: h.offers(ALPN_H2) as u8,
            offers_post_quantum: h.offers_post_quantum as u8,
            interceptable: h.interceptable() as u8,
        };
        0
    })
}

/// # Safety
/// `conn` is valid and `buf` has `cap` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn xmitm_conn_server_name(conn: *mut Conn, buf: *mut c_char, cap: usize) -> usize {
    with_conn(conn, 0, |c| match c.hello().and_then(|h| h.server_name.as_deref()) {
        Some(name) => copy_string(name, buf, cap),
        None => 0,
    })
}

/// # Safety
/// `conn` is valid.
#[no_mangle]
pub unsafe extern "C" fn xmitm_conn_intercept(conn: *mut Conn, capture: u8) -> i32 {
    with_conn(conn, -1, |c| if c.intercept(Capture::from_raw(capture)).is_ok() { 0 } else { -1 })
}

/// # Safety
/// `conn` is valid.
#[no_mangle]
pub unsafe extern "C" fn xmitm_conn_passthrough(conn: *mut Conn) -> i32 {
    with_conn(conn, -1, |c| if c.passthrough().is_ok() { 0 } else { -1 })
}

/// # Safety
/// `conn` is valid.
#[no_mangle]
pub unsafe extern "C" fn xmitm_conn_pending(conn: *mut Conn, to: u8) -> usize {
    let Some(side) = Side::from_raw(to) else { return 0 };
    with_conn(conn, 0, |c| c.pending(side))
}

/// # Safety
/// `conn` is valid and `buf` has `cap` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn xmitm_conn_take(conn: *mut Conn, to: u8, buf: *mut u8, cap: usize) -> usize {
    let Some(side) = Side::from_raw(to) else { return 0 };
    if buf.is_null() || cap == 0 {
        return 0;
    }
    let out = std::slice::from_raw_parts_mut(buf, cap);
    with_conn(conn, 0, |c| c.take(side, out))
}

/// # Safety
/// `conn` is valid.
#[no_mangle]
pub unsafe extern "C" fn xmitm_conn_should_close(conn: *mut Conn, to: u8) -> u8 {
    let Some(side) = Side::from_raw(to) else { return 1 };
    with_conn(conn, 1, |c| c.should_close(side) as u8)
}

/// # Safety
/// `conn` is valid and `buf` has `cap` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn xmitm_conn_error(conn: *mut Conn, buf: *mut c_char, cap: usize) -> u8 {
    with_conn(conn, ErrorKind::Internal as u8, |c| {
        let (kind, message) = c.error();
        copy_string(message.unwrap_or(""), buf, cap);
        kind as u8
    })
}

#[repr(C)]
pub struct XmitmConnStats {
    pub requests: u64,
    pub responses: u64,
    pub plaintext_up: u64,
    pub plaintext_down: u64,
    pub last_status: i32,
    pub app_group: u16,
    pub upstream_group: u16,
    pub app_version: u16,
    pub upstream_version: u16,
    pub app_alpn: u8,
    pub upstream_alpn: u8,
    pub state: u8,
    pub pinning: u8,
    pub http_unparsed: u8,
    pub upgraded: u8,
}

/// # Safety
/// `conn` and `out` are valid.
#[no_mangle]
pub unsafe extern "C" fn xmitm_conn_stats(conn: *mut Conn, out: *mut XmitmConnStats) {
    if out.is_null() {
        return;
    }
    with_conn(conn, (), |c| {
        let http = c.http();
        *out = XmitmConnStats {
            requests: http.requests,
            responses: http.responses,
            plaintext_up: c.plaintext_up,
            plaintext_down: c.plaintext_down,
            last_status: http.last_status,
            app_group: c.app_negotiated.group,
            upstream_group: c.upstream_negotiated.group,
            app_version: c.app_negotiated.version,
            upstream_version: c.upstream_negotiated.version,
            app_alpn: c.app_negotiated.alpn,
            upstream_alpn: c.upstream_negotiated.alpn,
            state: c.state() as u8,
            pinning: c.pinning as u8,
            http_unparsed: http.is_unparsed() as u8,
            upgraded: http.upgraded as u8,
        };
    })
}

#[repr(C)]
pub struct XmitmEvent {
    pub kind: u8,
    pub sequence: u64,
    pub status: i32,
    pub data: *const u8,
    pub len: usize,
}

/// # Safety
/// `conn` and `out` are valid. `out.data` stays valid until the next call on `conn`
/// that takes an event, or until `conn` is freed.
#[no_mangle]
pub unsafe extern "C" fn xmitm_conn_next_event(conn: *mut Conn, out: *mut XmitmEvent) -> u8 {
    if out.is_null() {
        return 0;
    }
    with_conn(conn, 0, |c| match c.next_event() {
        Some(e) => {
            *out = XmitmEvent {
                kind: e.kind as u8,
                sequence: e.sequence,
                status: e.status,
                data: e.data.as_ptr(),
                len: e.data.len(),
            };
            1
        }
        None => 0,
    })
}

// MARK: - Process

/// # Safety
/// Null pointers are skipped; others are writable.
#[no_mangle]
pub unsafe extern "C" fn xmitm_heap_stats(current: *mut u64, peak: *mut u64) {
    let (now, top) = heap::stats();
    if !current.is_null() {
        *current = now as u64;
    }
    if !peak.is_null() {
        *peak = top as u64;
    }
}

#[no_mangle]
pub extern "C" fn xmitm_heap_reset_peak() {
    heap::reset_peak();
}

#[cfg(test)]
pub(crate) fn guard_for_tests<T>(fallback: T, body: impl FnOnce() -> T) -> T {
    guard(fallback, body)
}

#[cfg(test)]
pub(crate) unsafe fn with_conn_for_tests<T>(conn: *mut Conn, fallback: T, body: impl FnOnce(&mut Conn) -> T) -> T {
    with_conn(conn, fallback, body)
}
