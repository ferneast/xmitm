// xmitm: sans-IO TLS interception for HTTPS debugging proxies.
//
// The caller owns every socket. It feeds the bytes it read from either side of a
// connection into an XmitmConn and writes out what the connection has pending for
// each side. Nothing here spawns a thread or touches the network.
//
// A connection's life:
//   1. xmitm_conn_new, then feed the app's bytes until the state leaves HELLO.
//   2. DECIDE: read xmitm_conn_hello / xmitm_conn_server_name. To intercept, connect
//      the upstream and call xmitm_conn_intercept; otherwise call
//      xmitm_conn_passthrough, take what is pending for the upstream (the app's bytes,
//      unchanged) and relay the rest of the connection yourself.
//      PASSTHROUGH can also be reached straight from HELLO, for bytes that are not a
//      TLS ClientHello.
//   3. HANDSHAKE, then ESTABLISHED: feed both sides, take output for both sides,
//      report each side's end of stream, and close a side's write half once
//      xmitm_conn_should_close says so.
//
// One XmitmConn must not be used from two threads at once; an XmitmEngine may be.
// Every function catches panics: a panic fails its connection with
// XMITM_ERROR_INTERNAL and the process carries on.
#pragma once
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct XmitmEngine XmitmEngine;
typedef struct XmitmConn XmitmConn;

// Sides: where bytes came from (feed, eof) or where they go (pending, take, should_close).
#define XMITM_SIDE_APP 0      // the proxied app (the engine is its TLS server)
#define XMITM_SIDE_UPSTREAM 1 // the real server (the engine is its TLS client)

#define XMITM_STATE_HELLO 0       // reading the app's ClientHello
#define XMITM_STATE_DECIDE 1      // ClientHello read: intercept or pass through
#define XMITM_STATE_HANDSHAKE 2   // handshaking, the upstream first
#define XMITM_STATE_ESTABLISHED 3 // both handshakes done
#define XMITM_STATE_PASSTHROUGH 4 // take what is pending for the upstream, then relay raw bytes
#define XMITM_STATE_FAILED 5      // see xmitm_conn_error; close both sides once output is taken

#define XMITM_ERROR_NONE 0
#define XMITM_ERROR_APP_TLS 1
#define XMITM_ERROR_UPSTREAM_TLS 2
#define XMITM_ERROR_UPSTREAM_CERTIFICATE 3 // the server's certificate did not verify
#define XMITM_ERROR_UPSTREAM_CLOSED 4      // the server closed during its handshake
#define XMITM_ERROR_APP_CLOSED 5           // the app closed before its handshake finished
#define XMITM_ERROR_USAGE 6                // a call out of order
#define XMITM_ERROR_INTERNAL 7             // a panic inside the engine

// Evidence that the app refused the engine's certificate (certificate pinning).
#define XMITM_PINNING_NONE 0
#define XMITM_PINNING_ALERT 1               // bad_certificate, unknown_ca or certificate_unknown
#define XMITM_PINNING_CLOSED_IN_HANDSHAKE 2 // closed after receiving the certificate
#define XMITM_PINNING_CLOSED_WITHOUT_DATA 3 // finished the handshake, closed without sending;
                                            // also what an unused preconnection looks like

// What xmitm_conn_intercept copies out as events.
#define XMITM_CAPTURE_NONE 0
#define XMITM_CAPTURE_HEADS 1
#define XMITM_CAPTURE_HEADS_AND_BODIES 2

#define XMITM_EVENT_REQUEST_HEAD 1  // data: request line and headers, through the blank line
#define XMITM_EVENT_REQUEST_BODY 2  // data: body bytes, transfer coding removed, content coding kept
#define XMITM_EVENT_REQUEST_END 3
#define XMITM_EVENT_RESPONSE_HEAD 4 // data: status line and headers; status is set
#define XMITM_EVENT_RESPONSE_BODY 5
#define XMITM_EVENT_RESPONSE_END 6
#define XMITM_EVENT_UPGRADED 7      // the connection switched protocols; nothing after is framed

// ALPN codes in XmitmConnStats.
#define XMITM_ALPN_NONE 0
#define XMITM_ALPN_HTTP11 1
#define XMITM_ALPN_H2 2

typedef struct {
    uint8_t has_server_name;
    uint8_t offers_alpn;
    uint8_t offers_http11;
    uint8_t offers_h2;
    uint8_t offers_post_quantum; // X25519MLKEM768 among its groups
    uint8_t interceptable;       // a server name and a protocol the engine relays
} XmitmHello;

typedef struct {
    uint64_t requests;       // HTTP/1.1 request heads seen
    uint64_t responses;      // final response heads seen
    uint64_t plaintext_up;   // decrypted bytes, app to server
    uint64_t plaintext_down; // decrypted bytes, server to app
    int32_t last_status;     // 0 until a response
    uint16_t app_group;      // TLS NamedGroup negotiated with the app, 0 until known
    uint16_t upstream_group; // e.g. 0x11EC X25519MLKEM768, 0x001D X25519
    uint16_t app_version;    // 0x0304 TLS 1.3, 0x0303 TLS 1.2
    uint16_t upstream_version;
    uint8_t app_alpn;        // XMITM_ALPN_*
    uint8_t upstream_alpn;
    uint8_t state;           // XMITM_STATE_*
    uint8_t pinning;         // XMITM_PINNING_*
    uint8_t http_unparsed;   // framing stopped; bytes are still relayed
    uint8_t upgraded;        // a protocol switch (101, or a successful CONNECT)
} XmitmConnStats;

typedef struct {
    uint8_t kind;      // XMITM_EVENT_*
    uint64_t sequence; // the request's position on the connection, from 0
    int32_t status;    // for response events
    const uint8_t *data;
    size_t len;
} XmitmEvent;

// Generates a P-256 CA whose subject is common_name alone (1 to 64 bytes). Writes its
// private key (PKCS#8 DER) and certificate (DER), and their lengths. Returns 0, -2 if a
// buffer is too small (the lengths are still written), or -1.
int32_t xmitm_ca_generate(const char *common_name, uint8_t *key_out, size_t key_cap, size_t *key_len,
                          uint8_t *cert_out, size_t cert_cap, size_t *cert_len);

// ca_key: the CA's private key (PKCS#8 DER, P-256); ca_common_name: its subject's
// common name, which leaves name as their issuer. Upstream certificates are verified
// with the operating system's trust store. Returns NULL on failure.
XmitmEngine *xmitm_engine_new(const uint8_t *ca_key, size_t len, const char *ca_common_name,
                              size_t cert_cache_capacity);
// Connections keep what they need, so the engine may be freed while they are open.
void xmitm_engine_free(XmitmEngine *engine);
// Leaf certificates signed so far (cache misses).
uint64_t xmitm_engine_certs_minted(const XmitmEngine *engine);

XmitmConn *xmitm_conn_new(const XmitmEngine *engine);
void xmitm_conn_free(XmitmConn *conn);
// Returns 0, or -1 when the connection failed (see xmitm_conn_error).
int32_t xmitm_conn_feed(XmitmConn *conn, uint8_t from_side, const uint8_t *data, size_t len);
// Report a side's end of stream, or a read error on it. Returns 0, or -1 when that
// failed the connection.
int32_t xmitm_conn_eof(XmitmConn *conn, uint8_t from_side);
uint8_t xmitm_conn_state(XmitmConn *conn);

// From DECIDE on. Returns 0, or -1 before the ClientHello is in.
int32_t xmitm_conn_hello(XmitmConn *conn, XmitmHello *out);
// Writes the server name NUL-terminated (truncated to cap - 1) and returns its full
// length; 0 if there is none.
size_t xmitm_conn_server_name(XmitmConn *conn, char *buf, size_t cap);
// Starts the upstream handshake (connect the upstream first: its ClientHello is pending
// on return). Refused with -1, the connection left as it was, outside DECIDE or when
// the ClientHello is not interceptable.
int32_t xmitm_conn_intercept(XmitmConn *conn, uint8_t capture);
// Hands the app's bytes back as pending for the upstream. -1 outside DECIDE.
int32_t xmitm_conn_passthrough(XmitmConn *conn);

size_t xmitm_conn_pending(XmitmConn *conn, uint8_t to_side);
// Taking everything pending lets the engine encrypt more of what is queued, so loop
// until it returns 0.
size_t xmitm_conn_take(XmitmConn *conn, uint8_t to_side, uint8_t *buf, size_t cap);
// 1 once everything for to_side has been produced and taken: close its write side.
uint8_t xmitm_conn_should_close(XmitmConn *conn, uint8_t to_side);
// Returns XMITM_ERROR_* and writes the message NUL-terminated.
uint8_t xmitm_conn_error(XmitmConn *conn, char *buf, size_t cap);
void xmitm_conn_stats(XmitmConn *conn, XmitmConnStats *out);
// Returns 1 and fills out when an event is waiting. out->data stays valid until the
// next call to this function on conn, or until conn is freed.
uint8_t xmitm_conn_next_event(XmitmConn *conn, XmitmEvent *out);

// The engine's heap: bytes held now and the high-water mark since the last reset.
void xmitm_heap_stats(uint64_t *current, uint64_t *peak);
void xmitm_heap_reset_peak(void);

#ifdef __cplusplus
}
#endif
