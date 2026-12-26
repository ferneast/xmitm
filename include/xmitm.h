// xmitm: a TLS-intercepting proxy for HTTPS debugging, for a host that owns the app's
// side of each connection (an App Proxy's flows, say) and nothing else.
//
// The host hands over each new flow by id. The proxy runs on threads of its own: it
// decides between forwarding and decrypting, connects upstream, keeps memory within a
// byte budget, terminates TLS on both sides, rewrites what its rules name and writes
// capture files.
// What it needs from the host are three operations on a flow, asked for through
// callbacks: read once, write a buffer, close. The host performs them and reports each
// completion with xmitm_flow_read_done or xmitm_flow_write_done.
//
// UDP flows (xmitm_udp_flow_new) are read and written as datagrams, each with the far
// end it came from or goes to: read_datagrams, reported with xmitm_udp_read_done, and
// write_datagrams, reported with xmitm_udp_write_done. The proxy decides what to do with
// them: it forwards them, or, while it decrypts, closes a flow that starts with a QUIC
// Initial, so that the app falls back to TCP. A flow to one of the configuration's
// dnsServers is answered by the system resolver instead.
//
// Rules:
//   - The host allocates flow ids, puts the flow where its callbacks can find it, and
//     only then calls xmitm_flow_new.
//   - A flow has at most one read and one write in progress.
//   - Callbacks may run on any thread, the proxy's own included. They must only start
//     the operation, never wait for it.
//   - Completions may be reported from any thread, from inside a callback too.
//   - Datagrams passed to write_datagrams, their bytes and hosts, are valid during the
//     call only: the host copies them. Those passed to xmitm_udp_read_done are copied
//     during that call.
//   - A written buffer belongs to the proxy: release it with xmitm_buffer_release once
//     the host no longer needs the bytes (a Data deallocator, say). It stays counted in
//     the proxy's byte budget until then. Releasing does not need the proxy to exist.
//   - After a close with XMITM_CLOSE_NORMAL or XMITM_CLOSE_ERROR the id is not used again.
//   - No callback is made once xmitm_proxy_stop returns.
//
// Every function catches panics. A panic in one connection closes that flow; a failure
// of the proxy's thread sets `failed` in the snapshot.
#pragma once
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct XmitmProxy XmitmProxy;

#define XMITM_CLOSE_WRITE 0  // the server finished sending: close the write side only
#define XMITM_CLOSE_NORMAL 1 // both directions are done
#define XMITM_CLOSE_ERROR 2  // the connection failed

#define XMITM_LOG_DEBUG 1 // the only level whose messages name hosts or addresses
#define XMITM_LOG_INFO 2
#define XMITM_LOG_ERROR 3

#define XMITM_READ_DATA 0 // bytes and length hold the data
#define XMITM_READ_END 1  // the app closed its sending side
// A negative status is a read error.

#define XMITM_KIND_OPENING 0 // connecting, or reading the ClientHello
#define XMITM_KIND_FORWARD 1
#define XMITM_KIND_DECRYPT 2
#define XMITM_KIND_UDP 3

typedef struct {
    const uint8_t *bytes;
    size_t length;
    const char *host; // NUL-terminated: an address, a zone after % when it has one, or a name
    uint16_t port;
} XmitmDatagram;

typedef struct {
    void *context;
    // Read the flow once; report with xmitm_flow_read_done.
    void (*read)(void *context, uint64_t flow);
    // Write `length` bytes at `bytes`; report with xmitm_flow_write_done (0, or a
    // negative error), and release `buffer` once the bytes are no longer needed.
    void (*write)(void *context, uint64_t flow, const uint8_t *bytes, size_t length, void *buffer);
    // how: XMITM_CLOSE_*.
    void (*close)(void *context, uint64_t flow, uint8_t how);
    // level: XMITM_LOG_*. The message is UTF-8, not NUL-terminated.
    void (*log)(void *context, uint8_t level, const char *message, size_t length);
    // Read a UDP flow's next datagrams; report with xmitm_udp_read_done.
    void (*read_datagrams)(void *context, uint64_t flow);
    // Write datagrams to a UDP flow, each as sent by its host and port; copy them during
    // the call, and report with xmitm_udp_write_done.
    void (*write_datagrams)(void *context, uint64_t flow, const XmitmDatagram *datagrams, size_t count);
} XmitmHost;

typedef struct {
    // The process, as jetsam counts it (valid when has_memory).
    uint64_t footprint;
    uint64_t kernel_peak; // the kernel's high-water mark of the footprint
    uint64_t internal_bytes;
    uint64_t network;
    uint64_t available; // headroom before jetsam (valid when has_available)
    uint64_t limit;     // the limit the thresholds were derived from
    uint64_t flows_active;
    uint64_t flows_total;
    uint64_t upstream_failures;
    uint64_t bytes_up;   // app to server
    uint64_t bytes_down; // server to app
    uint64_t largest_app_read;
    uint64_t headroom_pauses;
    uint64_t budget_limit;
    uint64_t budget_in_use;
    uint64_t budget_peak;           // since the last xmitm_proxy_reset_peaks
    uint64_t budget_overdraft_peak; // since the last reset
    uint64_t budget_waiting;
    uint64_t budget_waits;
    uint64_t decrypts_active;
    uint64_t decrypted;
    uint64_t passed_through; // TLS connections read and then passed through
    uint64_t decrypt_failures;
    uint64_t bypassed_hosts; // hosts added to the bypass table
    uint64_t engine_heap;      // bytes the engine allocated and holds
    uint64_t engine_heap_peak; // since the last reset
    uint64_t certificates; // leaf certificates signed
    uint64_t max_decrypts; // connections decrypted at once, at most
    uint64_t slot_waits;   // connections that waited for a decrypt slot
    uint64_t evictions;    // idle decrypted connections closed for a waiting one
    // TLS connections passed through, by reason: every slot stayed taken, memory was low,
    // the app offered no protocol the proxy relays or its ClientHello could not be read, the
    // host is in the bypass table for pinning, writing the capture session failed.
    uint64_t passed_busy;
    uint64_t passed_low_memory;
    uint64_t passed_unsupported;
    uint64_t passed_pinned;
    uint64_t passed_session_over;
    uint64_t capture_sessions; // started, a new one each time the last reached a limit
    // More reasons: the host is on the rules file's bypass list, or in the bypass table
    // for an untrusted server certificate or a required client certificate.
    uint64_t passed_excluded;
    uint64_t passed_untrusted;
    uint64_t passed_client_certificate;
    uint64_t plain_http;   // connections recorded as plain HTTP
    uint64_t not_http;     // forwarded as neither TLS nor HTTP
    uint64_t server_first; // forwarded because the server spoke first
    uint64_t bypass_table; // hosts in the bypass table now
    // UDP flows, open now and in all; flows_active and flows_total count TCP flows only.
    uint64_t udp_flows_active;
    uint64_t udp_flows_total;
    uint64_t quic_closed;       // UDP flows closed for starting with a QUIC Initial
    uint64_t datagrams_up;      // forwarded from the apps
    uint64_t datagrams_down;    // delivered to the apps
    uint64_t datagrams_dropped; // no room in the byte budget, or the far end unreachable
    // Queries to the configuration's dnsServers, answered by the system resolver, and
    // those answered SERVFAIL because it failed or took too long.
    uint64_t dns_queries;
    uint64_t dns_failures;
    // Of the evictions, HTTP/2 connections cut because the app did not end them within
    // half a second of GOAWAY, as an app the system suspended in the background does not.
    uint64_t evictions_cut;
    uint8_t has_memory;
    uint8_t has_available;
    uint8_t decrypting; // decryption is allowed and the CA made an engine
    uint8_t capturing;  // a capture session is open
    uint8_t failed;     // the proxy's thread failed: stop the proxy
} XmitmSnapshot;

typedef struct {
    uint64_t flow;
    uint64_t up;   // bytes from the app, before decryption
    uint64_t down; // bytes from the server, before decryption
    uint64_t age_milliseconds;
    uint16_t port;
    uint8_t kind;  // XMITM_KIND_*
    char host[96]; // what the app connected to: log it at debug level only
} XmitmConnectionInfo;

// Generates a P-384 CA whose subject is common_name alone (1 to 64 bytes). Writes its
// private key (PKCS#8 DER) and certificate (DER), and their lengths. Returns 0, -2 if a
// buffer is too small (the lengths are still written), or -1.
int32_t xmitm_ca_generate(const char *common_name, uint8_t *key_out, size_t key_cap, size_t *key_len,
                          uint8_t *cert_out, size_t cert_cap, size_t *cert_len);

// What xmitm_rewrite_rule_check finds.
#define XMITM_RULE_FORM (-1) // not a JSON object, or a key holds a value of the wrong type
#define XMITM_RULE_VALID 0
#define XMITM_RULE_METHOD 1
#define XMITM_RULE_HOST 2 // missing, or not a host name, `*.` and a name, or `*`
#define XMITM_RULE_PATH 3
#define XMITM_RULE_SERVER 4 // not http:// or https://, a host and perhaps a port
#define XMITM_RULE_HEADER 5
#define XMITM_RULE_FRAMING_HEADER 6 // one that frames the message, which the proxy sets
#define XMITM_RULE_STATUS 7         // not 200 to 599
#define XMITM_RULE_BODY 8           // no file name

// Checks one element of rules.json's `rewriteRules` (see the README), UTF-8 JSON. The proxy
// leaves a rule out when this finds something wrong with it. Whether a body's file exists
// is not looked at.
int32_t xmitm_rewrite_rule_check(const uint8_t *rule, size_t length);

// Starts the proxy. `config` is a JSON object (see the README for its keys). Captures
// go under `data_directory`/Capture. `data_directory`/rules.json is read at start and on
// reload; `data_directory`/bypassed.json holds the bypass table, which the proxy adds to.
// Without a CA (ca_key NULL) every connection is forwarded. Upstream certificates are
// verified with the operating system's trust store. Returns NULL on failure.
XmitmProxy *xmitm_proxy_start(const XmitmHost *host, const uint8_t *config, size_t config_length,
                              const char *data_directory, const uint8_t *ca_key, size_t ca_key_length,
                              const char *ca_common_name);
// Reads rules.json and bypassed.json again. How long captures are kept applies at once,
// rewriting rules to the next request (an HTTP/1.1 connection relayed byte for byte so far
// is closed once idle, for the client to open another), the rest to new connections.
void xmitm_proxy_reload(XmitmProxy *proxy);
// Turns decryption on (1) or off (0) for new connections, in place of the config's
// `decrypt`. Off, connections are forwarded without being read.
void xmitm_proxy_set_decrypt(XmitmProxy *proxy, uint8_t on);
void xmitm_proxy_snapshot(XmitmProxy *proxy, XmitmSnapshot *out);
void xmitm_proxy_reset_peaks(XmitmProxy *proxy);
// Writes up to `capacity` entries, ordered by flow id; returns how many flows are open.
size_t xmitm_proxy_connections(XmitmProxy *proxy, XmitmConnectionInfo *out, size_t capacity);
// Closes every flow, ends the capture session and stops the proxy's thread, waiting a
// few seconds at most. No callback is made once it returns.
void xmitm_proxy_stop(XmitmProxy *proxy);
// Stops the proxy if needed and frees it. Report no completion afterwards.
void xmitm_proxy_free(XmitmProxy *proxy);

// For a host that sees every app's flows and can leave one to the system, as a transparent
// proxy does: 1 when the proxy has a use for a new flow, 0 when the host should not take it
// over. It has one while it decrypts, for the apps `apps` in rules.json names, and for none
// without that key: their TCP flows (udp 0), and their UDP flows (udp 1) to port 443, which
// are closed when they turn out to be QUIC. app: the app's signing identifier. port: the
// flow's remote port. Answers at once, from any thread.
uint8_t xmitm_proxy_wants_flow(XmitmProxy *proxy, const char *app, uint8_t udp, uint16_t port);

// host: the name the app connected to, or NULL when it connected to an address.
// address: the destination address. app: the app's signing identifier, or NULL.
void xmitm_flow_new(XmitmProxy *proxy, uint64_t flow, const char *host, const char *address, uint16_t port,
                    const char *app);
// status: XMITM_READ_*, or negative. With `release`, the proxy keeps the bytes without
// copying them and calls release(owner) exactly once when done with them: from any
// thread, possibly after xmitm_proxy_stop, and also when it does not use them (a closed
// flow, a NULL proxy). Without it, the bytes are copied during the call.
void xmitm_flow_read_done(XmitmProxy *proxy, uint64_t flow, const uint8_t *bytes, size_t length, int32_t status,
                          void *owner, void (*release)(void *owner));
// status: 0, or negative.
void xmitm_flow_write_done(XmitmProxy *proxy, uint64_t flow, int32_t status);

// A UDP flow. host: the name the app gave, or NULL. app: the app's signing identifier, or
// NULL. interface: the network interface the flow is on ("en0"), or NULL; link-local
// destinations, which come without their zone, are reached through it. The destinations
// come with each datagram.
void xmitm_udp_flow_new(XmitmProxy *proxy, uint64_t flow, const char *host, const char *app,
                        const char *interface);
// status: XMITM_READ_DATA with `count` datagrams, XMITM_READ_END (or DATA with none) when
// the app closed its socket, or negative. The datagrams are copied during the call;
// what does not fit in the proxy's byte budget is dropped.
void xmitm_udp_read_done(XmitmProxy *proxy, uint64_t flow, const XmitmDatagram *datagrams, size_t count,
                         int32_t status);
// status: 0, or negative.
void xmitm_udp_write_done(XmitmProxy *proxy, uint64_t flow, int32_t status);
void xmitm_buffer_release(void *buffer);

#ifdef __cplusplus
}
#endif
