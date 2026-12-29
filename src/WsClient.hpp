// ===========================================================================
//  WsClient.hpp
//  Minimal RFC 6455 WebSocket client on TCP + OpenSSL, one thread per
//  connection, preallocated buffers.
//
//  WHY NOT libcurl
//  ---------------
//  curl_ws_* exists since 7.86 but is "experimental" and distro builds leave
//  it out: Ubuntu 24.04's libcurl 8.5 does not list ws/wss among its
//  protocols. Depending on a hand-built curl for the hot path was worse than
//  writing the ~400 lines of framing that are needed.
//
//  THREADING MODEL
//  ---------------
//  Everything that touches the socket (connect, handshake, read, SSL_write)
//  happens on the connection's IO thread. SendText() must be called ONLY from
//  the Handler callbacks, which run on that thread: no lock on the SSL
//  session, and no way for two threads to write to the same SSL* (OpenSSL
//  does not allow it).
//
//  ALLOCATIONS
//  -----------
//  Connect and handshake allocate (getaddrinfo, SSL_new): once per
//  connection. After the upgrade, receive, deframing, pong and send work
//  only on the buffers created in the constructor.
// ===========================================================================
#ifndef PM_WS_CLIENT_HPP
#define PM_WS_CLIENT_HPP

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

typedef struct ssl_st SSL;
typedef struct ssl_ctx_st SSL_CTX;

namespace polymarket::ws {

std::uint64_t WallMicros() noexcept;     // system_clock in microseconds (vDSO)
std::uint64_t MonoMicros() noexcept;     // steady_clock: durations only
// Line on stderr with a local timestamp in the same format as the rest of
// the log ([HH:MM:SS.uuuuuu]), written with a single fprintf so it does not
// interleave with lines from other threads.
void LogLine(const char* fmt, ...) noexcept __attribute__((format(printf, 1, 2)));

class WsClient;

class WsHandler {
public:
    virtual ~WsHandler() = default;
    // Connection open and upgrade done: login and subscribe go here.
    virtual void OnOpen(WsClient& ws) = 0;
    // Complete text message. The pointer is valid only during the call.
    virtual void OnText(WsClient& ws, const char* data, std::size_t len) = 0;
    // Connection lost (or closed). Derived state is invalidated here.
    virtual void OnClose(WsClient& ws, const char* reason) = 0;
    // Called on every turn of the IO loop (<= poll_ms): deferred work that has
    // to write to the socket, such as resubscriptions.
    virtual void OnTick(WsClient& ws, std::uint64_t now_us) { (void)ws; (void)now_us; }
};

struct WsConfig {
    std::string url;                        // wss://host[:port]/path or ws://
    std::size_t max_message{1u << 20};      // 1 MiB: a 200-level book snapshot fits in ~12 KB
    std::uint32_t poll_ms{50};
    std::uint32_t ping_idle_ms{15000};      // some servers close after 30 s without traffic
    std::uint32_t pong_timeout_ms{10000};
    std::uint32_t connect_timeout_ms{5000};
    std::uint32_t backoff_min_ms{1000};
    std::uint32_t backoff_max_ms{15000};
    bool verify_tls{true};
    std::string name{"ws"};
    // Application keepalive, e.g. a "ping" text frame answered with "pong".
    // Empty = no application ping: some servers send control ping frames that
    // the client answers by itself, and an unsolicited "ping" string would be
    // an invalid message there. With an empty string the connection is
    // considered dead after ping_idle_ms + pong_timeout_ms of silence.
    std::string ping_text{"ping"};

    // Extra headers for the upgrade request. The callback is called on the IO
    // thread BEFORE EVERY handshake (first connection and every reconnect), so
    // time-signed headers (e.g. POLY_TIMESTAMP + POLY_SIGNATURE) are always
    // fresh. Fills *out (already empty) in the order the headers must be sent;
    // false = attempt cancelled (retried with backoff). Empty (default) = no
    // extra headers: the request is unchanged. Values are never written to logs.
    std::function<bool(std::vector<std::pair<std::string, std::string>>* out)> extra_headers;
};

using WsHeaders = std::vector<std::pair<std::string, std::string>>;

// WebSocket upgrade request into *out (overwritten):
//   GET <path> HTTP/1.1, Host (with :port if not the default), Upgrade,
//   Connection, Sec-WebSocket-Key, Sec-WebSocket-Version: 13, User-Agent,
//   then the extra headers in the given order, then the empty line.
// false if a name is not an HTTP token or a value contains CR/LF or NUL
// (no header injection): in that case *out stays empty.
bool BuildHandshakeRequest(std::string_view path, std::string_view host, std::string_view port,
                           bool default_port, std::string_view key, const WsHeaders& headers,
                           std::string* out);

class WsClient {
public:
    WsClient(WsConfig cfg, WsHandler* handler);
    ~WsClient();
    WsClient(const WsClient&) = delete;
    WsClient& operator=(const WsClient&) = delete;

    void Start();
    void Stop();

    // IO thread only (handler callbacks). Masked text frame.
    bool SendText(const char* data, std::size_t len);
    bool SendText(const std::string& s) { return SendText(s.data(), s.size()); }

    bool connected() const noexcept { return connected_.load(std::memory_order_acquire); }
    std::uint64_t connects() const noexcept { return connects_.load(std::memory_order_relaxed); }
    std::uint64_t messages() const noexcept { return messages_.load(std::memory_order_relaxed); }
    std::uint64_t pings_sent() const noexcept { return pings_.load(std::memory_order_relaxed); }
    const std::string& name() const noexcept { return cfg_.name; }
    // Asks to close and reopen (e.g. after a failed login). Thread-safe.
    void RequestReconnect() noexcept { reconnect_req_.store(true, std::memory_order_release); }
    // Wakes the IO thread (eventfd): OnTick runs right away instead of waiting
    // up to poll_ms. Thread-safe, lock-free, no allocation: the doorbell a
    // consumer rings when it needs the IO thread now.
    void Wake() noexcept;

private:
    void Run();
    bool Connect();
    bool Handshake();
    void CloseSocket(const char* reason);
    long RawRead(char* buf, std::size_t cap);           // >0 bytes, 0 nothing, <0 error
    bool RawWriteAll(const char* buf, std::size_t len);
    bool ReadAvailable();
    bool DrainFrames();
    bool SendFrame(std::uint8_t opcode, const char* data, std::size_t len);
    void ThrottleConnect();

    WsConfig cfg_;
    WsHandler* handler_;
    bool tls_{true};
    std::string host_;
    std::string port_;
    std::string path_;

    int fd_{-1};
    int wake_fd_{-1};                   // eventfd of the Wake() doorbell
    SSL_CTX* ctx_{nullptr};
    SSL* ssl_{nullptr};

    // Preallocated buffers: raw receive, fragment reassembly, send. None of
    // them grows after the constructor.
    std::unique_ptr<char[]> rbuf_;
    std::size_t rcap_{0};
    std::size_t rlen_{0};
    std::unique_ptr<char[]> mbuf_;       // fragmented message
    std::size_t mlen_{0};
    bool in_fragment_{false};
    std::unique_ptr<char[]> sbuf_;
    std::size_t scap_{0};

    // Exact cause of the last drop (TLS error, EOF, close frame with code...).
    // Written and read only by the IO thread.
    char fail_[160]{};
    char why_buf_[224]{};
    void SetFail(const char* fmt, ...) noexcept __attribute__((format(printf, 2, 3)));
    std::uint64_t last_rx_us_{0};
    std::uint64_t ping_sent_us_{0};
    std::uint64_t mask_state_{0x9E3779B97F4A7C15ULL};

    std::thread thread_;
    std::atomic<bool> running_{false};
    std::atomic<bool> connected_{false};
    std::atomic<bool> reconnect_req_{false};
    std::atomic<std::uint64_t> connects_{0};
    std::atomic<std::uint64_t> messages_{0};
    std::atomic<std::uint64_t> pings_{0};
};

}  // namespace polymarket::ws

#endif  // PM_WS_CLIENT_HPP
