// ===========================================================================
//  WsClient.cpp
// ===========================================================================
#include "WsClient.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstdarg>
#include <cstdio>
#include <ctime>
#include <cstring>
#include <mutex>

namespace polymarket::ws {

std::uint64_t WallMicros() noexcept {
    using namespace std::chrono;
    return static_cast<std::uint64_t>(
        duration_cast<microseconds>(system_clock::now().time_since_epoch()).count());
}

std::uint64_t MonoMicros() noexcept {
    using namespace std::chrono;
    return static_cast<std::uint64_t>(
        duration_cast<microseconds>(steady_clock::now().time_since_epoch()).count());
}

void LogLine(const char* fmt, ...) noexcept {
    char msg[768];
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    const std::uint64_t us = WallMicros();
    const std::time_t sec = static_cast<std::time_t>(us / 1'000'000);
    std::tm tm{};
    localtime_r(&sec, &tm);
    std::fprintf(stderr, "[%02d:%02d:%02d.%06llu] [WS] %s\n", tm.tm_hour, tm.tm_min, tm.tm_sec,
                 static_cast<unsigned long long>(us % 1'000'000), msg);
}

void WsClient::SetFail(const char* fmt, ...) noexcept {
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(fail_, sizeof fail_, fmt, ap);
    va_end(ap);
}

namespace {

constexpr std::size_t kMaxHeader = 14;
constexpr const char* kWsGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

std::string B64(const unsigned char* d, std::size_t n) {
    std::string out(((n + 2) / 3) * 4 + 1, '\0');
    const int w = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(&out[0]), d,
                                  static_cast<int>(n));
    out.resize(static_cast<std::size_t>(w));
    return out;
}

void SleepInterruptible(std::uint32_t ms, const std::atomic<bool>& running) {
    const std::uint64_t end = MonoMicros() + std::uint64_t(ms) * 1000;
    while (running.load(std::memory_order_acquire) && MonoMicros() < end)
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
}

// Some venues allow at most ONE new connection per second per IP. Public
// and private channels often reconnect together (same network drop):
// without this turn-taking the second one would be refused and the
// reconnect would take a whole extra backoff.
std::mutex g_connect_mutex;
std::uint64_t g_last_connect_us = 0;
constexpr std::uint64_t kConnectSpacingUs = 1'100'000;

}  // namespace

WsClient::WsClient(WsConfig cfg, WsHandler* handler)
    : cfg_(std::move(cfg)), handler_(handler) {
    // URL parsing, once.
    std::string u = cfg_.url;
    if (u.rfind("wss://", 0) == 0) { tls_ = true; u = u.substr(6); }
    else if (u.rfind("ws://", 0) == 0) { tls_ = false; u = u.substr(5); }
    const std::size_t slash = u.find('/');
    std::string hostport = (slash == std::string::npos) ? u : u.substr(0, slash);
    path_ = (slash == std::string::npos) ? "/" : u.substr(slash);
    const std::size_t colon = hostport.rfind(':');
    if (colon != std::string::npos) {
        host_ = hostport.substr(0, colon);
        port_ = hostport.substr(colon + 1);
    } else {
        host_ = hostport;
        port_ = tls_ ? "443" : "80";
    }

    rcap_ = cfg_.max_message + kMaxHeader + 4096;
    rbuf_.reset(new char[rcap_]);
    mbuf_.reset(new char[cfg_.max_message]);
    scap_ = 8192 + kMaxHeader;
    sbuf_.reset(new char[scap_]);

    unsigned char seed[8];
    if (RAND_bytes(seed, sizeof(seed)) == 1) std::memcpy(&mask_state_, seed, sizeof(seed));
    if (mask_state_ == 0) mask_state_ = 0x9E3779B97F4A7C15ULL;
    wake_fd_ = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);

    if (tls_) {
        ctx_ = SSL_CTX_new(TLS_client_method());
        if (ctx_ != nullptr) {
            SSL_CTX_set_min_proto_version(ctx_, TLS1_2_VERSION);
            if (cfg_.verify_tls) {
                SSL_CTX_set_default_verify_paths(ctx_);
                SSL_CTX_set_verify(ctx_, SSL_VERIFY_PEER, nullptr);
            }
        }
    }
}

WsClient::~WsClient() {
    Stop();
    if (ctx_ != nullptr) SSL_CTX_free(ctx_);
    if (wake_fd_ >= 0) ::close(wake_fd_);
}

void WsClient::Wake() noexcept {
    if (wake_fd_ < 0) return;
    const std::uint64_t one = 1;
    // EAGAIN = counter already saturated: the thread must be woken anyway.
    [[maybe_unused]] const ssize_t n = ::write(wake_fd_, &one, sizeof(one));
}

void WsClient::Start() {
    bool expected = false;
    if (!running_.compare_exchange_strong(expected, true)) return;
    thread_ = std::thread([this] { Run(); });
}

void WsClient::Stop() {
    running_.store(false, std::memory_order_release);
    if (thread_.joinable()) thread_.join();
}

void WsClient::ThrottleConnect() {
    std::uint64_t wait_us = 0;
    {
        std::lock_guard<std::mutex> lock(g_connect_mutex);
        const std::uint64_t now = MonoMicros();
        const std::uint64_t slot = std::max(now, g_last_connect_us + kConnectSpacingUs);
        if (g_last_connect_us == 0) g_last_connect_us = now;
        else g_last_connect_us = slot;
        wait_us = (g_last_connect_us > now) ? g_last_connect_us - now : 0;
    }
    if (wait_us > 0) SleepInterruptible(static_cast<std::uint32_t>(wait_us / 1000 + 1), running_);
}

bool WsClient::Connect() {
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    if (getaddrinfo(host_.c_str(), port_.c_str(), &hints, &res) != 0 || res == nullptr) {
        LogLine("[%s] DNS failed for %s", cfg_.name.c_str(), host_.c_str());
        return false;
    }
    int fd = -1;
    for (addrinfo* ai = res; ai != nullptr && fd < 0; ai = ai->ai_next) {
        fd = ::socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC, ai->ai_protocol);
        if (fd < 0) continue;
        // non-blocking connect with timeout
        const int fl = fcntl(fd, F_GETFL, 0);
        fcntl(fd, F_SETFL, fl | O_NONBLOCK);
        int rc = ::connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (rc != 0 && errno == EINPROGRESS) {
            pollfd p{fd, POLLOUT, 0};
            rc = (::poll(&p, 1, static_cast<int>(cfg_.connect_timeout_ms)) == 1) ? 0 : -1;
            int err = 0;
            socklen_t el = sizeof(err);
            if (rc == 0 && (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) != 0 || err != 0))
                rc = -1;
        }
        if (rc != 0) { ::close(fd); fd = -1; continue; }
        fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    }
    freeaddrinfo(res);
    if (fd < 0) return false;

    const int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    timeval tv{};
    tv.tv_sec = cfg_.connect_timeout_ms / 1000;
    tv.tv_usec = (cfg_.connect_timeout_ms % 1000) * 1000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    fd_ = fd;

    if (tls_) {
        if (ctx_ == nullptr) { CloseSocket("SSL_CTX missing"); return false; }
        ssl_ = SSL_new(ctx_);
        SSL_set_tlsext_host_name(ssl_, host_.c_str());
        if (cfg_.verify_tls) SSL_set1_host(ssl_, host_.c_str());
        SSL_set_fd(ssl_, fd_);
        if (SSL_connect(ssl_) != 1) {
            char eb[256];
            ERR_error_string_n(ERR_get_error(), eb, sizeof(eb));
            LogLine("[%s] TLS failed: %s", cfg_.name.c_str(), eb);
            CloseSocket("tls");
            return false;
        }
    }
    rlen_ = 0;
    mlen_ = 0;
    in_fragment_ = false;
    if (!Handshake()) { CloseSocket("handshake"); return false; }

    // From here on the socket is non-blocking: the IO loop must never hang on
    // a half-read TLS record.
    const int fl = fcntl(fd_, F_GETFL, 0);
    fcntl(fd_, F_SETFL, fl | O_NONBLOCK);
    return true;
}

namespace {
// Characters allowed in a header name (RFC 9110 token).
bool HeaderNameOk(std::string_view n) noexcept {
    if (n.empty()) return false;
    for (const char ch : n) {
        const auto c = static_cast<unsigned char>(ch);
        const bool alnum = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
        if (!alnum && std::string_view("!#$%&'*+-.^_`|~").find(ch) == std::string_view::npos) return false;
    }
    return true;
}
bool HeaderValueOk(std::string_view v) noexcept {
    for (const char ch : v)
        if (ch == '\r' || ch == '\n' || ch == '\0') return false;
    return true;
}
}  // namespace

bool BuildHandshakeRequest(std::string_view path, std::string_view host, std::string_view port,
                           bool default_port, std::string_view key, const WsHeaders& headers,
                           std::string* out) {
    if (out == nullptr) return false;
    out->clear();
    for (const auto& [name, value] : headers)
        if (!HeaderNameOk(name) || !HeaderValueOk(value)) return false;
    out->reserve(256);
    out->append("GET ").append(path).append(" HTTP/1.1\r\nHost: ").append(host);
    if (!default_port) out->append(":").append(port);
    out->append("\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ").append(key);
    out->append("\r\nSec-WebSocket-Version: 13\r\nUser-Agent: pm-clob-bench/1.0\r\n");
    for (const auto& [name, value] : headers) out->append(name).append(": ").append(value).append("\r\n");
    out->append("\r\n");
    return true;
}

bool WsClient::Handshake() {
    unsigned char raw[16];
    RAND_bytes(raw, sizeof(raw));
    const std::string key = B64(raw, sizeof(raw));
    const bool default_port = (tls_ && port_ == "443") || (!tls_ && port_ == "80");
    // Extra headers regenerated on every attempt (time-based signatures).
    WsHeaders extra;
    if (cfg_.extra_headers && !cfg_.extra_headers(&extra)) {
        LogLine("[%s] handshake headers not available", cfg_.name.c_str());
        return false;
    }
    std::string req;
    if (!BuildHandshakeRequest(path_, host_, port_, default_port, key, extra, &req)) {
        LogLine("[%s] invalid handshake headers", cfg_.name.c_str());
        return false;
    }
    if (!RawWriteAll(req.data(), req.size())) return false;

    // Blocking read (with SO_RCVTIMEO) until the end of the headers.
    std::size_t hdr_end = std::string::npos;
    while (hdr_end == std::string::npos) {
        if (rlen_ >= 16384) return false;
        long n;
        if (tls_) n = SSL_read(ssl_, rbuf_.get() + rlen_, static_cast<int>(16384 - rlen_));
        else n = ::recv(fd_, rbuf_.get() + rlen_, 16384 - rlen_, 0);
        if (n <= 0) return false;
        rlen_ += static_cast<std::size_t>(n);
        const std::string_view sv(rbuf_.get(), rlen_);
        hdr_end = sv.find("\r\n\r\n");
    }
    std::string hdr(rbuf_.get(), hdr_end);
    std::transform(hdr.begin(), hdr.end(), hdr.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (hdr.compare(0, 12, "http/1.1 101") != 0) {
        LogLine("[%s] upgrade rejected: %.*s", cfg_.name.c_str(),
                     static_cast<int>(std::min<std::size_t>(hdr_end, 80)), rbuf_.get());
        return false;
    }
    // Sec-WebSocket-Accept = Base64(SHA1(key + GUID)): without this check any
    // proxy answering 101 would be taken for the real server.
    const std::string src = key + kWsGuid;
    unsigned char sha[20];
    unsigned int shalen = 0;
    EVP_Digest(src.data(), src.size(), sha, &shalen, EVP_sha1(), nullptr);
    const std::string expect = B64(sha, 20);
    const std::size_t pos = hdr.find("sec-websocket-accept:");
    if (pos == std::string::npos) return false;
    std::size_t v = pos + 21;
    // the value is compared on the original: Base64 is case-sensitive
    while (v < hdr_end && rbuf_[v] == ' ') ++v;
    if (hdr_end - v < expect.size() || std::memcmp(rbuf_.get() + v, expect.data(), expect.size()) != 0) {
        LogLine("[%s] invalid Sec-WebSocket-Accept", cfg_.name.c_str());
        return false;
    }
    // Bytes past the headers: they are already frames, they stay in the buffer.
    const std::size_t consumed = hdr_end + 4;
    std::memmove(rbuf_.get(), rbuf_.get() + consumed, rlen_ - consumed);
    rlen_ -= consumed;
    return true;
}

void WsClient::CloseSocket(const char* reason) {
    (void)reason;
    if (ssl_ != nullptr) {
        SSL_set_shutdown(ssl_, SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN);
        SSL_free(ssl_);
        ssl_ = nullptr;
    }
    if (fd_ >= 0) { ::close(fd_); fd_ = -1; }
    rlen_ = 0;
    mlen_ = 0;
    in_fragment_ = false;
}

long WsClient::RawRead(char* buf, std::size_t cap) {
    if (cap == 0) return 0;
    if (tls_) {
        ERR_clear_error();
        const int n = SSL_read(ssl_, buf, static_cast<int>(std::min<std::size_t>(cap, 1u << 30)));
        if (n > 0) return n;
        const int saved_errno = errno;
        const int e = SSL_get_error(ssl_, n);
        if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) return 0;
        if (e == SSL_ERROR_ZERO_RETURN) {
            SetFail("TLS closed by the server (close_notify)");
        } else if (e == SSL_ERROR_SYSCALL) {
            if (saved_errno != 0) SetFail("socket error: %s", std::strerror(saved_errno));
            else SetFail("EOF: server closed TCP without close_notify");
        } else {
            char eb[120];
            ERR_error_string_n(ERR_get_error(), eb, sizeof eb);
            SetFail("TLS error %d: %s", e, eb);
        }
        return -1;
    }
    const ssize_t n = ::recv(fd_, buf, cap, 0);
    if (n > 0) return n;
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return 0;
    if (n == 0) SetFail("EOF: server closed TCP");
    else SetFail("socket error: %s", std::strerror(errno));
    return -1;
}

bool WsClient::RawWriteAll(const char* buf, std::size_t len) {
    const std::uint64_t deadline = MonoMicros() + 2'000'000;
    std::size_t off = 0;
    while (off < len) {
        long n;
        bool want_write = true;
        if (tls_) {
            ERR_clear_error();
            const int r = SSL_write(ssl_, buf + off, static_cast<int>(len - off));
            if (r > 0) n = r;
            else {
                const int e = SSL_get_error(ssl_, r);
                if (e == SSL_ERROR_WANT_WRITE) n = 0;
                else if (e == SSL_ERROR_WANT_READ) { n = 0; want_write = false; }
                else return false;
            }
        } else {
            const ssize_t r = ::send(fd_, buf + off, len - off, MSG_NOSIGNAL);
            if (r > 0) n = r;
            else if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) n = 0;
            else return false;
        }
        off += static_cast<std::size_t>(n);
        if (off < len) {
            if (MonoMicros() > deadline) return false;
            pollfd p{fd_, static_cast<short>(want_write ? POLLOUT : POLLIN), 0};
            ::poll(&p, 1, 10);
        }
    }
    return true;
}

bool WsClient::SendFrame(std::uint8_t opcode, const char* data, std::size_t len) {
    if (fd_ < 0 || len + kMaxHeader > scap_) return false;
    unsigned char* h = reinterpret_cast<unsigned char*>(sbuf_.get());
    std::size_t n = 0;
    h[n++] = static_cast<unsigned char>(0x80 | opcode);
    if (len < 126) {
        h[n++] = static_cast<unsigned char>(0x80 | len);
    } else if (len <= 0xFFFF) {
        h[n++] = 0x80 | 126;
        h[n++] = static_cast<unsigned char>(len >> 8);
        h[n++] = static_cast<unsigned char>(len);
    } else {
        h[n++] = 0x80 | 127;
        for (int i = 7; i >= 0; --i) h[n++] = static_cast<unsigned char>(std::uint64_t(len) >> (8 * i));
    }
    // Mask required for client frames (RFC 6455 5.3).
    mask_state_ ^= mask_state_ << 13; mask_state_ ^= mask_state_ >> 7; mask_state_ ^= mask_state_ << 17;
    unsigned char m[4];
    std::memcpy(m, &mask_state_, 4);
    std::memcpy(h + n, m, 4);
    n += 4;
    for (std::size_t i = 0; i < len; ++i)
        h[n + i] = static_cast<unsigned char>(data[i]) ^ m[i & 3];
    return RawWriteAll(sbuf_.get(), n + len);
}

bool WsClient::SendText(const char* data, std::size_t len) { return SendFrame(0x1, data, len); }

bool WsClient::ReadAvailable() {
    for (;;) {
        if (rlen_ >= rcap_) return false;   // a frame larger than the maximum: protocol violation
        const long n = RawRead(rbuf_.get() + rlen_, rcap_ - rlen_);
        if (n < 0) return false;
        if (n == 0) return true;
        rlen_ += static_cast<std::size_t>(n);
        last_rx_us_ = MonoMicros();
        ping_sent_us_ = 0;   // any traffic counts as a sign of life
        if (!DrainFrames()) return false;
        // keep going while the kernel (or the TLS buffer) has data: RawRead
        // returns 0 as soon as there is nothing else.
    }
}

bool WsClient::DrainFrames() {
    unsigned char* b = reinterpret_cast<unsigned char*>(rbuf_.get());
    std::size_t pos = 0;
    while (rlen_ - pos >= 2) {
        const std::size_t avail = rlen_ - pos;
        const bool fin = (b[pos] & 0x80) != 0;
        const std::uint8_t op = b[pos] & 0x0F;
        const bool masked = (b[pos + 1] & 0x80) != 0;
        std::uint64_t plen = b[pos + 1] & 0x7F;
        std::size_t hl = 2;
        if (plen == 126) {
            if (avail < 4) break;
            plen = (std::uint64_t(b[pos + 2]) << 8) | b[pos + 3];
            hl = 4;
        } else if (plen == 127) {
            if (avail < 10) break;
            plen = 0;
            for (int i = 0; i < 8; ++i) plen = (plen << 8) | b[pos + 2 + i];
            hl = 10;
        }
        if (masked) hl += 4;
        if (plen > cfg_.max_message) {
            LogLine("[%s] frame of %llu bytes over the maximum", cfg_.name.c_str(),
                         static_cast<unsigned long long>(plen));
            return false;
        }
        if (avail < hl + plen) break;   // incomplete frame: wait for the rest
        char* payload = rbuf_.get() + pos + hl;
        if (masked) {
            const unsigned char* m = b + pos + hl - 4;
            for (std::uint64_t i = 0; i < plen; ++i) payload[i] ^= static_cast<char>(m[i & 3]);
        }
        const std::size_t len = static_cast<std::size_t>(plen);
        switch (op) {
            case 0x1:
            case 0x2:
                if (fin && !in_fragment_) {
                    messages_.fetch_add(1, std::memory_order_relaxed);
                    handler_->OnText(*this, payload, len);   // zero copy
                } else {
                    in_fragment_ = true;
                    mlen_ = 0;
                    std::memcpy(mbuf_.get(), payload, len);
                    mlen_ = len;
                }
                break;
            case 0x0:
                if (!in_fragment_ || mlen_ + len > cfg_.max_message) return false;
                std::memcpy(mbuf_.get() + mlen_, payload, len);
                mlen_ += len;
                if (fin) {
                    in_fragment_ = false;
                    messages_.fetch_add(1, std::memory_order_relaxed);
                    handler_->OnText(*this, mbuf_.get(), mlen_);
                    mlen_ = 0;
                }
                break;
            case 0x8: {                                     // close from the server
                const unsigned char* pl = reinterpret_cast<const unsigned char*>(payload);
                if (len >= 2) {
                    const unsigned code = (unsigned(pl[0]) << 8) | pl[1];
                    SetFail("close frame from the server, code %u%s%.*s", code,
                            len > 2 ? ": " : "", static_cast<int>(std::min<std::size_t>(len - 2, 100)),
                            reinterpret_cast<const char*>(pl + 2));
                } else {
                    SetFail("close frame from the server, no code");
                }
                return false;
            }
            case 0x9:
                if (len > 125 || !SendFrame(0xA, payload, len)) return false;
                break;
            default:
                break;                                      // 0xA pong and reserved
        }
        pos += hl + len;
    }
    if (pos > 0) {
        std::memmove(rbuf_.get(), rbuf_.get() + pos, rlen_ - pos);
        rlen_ -= pos;
    }
    return true;
}

void WsClient::Run() {
    std::uint32_t backoff = cfg_.backoff_min_ms;
    while (running_.load(std::memory_order_acquire)) {
        ThrottleConnect();
        if (!running_.load(std::memory_order_acquire)) break;
        if (!Connect()) {
            SleepInterruptible(backoff, running_);
            backoff = std::min(backoff * 2, cfg_.backoff_max_ms);
            continue;
        }
        reconnect_req_.store(false, std::memory_order_relaxed);
        connected_.store(true, std::memory_order_release);
        connects_.fetch_add(1, std::memory_order_relaxed);
        const std::uint64_t opened = MonoMicros();
        last_rx_us_ = opened;
        ping_sent_us_ = 0;
        handler_->OnOpen(*this);

        // The buffer may hold frames that arrived together with the 101 response.
        fail_[0] = '\0';
        bool ok = DrainFrames();
        const char* why = "read error";
        while (ok && running_.load(std::memory_order_acquire)) {
            if (reconnect_req_.exchange(false, std::memory_order_acq_rel)) {
                why = "reconnect requested";
                ok = false;
                break;
            }
            const bool pending = tls_ && SSL_pending(ssl_) > 0;
            if (!pending) {
                pollfd pv[2] = {{fd_, POLLIN, 0}, {wake_fd_, POLLIN, 0}};
                const int pr = ::poll(pv, wake_fd_ >= 0 ? 2 : 1, static_cast<int>(cfg_.poll_ms));
                pollfd& p = pv[0];
                if (pr > 0 && wake_fd_ >= 0 && (pv[1].revents & POLLIN)) {
                    std::uint64_t drained;
                    [[maybe_unused]] const ssize_t n = ::read(wake_fd_, &drained, sizeof(drained));
                }
                if (pr < 0 && errno != EINTR) {
                    SetFail("poll: %s", std::strerror(errno));
                    ok = false;
                    break;
                }
                if (pr > 0 && (p.revents & (POLLERR | POLLNVAL))) {
                    SetFail("poll: socket error (revents 0x%x)", unsigned(p.revents));
                    ok = false;
                    break;
                }
                if (pr > 0 && (p.revents & (POLLIN | POLLHUP))) ok = ReadAvailable();
            } else {
                ok = ReadAvailable();
            }
            if (!ok) break;

            // Application keepalive: "ping" string, "pong" answer.
            const std::uint64_t now = MonoMicros();
            if (cfg_.ping_text.empty()) {
                // No application ping: only silence counts.
                if (now - last_rx_us_ >
                    (std::uint64_t(cfg_.ping_idle_ms) + cfg_.pong_timeout_ms) * 1000) {
                    ok = false;
                    why = "no traffic from the server";
                    break;
                }
            } else if (ping_sent_us_ == 0) {
                if (now - last_rx_us_ > std::uint64_t(cfg_.ping_idle_ms) * 1000) {
                    if (!SendText(cfg_.ping_text)) { ok = false; why = "ping send failed"; break; }
                    ping_sent_us_ = now;
                    pings_.fetch_add(1, std::memory_order_relaxed);
                }
            } else if (now - ping_sent_us_ > std::uint64_t(cfg_.pong_timeout_ms) * 1000) {
                ok = false;
                why = "pong not received";
                break;
            }
            handler_->OnTick(*this, WallMicros());
        }
        connected_.store(false, std::memory_order_release);
        // Exact cause when known, plus how long the connection lasted: drops at
        // regular intervals point to a server-side limit, not to the network.
        {
            const char* base = (std::strcmp(why, "read error") == 0 && fail_[0] != '\0')
                                   ? fail_ : why;
            std::snprintf(why_buf_, sizeof why_buf_, "%s (connection lasted %.1f s)", base,
                          static_cast<double>(MonoMicros() - opened) / 1e6);
            why = why_buf_;
        }
        CloseSocket(why);
        handler_->OnClose(*this, running_.load() ? why : "shutdown");
        // A long-lived connection resets the backoff: the drop is episodic, not
        // systematic.
        if (MonoMicros() - opened > 10'000'000) backoff = cfg_.backoff_min_ms;
        else backoff = std::min(backoff * 2, cfg_.backoff_max_ms);
        if (running_.load(std::memory_order_acquire)) SleepInterruptible(backoff, running_);
    }
}

}  // namespace polymarket::ws
