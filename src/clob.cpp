// ===========================================================================
//  clob.cpp
//  Polymarket CLOB REST order gateway. See clob.hpp for the overview.
// ===========================================================================
#include "clob.hpp"

#include <curl/curl.h>
#include <openssl/crypto.h>  // OPENSSL_cleanse

#include <atomic>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <memory>
#include <mutex>
#include <nlohmann/json.hpp>

namespace pm {

namespace {

// ---------------------------------------------------------------------------
//  Utilities
// ---------------------------------------------------------------------------
std::uint64_t NowUs() noexcept {
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
                                          std::chrono::steady_clock::now().time_since_epoch())
                                          .count());
}

void AppendU64(std::string* out, std::uint64_t v) {
    char buf[24];
    const auto r = std::to_chars(buf, buf + sizeof(buf), v);
    out->append(buf, r.ptr);
}

bool IsDigits(std::string_view s) noexcept {
    if (s.empty()) return false;
    for (const char c : s)
        if (c < '0' || c > '9') return false;
    return true;
}

bool EqualsNoCase(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        char x = a[i], y = b[i];
        if (x >= 'A' && x <= 'Z') x = static_cast<char>(x + 32);
        if (y >= 'A' && y <= 'Z') y = static_cast<char>(y + 32);
        if (x != y) return false;
    }
    return true;
}

// JSON string like json.dumps(ensure_ascii=False): escapes " and \, short
// forms for \b \f \n \r \t, \u00xx for the other control characters, the rest
// (UTF-8 included) as is.
void AppendJsonString(std::string* out, std::string_view s) {
    static constexpr char kHex[] = "0123456789abcdef";
    out->push_back('"');
    for (const char ch : s) {
        const auto c = static_cast<unsigned char>(ch);
        switch (c) {
            case '"': out->append("\\\""); break;
            case '\\': out->append("\\\\"); break;
            case '\b': out->append("\\b"); break;
            case '\f': out->append("\\f"); break;
            case '\n': out->append("\\n"); break;
            case '\r': out->append("\\r"); break;
            case '\t': out->append("\\t"); break;
            default:
                if (c < 0x20) {
                    out->append("\\u00");
                    out->push_back(kHex[c >> 4]);
                    out->push_back(kHex[c & 0x0F]);
                } else {
                    out->push_back(ch);
                }
        }
    }
    out->push_back('"');
}

// "key":  (the key is always a safe ASCII literal)
inline void Key(std::string* out, const char* k) {
    out->push_back('"');
    out->append(k);
    out->append("\":");
}

constexpr char kBytes32Zero[] =
    "0x0000000000000000000000000000000000000000000000000000000000000000";
constexpr std::uint64_t kMaxSafeInteger = 9007199254740991ULL;  // 2^53 - 1

bool ValidOrderType(std::string_view t) noexcept {
    return t == "GTC" || t == "GTD" || t == "FOK" || t == "FAK";
}

// Readable reason from a non-2xx response ({"error","code","retry_after_seconds"}).
std::string HttpErrorMessage(long status, const std::string& body) {
    std::string msg = "HTTP ";
    AppendU64(&msg, static_cast<std::uint64_t>(status < 0 ? 0 : status));
    const auto j = nlohmann::json::parse(body, nullptr, false);
    if (!j.is_discarded() && j.is_object()) {
        const auto e = j.find("error");
        if (e != j.end() && e->is_string()) {
            msg += " - ";
            msg += e->get<std::string>();
            const auto c = j.find("code");
            if (c != j.end() && c->is_string()) msg += " [" + c->get<std::string>() + "]";
            const auto r = j.find("retry_after_seconds");
            if (r != j.end() && r->is_number_integer()) {
                msg += " (retry_after_seconds=";
                AppendU64(&msg, r->get<std::uint64_t>());
                msg += ")";
            }
            return msg;
        }
    }
    if (!body.empty()) {
        msg += " - ";
        msg.append(body, 0, 200);
    }
    return msg;
}

std::string StrField(const nlohmann::json& j, const char* k) {
    const auto it = j.find(k);
    return (it != j.end() && it->is_string()) ? it->get<std::string>() : std::string();
}

bool AckFromJson(const nlohmann::json& j, OrderAck* a, std::string* error) {
    *a = OrderAck{};
    if (!j.is_object()) {
        if (error) *error = "order response: not a JSON object";
        return false;
    }
    const auto s = j.find("success");
    a->success = (s != j.end() && s->is_boolean() && s->get<bool>());
    a->order_id = StrField(j, "orderID");
    a->status = StrField(j, "status");
    a->making_amount = StrField(j, "makingAmount");
    a->taking_amount = StrField(j, "takingAmount");
    a->error_msg = StrField(j, "errorMsg");
    a->ok = a->success && !a->order_id.empty() && !a->status.empty() &&
            a->status != "not live" && a->status != "unmatched";
    return true;
}

std::string AckError(const OrderAck& a) {
    if (!a.error_msg.empty()) return a.error_msg;
    if (!a.success) return "success=false";
    if (a.order_id.empty()) return "missing orderID";
    return "status '" + a.status + "'";
}

}  // namespace

// ---------------------------------------------------------------------------
//  libcurl transport
// ---------------------------------------------------------------------------
namespace {

std::atomic<long> g_total_ms{5000};
std::atomic<long> g_connect_ms{2000};
thread_local long t_total_ms = 0;     // > 0: replaces g_total_ms for this thread
thread_local long t_connect_ms = 0;

struct CurlHandle {
    CURL* h{nullptr};
    ~CurlHandle() {
        if (h) curl_easy_cleanup(h);
    }
};

// One handle per thread: live connections stay in its pool, so after the
// first request there is no TCP/TLS handshake.
CURL* ThreadHandle() {
    static std::once_flag once;
    std::call_once(once, [] { curl_global_init(CURL_GLOBAL_DEFAULT); });
    thread_local CurlHandle ch;
    if (ch.h == nullptr) ch.h = curl_easy_init();
    return ch.h;
}

std::size_t WriteCb(char* p, std::size_t sz, std::size_t n, void* ud) {
    static_cast<std::string*>(ud)->append(p, sz * n);
    return sz * n;
}

struct SlistFree {
    void operator()(curl_slist* l) const noexcept { curl_slist_free_all(l); }
};

bool SafeHeaderPart(std::string_view s) noexcept {
    for (const char c : s)
        if (c == '\r' || c == '\n' || c == '\0') return false;
    return true;
}

}  // namespace

void SetCurlTimeouts(long total_ms, long connect_ms) noexcept {
    g_total_ms.store(total_ms > 0 ? total_ms : 5000);
    g_connect_ms.store(connect_ms > 0 ? connect_ms : 2000);
}

void SetThreadCurlTimeouts(long total_ms, long connect_ms) noexcept {
    t_total_ms = total_ms > 0 ? total_ms : 0;
    t_connect_ms = connect_ms > 0 ? connect_ms : 0;
}

namespace {

// Every response header line: only the 5 rate-limit headers.
std::size_t HeaderCb(char* p, std::size_t sz, std::size_t n, void* ud) {
    const std::size_t len = sz * n;
    auto* m = static_cast<RateMeta*>(ud);
    const std::string_view line(p, len);
    // New response (redirect, 1xx): only the headers of the final one count.
    if (line.size() >= 5 && line.compare(0, 5, "HTTP/") == 0) {
        const bool bucket = m->cancel_bucket;
        *m = RateMeta{};
        m->cancel_bucket = bucket;
    } else {
        ParseRateHeaderLine(line, m);
    }
    return len;
}

// Common body of CurlTransport and CurlTransportEx: same thread_local
// handle, hence the same connection pool. Null meta = headers ignored.
int CurlPerform(const std::string& url, const std::string& method, const std::string& body,
                const std::map<std::string, std::string>& headers, std::string* out_body,
                long* out_status, RateMeta* meta) {
    if (out_body == nullptr || out_status == nullptr || url.empty() || method.empty()) return -1;
    out_body->clear();
    *out_status = 0;
    if (method == "GET" && !body.empty()) return -1;  // GET with a body: caller error

    CURL* h = ThreadHandle();
    if (h == nullptr) return CURLE_FAILED_INIT;
    curl_easy_reset(h);  // resets the options, NOT the connection pool

    // Headers: no CR/LF (header injection). An empty "Expect:" disables the
    // 100-continue round trip on POSTs.
    curl_slist* raw = nullptr;
    std::string line;
    for (const auto& [k, v] : headers) {
        if (k.empty() || k.find(':') != std::string::npos || !SafeHeaderPart(k) ||
            !SafeHeaderPart(v)) {
            curl_slist_free_all(raw);
            return -1;
        }
        line.assign(k).append(": ").append(v);
        curl_slist* next = curl_slist_append(raw, line.c_str());
        if (next == nullptr) {
            curl_slist_free_all(raw);
            return CURLE_OUT_OF_MEMORY;
        }
        raw = next;
    }
    if (curl_slist* next = curl_slist_append(raw, "Expect:")) raw = next;
    const std::unique_ptr<curl_slist, SlistFree> hdrs(raw);

    curl_easy_setopt(h, CURLOPT_URL, url.c_str());
    curl_easy_setopt(h, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(h, CURLOPT_TCP_NODELAY, 1L);
    curl_easy_setopt(h, CURLOPT_TCP_KEEPALIVE, 1L);
    curl_easy_setopt(h, CURLOPT_TIMEOUT_MS, t_total_ms > 0 ? t_total_ms : g_total_ms.load(std::memory_order_relaxed));
    curl_easy_setopt(h, CURLOPT_CONNECTTIMEOUT_MS,
                     t_connect_ms > 0 ? t_connect_ms : g_connect_ms.load(std::memory_order_relaxed));
    curl_easy_setopt(h, CURLOPT_USERAGENT, kUserAgent);
    curl_easy_setopt(h, CURLOPT_HTTPHEADER, hdrs.get());
    curl_easy_setopt(h, CURLOPT_ACCEPT_ENCODING, "");  // gzip/deflate if the server uses them
    curl_easy_setopt(h, CURLOPT_WRITEFUNCTION, &WriteCb);
    curl_easy_setopt(h, CURLOPT_WRITEDATA, out_body);

    if (method == "GET") {
        curl_easy_setopt(h, CURLOPT_HTTPGET, 1L);
    } else {
        if (method == "POST") {
            curl_easy_setopt(h, CURLOPT_POST, 1L);
        } else {
            // DELETE (and other verbs): CUSTOMREQUEST, with a body if present.
            curl_easy_setopt(h, CURLOPT_CUSTOMREQUEST, method.c_str());
        }
        if (!body.empty() || method == "POST") {
            curl_easy_setopt(h, CURLOPT_POSTFIELDSIZE_LARGE,
                             static_cast<curl_off_t>(body.size()));
            curl_easy_setopt(h, CURLOPT_POSTFIELDS, body.data());
        }
    }

    if (meta != nullptr) {
        curl_easy_setopt(h, CURLOPT_HEADERFUNCTION, &HeaderCb);
        curl_easy_setopt(h, CURLOPT_HEADERDATA, meta);
    }

    const CURLcode rc = curl_easy_perform(h);
    if (rc != CURLE_OK) return static_cast<int>(rc);
    long status = 0;
    curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, &status);
    *out_status = status;
    return 0;
}

}  // namespace

int CurlTransport(const std::string& url, const std::string& method, const std::string& body,
                  const std::map<std::string, std::string>& headers, std::string* out_body,
                  long* out_status) {
    return CurlPerform(url, method, body, headers, out_body, out_status, nullptr);
}

int CurlTransportEx(const std::string& url, const std::string& method, const std::string& body,
                    const std::map<std::string, std::string>& headers, std::string* out_body,
                    long* out_status, RateMeta* meta) {
    if (meta != nullptr) {
        const bool bucket = meta->cancel_bucket;
        *meta = RateMeta{};
        meta->cancel_bucket = bucket;
    }
    return CurlPerform(url, method, body, headers, out_body, out_status, meta);
}

// ---------------------------------------------------------------------------
//  Rate-limit headers
// ---------------------------------------------------------------------------
namespace {

std::string_view TrimWs(std::string_view v) noexcept {
    std::size_t b = 0, e = v.size();
    while (b < e && (v[b] == ' ' || v[b] == '\t' || v[b] == '\r' || v[b] == '\n')) ++b;
    while (e > b && (v[e - 1] == ' ' || v[e - 1] == '\t' || v[e - 1] == '\r' || v[e - 1] == '\n')) --e;
    return v.substr(b, e - b);
}

bool ParseU64(std::string_view v, std::uint64_t* out) noexcept {
    if (v.empty()) return false;
    const auto r = std::from_chars(v.data(), v.data() + v.size(), *out);
    return r.ec == std::errc() && r.ptr == v.data() + v.size();
}

}  // namespace

bool ParseRateHeaderLine(std::string_view line, RateMeta* m) noexcept {
    if (m == nullptr) return false;
    const std::size_t colon = line.find(':');
    if (colon == std::string_view::npos) return false;
    const std::string_view name = TrimWs(line.substr(0, colon));
    const std::string_view val = TrimWs(line.substr(colon + 1));
    if (EqualsNoCase(name, "Poly-RateLimit-Remaining")) {
        double d = 0;
        const auto r = std::from_chars(val.data(), val.data() + val.size(), d);
        if (r.ec != std::errc() || r.ptr != val.data() + val.size()) return false;
        m->remaining = d;
    } else if (EqualsNoCase(name, "Poly-RateLimit-Reset")) {
        // Integer; to be safe also "1765900123.5" (the integer part is kept).
        std::uint64_t u = 0;
        if (!ParseU64(val, &u)) {
            double d = 0;
            const auto r = std::from_chars(val.data(), val.data() + val.size(), d);
            if (r.ec != std::errc() || r.ptr != val.data() + val.size() || !(d >= 0) || d > 1e15)
                return false;
            u = static_cast<std::uint64_t>(d);
        }
        m->reset_s = u;
    } else if (EqualsNoCase(name, "Poly-RateLimit-Tier")) {
        const std::size_t n = val.size() < sizeof(m->tier) - 1 ? val.size() : sizeof(m->tier) - 1;
        for (std::size_t i = 0; i < n; ++i) m->tier[i] = val[i];
        m->tier[n] = 0;
    } else if (EqualsNoCase(name, "Poly-RateLimit-Warning")) {
        m->warning = EqualsNoCase(val, "true");
    } else if (EqualsNoCase(name, "Retry-After")) {
        // Whole seconds; the HTTP-date form (RFC 9110) is not used here: ignored.
        std::uint64_t u = 0;
        if (!ParseU64(val, &u)) return false;
        m->retry_after_s = u > 0xFFFFFFFFull ? 0xFFFFFFFFu : static_cast<std::uint32_t>(u);
    } else {
        return false;
    }
    m->valid = true;
    return true;
}

// ---------------------------------------------------------------------------
//  Serializzazione
// ---------------------------------------------------------------------------
bool AppendOrderJson(const Order& o, std::string_view signature_hex, std::string* out,
                     std::string* error) {
    const auto fail = [error](const char* e) {
        if (error) *error = e;
        return false;
    };
    if (out == nullptr) return fail("null output");

    // salt: JSON number, like int(order.salt) in the SDK.
    std::string_view salt = o.salt;
    if (!IsDigits(salt)) return fail("salt: decimal digits required (sent in the body as a number)");
    while (salt.size() > 1 && salt.front() == '0') salt.remove_prefix(1);
    std::uint64_t salt_v = 0;
    const auto pr = std::from_chars(salt.data(), salt.data() + salt.size(), salt_v);
    if (pr.ec != std::errc() || salt_v > kMaxSafeInteger)
        return fail("salt: over 2^53-1 (the SDK generates smaller salts; a larger JSON number may lose precision on the server)");

    std::uint8_t tmp[32];
    if (!abi::ParseAddress(o.maker, tmp)) return fail("maker: invalid address");
    if (!abi::ParseAddress(o.signer, tmp)) return fail("signer: invalid address");
    if (!IsDigits(o.token_id)) return fail("tokenId: decimal digits required");
    if (!IsDigits(o.maker_amount)) return fail("makerAmount: decimal digits required");
    if (!IsDigits(o.taker_amount)) return fail("takerAmount: decimal digits required");
    if (!IsDigits(o.timestamp)) return fail("timestamp: milliseconds in decimal required");
    if (!o.expiration.empty() && !IsDigits(o.expiration))
        return fail("expiration: seconds in decimal required (or empty = 0)");
    if (o.side != Side::Buy && o.side != Side::Sell) return fail("side: must be BUY or SELL");
    const auto st = static_cast<unsigned>(o.signature_type);
    if (st > 3) return fail("signatureType: only 0, 1, 2 or 3");
    if (!o.metadata.empty() && !abi::ParseBytes32(o.metadata, tmp))
        return fail("metadata: invalid bytes32");
    if (!o.builder.empty() && !abi::ParseBytes32(o.builder, tmp))
        return fail("builder: invalid bytes32");
    if (signature_hex.substr(0, 2) != "0x") return fail("signature: 0x prefix required");
    if (st != 3 && signature_hex.size() != 132) return fail("signature: need 0x + 65 bytes");
    if (st == 3) {
        // 65 bytes + ERC-7739 trailer: domain(32) contents(32) type(L) L(uint16 BE).
        const std::size_t nbytes = (signature_hex.size() - 2) / 2;
        if ((signature_hex.size() % 2) != 0 || nbytes < 65 + 64 + 2)
            return fail("type 3 signature: need 65 bytes + ERC-7739 trailer");
        unsigned len = 0;
        for (const char c : signature_hex.substr(signature_hex.size() - 4)) {
            int v = -1;
            if (c >= '0' && c <= '9') v = c - '0';
            else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
            if (v < 0) return fail("type 3 signature: trailer is not hex");
            len = len * 16 + static_cast<unsigned>(v);
        }
        if (65 + 64 + len + 2 != nbytes) return fail("type 3 signature: inconsistent type length");
    }

    // Key order = order_to_json_v2 of py-clob-client-v2.
    out->append("{");
    Key(out, "salt");
    out->append(salt);
    out->push_back(',');
    Key(out, "maker");
    AppendJsonString(out, o.maker);
    out->push_back(',');
    Key(out, "signer");
    AppendJsonString(out, o.signer);
    out->push_back(',');
    Key(out, "tokenId");
    AppendJsonString(out, o.token_id);
    out->push_back(',');
    Key(out, "makerAmount");
    AppendJsonString(out, o.maker_amount);
    out->push_back(',');
    Key(out, "takerAmount");
    AppendJsonString(out, o.taker_amount);
    out->push_back(',');
    Key(out, "side");
    out->append(o.side == Side::Buy ? "\"BUY\"" : "\"SELL\"");
    out->push_back(',');
    Key(out, "expiration");
    AppendJsonString(out, o.expiration.empty() ? std::string_view("0") : o.expiration);
    out->push_back(',');
    Key(out, "signatureType");
    AppendU64(out, st);
    out->push_back(',');
    Key(out, "timestamp");
    AppendJsonString(out, o.timestamp);
    out->push_back(',');
    Key(out, "metadata");
    AppendJsonString(out, o.metadata.empty() ? std::string_view(kBytes32Zero) : o.metadata);
    out->push_back(',');
    Key(out, "builder");
    AppendJsonString(out, o.builder.empty() ? std::string_view(kBytes32Zero) : o.builder);
    out->push_back(',');
    Key(out, "signature");
    AppendJsonString(out, signature_hex);
    out->push_back('}');
    return true;
}

bool AppendOrderEnvelope(const Order& o, std::string_view signature_hex, std::string_view owner,
                         const OrderOptions& opt, std::string* out, std::string* error) {
    const auto fail = [error](const char* e) {
        if (error) *error = e;
        return false;
    };
    if (out == nullptr) return fail("null output");
    if (owner.empty()) return fail("empty owner (apiKey)");
    if (!ValidOrderType(opt.order_type)) return fail("orderType: GTC, GTD, FOK or FAK");
    if (opt.post_only && (opt.order_type == "FOK" || opt.order_type == "FAK"))
        return fail("postOnly is not allowed with FOK/FAK");

    const std::size_t mark = out->size();
    out->append("{\"order\":");
    if (!AppendOrderJson(o, signature_hex, out, error)) {
        out->resize(mark);  // no half-written JSON in the caller's buffer
        return false;
    }
    out->push_back(',');
    Key(out, "owner");
    AppendJsonString(out, owner);
    out->push_back(',');
    Key(out, "orderType");
    AppendJsonString(out, opt.order_type);
    out->push_back(',');
    Key(out, "deferExec");
    out->append(opt.defer_exec ? "true" : "false");
    out->push_back(',');
    Key(out, "postOnly");
    out->append(opt.post_only ? "true" : "false");
    out->push_back('}');
    return true;
}

bool ParseOrderAck(std::string_view json, OrderAck* out, std::string* error) {
    if (out == nullptr) return false;
    const auto j = nlohmann::json::parse(json.begin(), json.end(), nullptr, false);
    if (j.is_discarded()) {
        *out = OrderAck{};
        if (error) *error = "order response: invalid JSON";
        return false;
    }
    return AckFromJson(j, out, error);
}

// ---------------------------------------------------------------------------
//  Gateway
// ---------------------------------------------------------------------------
ClobGateway::ClobGateway(std::string host, Credentials creds, std::string signer_address)
    : host_(std::move(host)), creds_(std::move(creds)), signer_address_(std::move(signer_address)) {
    while (!host_.empty() && host_.back() == '/') host_.pop_back();
}

bool ClobGateway::CheckKey(const std::uint8_t key[32], std::string* error) const {
    std::string hex = polymarket::crypto::ToHex(key, 32, true);
    std::string addr, err;
    const bool ok = DeriveAddress(hex, &addr, &err);
    OPENSSL_cleanse(hex.data(), hex.size());
    if (!ok) {
        if (error) *error = "key: " + err;
        return false;
    }
    if (!EqualsNoCase(addr, signer_address_)) {
        if (error) *error = "the key matches " + addr + ", not " + signer_address_;
        return false;
    }
    return true;
}

// L2 headers + send (or dry-run). Identical for dry-run and real send up to
// the transport call: same body, same headers. Errors in res.error.
ClobResult ClobGateway::Send(const char* method, const char* path, std::string body,
                             std::uint64_t t0_us, ClobResult res) {
    res.request_body = std::move(body);
    L2Headers l2;
    if (!BuildL2Headers(creds_, signer_address_, method, path, res.request_body, std::string(),
                        &l2, &res.error)) {
        res.error = "header L2: " + res.error;
        res.latency_us = NowUs() - t0_us;
        return res;
    }
    L2HeadersToMap(l2, &res.request_headers);
    res.request_headers["Accept"] = "*/*";
    if (!res.request_body.empty()) res.request_headers["Content-Type"] = "application/json";

    if (dry_run_) {
        res.latency_us = NowUs() - t0_us;
        res.error = "dry-run (not sent)";
        return res;
    }
    if (transport_ == nullptr) {
        res.error = "transport not set";
        res.latency_us = NowUs() - t0_us;
        return res;
    }
    std::string url = host_;
    url += path;
    int rc = 0;
    if (route_ex_) {   // *Ex variants: same path, plus RateMeta
        if (transport_ex_ == nullptr) {
            res.error = "Ex transport not set";
            res.latency_us = NowUs() - t0_us;
            return res;
        }
        res.rl.cancel_bucket = (std::string_view(method) == "DELETE");
        rc = transport_ex_(url, method, res.request_body, res.request_headers, &res.raw_response,
                           &res.http_status, &res.rl);
        res.rl.cancel_bucket = (std::string_view(method) == "DELETE");
    } else {
        rc = transport_(url, method, res.request_body, res.request_headers, &res.raw_response,
                        &res.http_status);
    }
    res.latency_us = NowUs() - t0_us;
    if (rc != 0) {
        res.error = std::string(method) + " " + path + ": transport error (code ";
        if (rc < 0) res.error += "-";
        AppendU64(&res.error, static_cast<std::uint64_t>(rc < 0 ? -static_cast<long>(rc) : rc));
        res.error += ")";
        return res;
    }
    if (res.http_status < 200 || res.http_status >= 300)
        res.error = std::string(method) + " " + path + ": " +
                    HttpErrorMessage(res.http_status, res.raw_response);
    return res;
}

namespace {
// Ready to send: no error and a 2xx status (dry-run excluded).
bool Delivered(const ClobResult& r) {
    return r.error.empty() && r.http_status >= 200 && r.http_status < 300;
}
}  // namespace

ClobResult ClobGateway::PlaceOrder(const Order& o, Exchange ex, const std::uint8_t key[32],
                                   const OrderOptions& opt) {
    return PlaceOrders(&o, 1, ex, key, opt);
}

ClobResult ClobGateway::PlaceOrders(const Order* o, std::size_t n, Exchange ex,
                                    const std::uint8_t key[32], const OrderOptions& opt) {
    const std::uint64_t t0 = NowUs();
    ClobResult res;
    const bool batch = (n != 1);
    const auto fail = [&](std::string e) {
        res.error = std::move(e);
        res.latency_us = NowUs() - t0;
        return res;
    };
    if (o == nullptr || n == 0 || n > kMaxBatchOrders)
        return fail("number of orders outside 1..15");
    if (!creds_.complete()) return fail("incomplete credentials");

    const Eip712Constants& c = ConstantsFor(ex);
    std::string body;
    body.reserve(n * 900 + 2);
    if (batch) body.push_back('[');
    for (std::size_t i = 0; i < n; ++i) {
        std::string pre;
        if (batch) {
            pre = "order ";
            AppendU64(&pre, i);
            pre += ": ";
        }
        // Like the SDK ("signer does not match"): POLY_ADDRESS and signer must
        // match, otherwise the CLOB rejects the order. Type 3 (deposit wallet,
        // unified SDK): maker == signer == wallet, and the wallet must be a deposit
        // wallet of POLY_ADDRESS (the EOA that signs as OWNER): a local check, the
        // derivation is deterministic.
        if (o[i].signature_type == SignatureType::Poly1271) {
            if (!EqualsNoCase(o[i].signer, o[i].maker))
                return fail(pre + "type 3: signer and maker must be the deposit wallet");
            if (!IsOwnDepositWallet(o[i].signer))
                return fail(pre + "type 3: " + o[i].signer + " is not a deposit wallet of " +
                            signer_address_);
        } else if (!EqualsNoCase(o[i].signer, signer_address_)) {
            return fail(pre + "signer differs from POLY_ADDRESS (" + signer_address_ + ")");
        }

        const std::uint64_t ts = NowUs();
        SignOrder(o[i], c, key, &sign_res_);
        res.sign_us += NowUs() - ts;
        if (!sign_res_.ok || !SignatureHex(sign_res_, &sig_hex_))
            return fail(pre + "signature: " + sign_res_.error);

        if (batch && i > 0) body.push_back(',');
        std::string err;
        if (!AppendOrderEnvelope(o[i], sig_hex_, creds_.api_key, opt, &body, &err))
            return fail(pre + "body: " + err);
    }
    if (batch) body.push_back(']');

    res = Send("POST", batch ? kPathPostOrders : kPathPostOrder, std::move(body), t0,
               std::move(res));
    if (!Delivered(res)) return res;

    const auto j = nlohmann::json::parse(res.raw_response, nullptr, false);
    if (j.is_discarded()) {
        res.error = "order response: invalid JSON";
        return res;
    }
    if (!batch) {
        res.acks.resize(1);
        if (!AckFromJson(j, &res.acks[0], &res.error)) return res;
    } else {
        if (!j.is_array()) {
            res.error = "/orders response: array required";
            return res;
        }
        res.acks.resize(j.size());
        for (std::size_t i = 0; i < j.size(); ++i)
            if (!AckFromJson(j[i], &res.acks[i], &res.error)) return res;
        if (j.size() != n) {
            res.error = "/orders response: " + std::to_string(j.size()) + " results for " +
                        std::to_string(n) + " orders";
            return res;
        }
    }
    res.order_id = res.acks[0].order_id;
    res.status = res.acks[0].status;
    res.ok = true;
    for (std::size_t i = 0; i < res.acks.size(); ++i) {
        if (res.acks[i].ok) continue;
        res.ok = false;
        if (res.error.empty())
            res.error = (batch ? "order " + std::to_string(i) + ": " : std::string()) +
                        AckError(res.acks[i]);
    }
    return res;
}

ClobResult ClobGateway::CancelOrder(std::string_view order_id) {
    const std::uint64_t t0 = NowUs();
    ClobResult res;
    if (order_id.empty()) {
        res.error = "empty orderID";
        return res;
    }
    if (!creds_.complete()) {
        res.error = "incomplete credentials";
        return res;
    }
    std::string body = "{\"orderID\":";
    AppendJsonString(&body, order_id);
    body.push_back('}');

    res = Send("DELETE", kPathCancelOrder, std::move(body), t0, std::move(res));
    res.order_id.assign(order_id);
    if (!Delivered(res)) return res;

    const auto j = nlohmann::json::parse(res.raw_response, nullptr, false);
    if (j.is_discarded() || !j.is_object()) {
        res.error = "cancel response: invalid JSON";
        return res;
    }
    const auto canceled = j.find("canceled");
    if (canceled != j.end() && canceled->is_array()) {
        for (const auto& id : *canceled) {
            if (id.is_string() && id.get<std::string>() == order_id) {
                res.ok = true;
                res.status = "canceled";
                return res;
            }
        }
    }
    const auto nc = j.find("not_canceled");
    if (nc != j.end() && nc->is_object()) {
        const auto why = nc->find(std::string(order_id));
        if (why != nc->end()) {
            res.status = "not_canceled";
            const std::string reason = why->is_string() ? why->get<std::string>() : why->dump();
            res.error = "not canceled: " + reason;
            // Also in not_canceled (as in CancelResponse): the caller must be able to
            // tell "the server answered: it is gone" from "no answer". Without it, a
            // caller would keep retrying a cancel that can never succeed.
            res.not_canceled.emplace_back(std::string(order_id), reason);
            return res;
        }
    }
    res.error = "cancel response: orderID in neither canceled nor not_canceled";
    return res;
}


// ===========================================================================
//  Gateway v2
// ===========================================================================
namespace {

// Id to put in a body or a path: no quotes (the SDK signs the body with '
// replaced by ", BuildL2Headers does not: better to reject), no
// backslashes, spaces, control characters or URL separators.
bool SafeId(std::string_view s) noexcept {
    if (s.empty() || s.size() > 256) return false;
    for (const char ch : s) {
        const auto c = static_cast<unsigned char>(ch);
        if (c <= 0x20 || c >= 0x7F || c == '\'' || c == '"' || c == '\\' || c == '/' || c == '?' ||
            c == '#' || c == '%' || c == '&' || c == '=')
            return false;
    }
    return true;
}

// Percent-encoding of query values like httpx: RFC 3986 unreserved characters in clear.
void AppendQueryValue(std::string* out, std::string_view v) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    for (const char ch : v) {
        const auto c = static_cast<unsigned char>(ch);
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' ||
            c == '_' || c == '.' || c == '~') {
            out->push_back(ch);
        } else {
            out->push_back('%');
            out->push_back(kHex[c >> 4]);
            out->push_back(kHex[c & 0x0F]);
        }
    }
}

void AddParam(std::string* q, const char* k, std::string_view v) {
    q->push_back(q->empty() ? '?' : '&');
    q->append(k);
    q->push_back('=');
    AppendQueryValue(q, v);
}

std::uint64_t U64Field(const nlohmann::json& j, const char* k) {
    const auto it = j.find(k);
    if (it == j.end()) return 0;
    if (it->is_number_unsigned()) return it->get<std::uint64_t>();
    if (it->is_number_integer()) {
        const auto v = it->get<std::int64_t>();
        return v < 0 ? 0 : static_cast<std::uint64_t>(v);
    }
    if (it->is_string()) {
        std::uint64_t v = 0;
        return ParseU64(it->get_ref<const std::string&>(), &v) ? v : 0;
    }
    return 0;
}

std::uint32_t U32Field(const nlohmann::json& j, const char* k) {
    const std::uint64_t v = U64Field(j, k);
    return v > 0xFFFFFFFFull ? 0xFFFFFFFFu : static_cast<std::uint32_t>(v);
}

// String or number (some numeric fields arrive in both forms).
std::string StrOrNum(const nlohmann::json& j, const char* k) {
    const auto it = j.find(k);
    if (it == j.end()) return std::string();
    if (it->is_string()) return it->get<std::string>();
    if (it->is_number()) return it->dump();
    return std::string();
}

bool OrderFromJson(const nlohmann::json& j, OpenOrderInfo* o) {
    if (!j.is_object()) return false;
    *o = OpenOrderInfo{};
    o->id = StrField(j, "id");
    if (o->id.empty()) return false;
    o->status = StrField(j, "status");
    o->market = StrField(j, "market");
    o->asset_id = StrField(j, "asset_id");
    o->side = StrField(j, "side");
    o->original_size = StrOrNum(j, "original_size");
    o->size_matched = StrOrNum(j, "size_matched");
    o->price = StrOrNum(j, "price");
    o->order_type = StrField(j, "order_type");
    o->expiration = StrOrNum(j, "expiration");
    o->outcome = StrField(j, "outcome");
    o->owner = StrField(j, "owner");
    o->maker_address = StrField(j, "maker_address");
    o->created_at = U64Field(j, "created_at");
    return true;
}

bool Delivered2(const ClobResult& r) {
    return r.error.empty() && r.http_status >= 200 && r.http_status < 300;
}

}  // namespace

ClobResult ClobGateway::SendEx(const char* method, std::string_view path, std::string_view query,
                               std::string body, bool allow_dry_run, std::uint64_t t0_us,
                               ClobResult res) {
    res.request_body = std::move(body);
    res.request_path.assign(path).append(query);
    res.rl = RateMeta{};
    res.rl.cancel_bucket = (std::string_view(method) == "DELETE");
    L2Headers l2;
    // Like the SDK: the HMAC covers the path WITHOUT the query.
    if (!BuildL2Headers(creds_, signer_address_, method, path, res.request_body, std::string(), &l2,
                        &res.error)) {
        res.error = "header L2: " + res.error;
        res.latency_us = NowUs() - t0_us;
        return res;
    }
    L2HeadersToMap(l2, &res.request_headers);
    res.request_headers["Accept"] = "*/*";
    if (!res.request_body.empty()) res.request_headers["Content-Type"] = "application/json";

    if (dry_run_ && !allow_dry_run) {
        res.latency_us = NowUs() - t0_us;
        res.error = "dry-run (not sent)";
        return res;
    }
    if (transport_ex_ == nullptr) {
        res.error = "Ex transport not set";
        res.latency_us = NowUs() - t0_us;
        return res;
    }
    std::string url = host_;
    url += res.request_path;
    const int rc = transport_ex_(url, method, res.request_body, res.request_headers,
                                 &res.raw_response, &res.http_status, &res.rl);
    res.rl.cancel_bucket = (std::string_view(method) == "DELETE");   // the caller knows
    res.latency_us = NowUs() - t0_us;
    const std::string where = std::string(method) + " " + std::string(path) + ": ";
    if (rc != 0) {
        res.error = where + "transport error (code ";
        if (rc < 0) res.error += "-";
        AppendU64(&res.error, static_cast<std::uint64_t>(rc < 0 ? -static_cast<long>(rc) : rc));
        res.error += ")";
        return res;
    }
    if (res.http_status < 200 || res.http_status >= 300)
        res.error = where + HttpErrorMessage(res.http_status, res.raw_response);
    return res;
}

// {"canceled":[...],"not_canceled":{id:reason}}. ids != nullptr: ok only if
// every requested id is in canceled; ids == nullptr: ok if not_canceled is empty.
ClobResult ClobGateway::CancelResponse(ClobResult res, const std::string_view* ids, std::size_t n) {
    if (!Delivered2(res)) return res;
    const auto j = nlohmann::json::parse(res.raw_response, nullptr, false);
    if (j.is_discarded() || !j.is_object()) {
        res.error = "cancel response: invalid JSON";
        return res;
    }
    const auto c = j.find("canceled");
    if (c != j.end() && c->is_array())
        for (const auto& id : *c)
            if (id.is_string()) res.canceled.push_back(id.get<std::string>());
    const auto nc = j.find("not_canceled");
    if (nc != j.end() && nc->is_object())
        for (auto it = nc->begin(); it != nc->end(); ++it)
            res.not_canceled.emplace_back(it.key(), it->is_string() ? it->get<std::string>()
                                                                    : it->dump());
    if (c == j.end() || !c->is_array()) {
        res.error = "cancel response: missing canceled[]";
        return res;
    }
    if (ids == nullptr) {
        res.ok = res.not_canceled.empty();
        res.status = res.ok ? "canceled" : "not_canceled";
        if (!res.ok)
            res.error = "not canceled: " + res.not_canceled[0].first + " (" +
                        res.not_canceled[0].second + ")";
        return res;
    }
    res.ok = true;
    for (std::size_t i = 0; i < n && res.ok; ++i) {
        bool found = false;
        for (const auto& x : res.canceled)
            if (x == ids[i]) { found = true; break; }
        if (found) continue;
        res.ok = false;
        for (const auto& [id, why] : res.not_canceled)
            if (id == ids[i]) { res.error = "not canceled: " + id + " (" + why + ")"; break; }
        if (res.error.empty())
            res.error = "cancel response: " + std::string(ids[i]) +
                        " in neither canceled nor not_canceled";
    }
    res.status = res.ok ? "canceled" : "not_canceled";
    return res;
}

ClobResult ClobGateway::CancelOrders(const std::string_view* ids, std::size_t n) {
    const std::uint64_t t0 = NowUs();
    ClobResult res;
    if (ids == nullptr || n == 0) {
        res.error = "no orderID";
        return res;
    }
    for (std::size_t i = 0; i < n; ++i)
        if (!SafeId(ids[i])) {
            res.error = "orderID " + std::to_string(i) + " invalid";
            return res;
        }
    if (!creds_.complete()) {
        res.error = "incomplete credentials";
        return res;
    }
    // Like json.dumps(order_hashes, separators=(",",":")): bare array.
    std::string body = "[";
    for (std::size_t i = 0; i < n; ++i) {
        if (i) body.push_back(',');
        AppendJsonString(&body, ids[i]);
    }
    body.push_back(']');
    res = SendEx("DELETE", kPathCancelOrders, {}, std::move(body), false, t0, std::move(res));
    return CancelResponse(std::move(res), ids, n);
}

ClobResult ClobGateway::CancelMarketOrders(std::string_view asset_id, std::string_view market) {
    const std::uint64_t t0 = NowUs();
    ClobResult res;
    if (asset_id.empty() && market.empty()) {
        res.error = "asset_id or market required";
        return res;
    }
    if ((!asset_id.empty() && !SafeId(asset_id)) || (!market.empty() && !SafeId(market))) {
        res.error = "invalid asset_id/market";
        return res;
    }
    if (!creds_.complete()) {
        res.error = "incomplete credentials";
        return res;
    }
    std::string body = "{";
    if (!market.empty()) {
        Key(&body, "market");
        AppendJsonString(&body, market);
    }
    if (!asset_id.empty()) {
        if (body.size() > 1) body.push_back(',');
        Key(&body, "asset_id");
        AppendJsonString(&body, asset_id);
    }
    body.push_back('}');
    res = SendEx("DELETE", kPathCancelMarketOrders, {}, std::move(body), false, t0, std::move(res));
    return CancelResponse(std::move(res), nullptr, 0);
}

ClobResult ClobGateway::CancelAll() {
    const std::uint64_t t0 = NowUs();
    ClobResult res;
    if (!creds_.complete()) {
        res.error = "incomplete credentials";
        return res;
    }
    res = SendEx("DELETE", kPathCancelAll, {}, std::string(), false, t0, std::move(res));
    return CancelResponse(std::move(res), nullptr, 0);
}

ClobResult ClobGateway::PostHeartbeat(std::string_view hb_id, std::string* next_id) {
    const std::uint64_t t0 = NowUs();
    ClobResult res;
    if (next_id) next_id->clear();
    if (!hb_id.empty() && !SafeId(hb_id)) {
        res.error = "invalid heartbeat_id";
        return res;
    }
    if (!creds_.complete()) {
        res.error = "incomplete credentials";
        return res;
    }
    std::string body = "{";
    Key(&body, "heartbeat_id");
    AppendJsonString(&body, hb_id);
    body.push_back('}');
    res = SendEx("POST", kPathHeartbeat, {}, std::move(body), false, t0, std::move(res));
    if (!Delivered2(res)) return res;
    const auto j = nlohmann::json::parse(res.raw_response, nullptr, false);
    if (j.is_discarded() || !j.is_object()) {
        res.error = "heartbeat response: invalid JSON";
        return res;
    }
    const std::string id = StrField(j, "heartbeat_id");
    if (!id.empty() && !SafeId(id)) {
        res.error = "heartbeat response: invalid heartbeat_id";
        return res;
    }
    if (next_id) *next_id = id;
    res.status = StrField(j, "status");
    res.ok = true;
    return res;
}

bool IsMaintenanceResponse(long http_status, std::string_view body) noexcept {
    if (http_status == 425) return true;
    return http_status == 503 && body.find("trading is disabled") != std::string_view::npos;
}

bool ParseMarketFees(std::string_view json, MarketFees* out, std::string* error) {
    *out = MarketFees{};
    const auto j = nlohmann::json::parse(json, nullptr, false);
    if (j.is_discarded() || !j.is_object()) {
        if (error) *error = "/clob-markets response: object required";
        return false;
    }
    const auto fd = j.find("fd");
    if (fd == j.end() || fd->is_null()) return true;   // market without fees
    if (!fd->is_object()) {
        if (error) *error = "/clob-markets response: fd is not an object";
        return false;
    }
    // Numbers or decimal strings (the abbreviated responses give them as numbers).
    const auto num = [&](const char* k, double* v, bool* known) {
        const auto it = fd->find(k);
        if (it == fd->end() || it->is_null()) return true;
        if (it->is_number()) *v = it->get<double>();
        else if (it->is_string()) {
            const std::string& t = it->get_ref<const std::string&>();
            char* end = nullptr;
            *v = std::strtod(t.c_str(), &end);
            if (t.empty() || end != t.c_str() + t.size()) return false;
        } else {
            return false;
        }
        if (known) *known = true;
        return std::isfinite(*v) && *v >= 0;
    };
    bool rate_known = false;
    if (!num("r", &out->rate, &rate_known) || !rate_known || out->rate > 1) {
        if (error) *error = "/clob-markets response: fd.r missing or invalid";
        return false;
    }
    if (!num("e", &out->exponent, &out->exponent_known)) {
        if (error) *error = "/clob-markets response: fd.e invalid";
        return false;
    }
    const auto to = fd->find("to");
    if (to != fd->end() && !to->is_null()) {
        if (!to->is_boolean()) {
            if (error) *error = "/clob-markets response: fd.to is not a boolean";
            return false;
        }
        out->taker_only = to->get<bool>();
        out->taker_only_known = true;
    }
    out->enabled = true;
    return true;
}

ClobResult ClobGateway::GetOpenOrders(std::string_view market, std::string_view asset_id) {
    const std::uint64_t t0 = NowUs();
    ClobResult res;
    // NEX (14/12/2026): "GET /data/orders with asset_id requires market" (400
    // otherwise). The market is always needed; asset_id is just an extra filter.
    if (market.empty()) {
        res.error = asset_id.empty() ? "market required" : "asset_id requires market";
        return res;
    }
    if ((!market.empty() && !SafeId(market)) || (!asset_id.empty() && !SafeId(asset_id))) {
        res.error = "invalid market/asset_id";
        return res;
    }
    if (!creds_.complete()) {
        res.error = "incomplete credentials";
        return res;
    }
    std::vector<OpenOrderInfo> all;
    std::string cursor = kInitialCursor;
    for (std::size_t page = 0;; ++page) {
        if (page >= kMaxOrderPages) {
            res.error = "/data/orders: over " + std::to_string(kMaxOrderPages) + " pages";
            return res;
        }
        std::string q;
        if (!market.empty()) AddParam(&q, "market", market);
        if (!asset_id.empty()) AddParam(&q, "asset_id", asset_id);
        AddParam(&q, "next_cursor", cursor);
        ClobResult r = SendEx("GET", kPathOpenOrders, q, std::string(), true, t0, ClobResult{});
        res = std::move(r);
        if (!Delivered2(res)) return res;
        const auto j = nlohmann::json::parse(res.raw_response, nullptr, false);
        if (j.is_discarded() || !j.is_object()) {
            res.error = "/data/orders response: object {data, next_cursor} required";
            return res;
        }
        const auto d = j.find("data");
        if (d == j.end() || !d->is_array()) {
            res.error = "/data/orders response: missing data[]";
            return res;
        }
        for (const auto& o : *d) {
            OpenOrderInfo info;
            if (!OrderFromJson(o, &info)) {
                res.error = "/data/orders response: order without id";
                return res;
            }
            all.push_back(std::move(info));
        }
        const std::string next = StrField(j, "next_cursor");
        if (next.empty() || next == kEndCursor) break;
        if (next == cursor) {
            res.error = "/data/orders: next_cursor does not advance";
            return res;
        }
        cursor = next;
    }
    res.orders = std::move(all);
    res.ok = true;
    return res;
}

ClobResult ClobGateway::GetOrder(std::string_view order_id) {
    const std::uint64_t t0 = NowUs();
    ClobResult res;
    if (!SafeId(order_id)) {
        res.error = "invalid orderID";
        return res;
    }
    if (!creds_.complete()) {
        res.error = "incomplete credentials";
        return res;
    }
    std::string path = kPathGetOrder;
    path.append(order_id);
    res = SendEx("GET", path, {}, std::string(), true, t0, std::move(res));
    res.order_id.assign(order_id);
    if (!Delivered2(res)) return res;
    const auto j = nlohmann::json::parse(res.raw_response, nullptr, false);
    if (j.is_discarded()) {
        res.error = "/data/order response: invalid JSON";
        return res;
    }
    OpenOrderInfo info;
    if (j.is_null() || (j.is_string() && j.get_ref<const std::string&>().empty()) ||
        (j.is_object() && j.empty())) {
        res.error = "order not found";
        return res;
    }
    if (!OrderFromJson(j, &info)) {
        res.error = "/data/order response: order without id";
        return res;
    }
    if (info.id != order_id) {
        res.error = "/data/order response: different id (" + info.id + ")";
        return res;
    }
    res.status = info.status;
    res.orders.push_back(std::move(info));
    res.ok = true;
    return res;
}

ClobResult ClobGateway::GetBalanceAllowance(bool conditional, std::string_view token_id) {
    const std::uint64_t t0 = NowUs();
    ClobResult res;
    if (conditional && token_id.empty()) {
        res.error = "CONDITIONAL requires token_id";
        return res;
    }
    if (!token_id.empty() && !SafeId(token_id)) {
        res.error = "invalid token_id";
        return res;
    }
    if (!creds_.complete()) {
        res.error = "incomplete credentials";
        return res;
    }
    // SDK parameter order: signature_type, asset_type, token_id.
    std::string q;
    char st[4];
    const auto r = std::to_chars(st, st + sizeof st, static_cast<unsigned>(signature_type_));
    AddParam(&q, "signature_type", std::string_view(st, static_cast<std::size_t>(r.ptr - st)));
    AddParam(&q, "asset_type", conditional ? "CONDITIONAL" : "COLLATERAL");
    if (!token_id.empty()) AddParam(&q, "token_id", token_id);
    res = SendEx("GET", kPathBalanceAllowance, q, std::string(), true, t0, std::move(res));
    if (!Delivered2(res)) return res;
    const auto j = nlohmann::json::parse(res.raw_response, nullptr, false);
    if (j.is_discarded() || !j.is_object()) {
        res.error = "/balance-allowance response: invalid JSON";
        return res;
    }
    res.balance.balance = StrOrNum(j, "balance");
    if (res.balance.balance.empty()) {
        res.error = "/balance-allowance response: missing balance";
        return res;
    }
    const auto a = j.find("allowances");
    if (a != j.end() && a->is_object()) {
        for (auto it = a->begin(); it != a->end(); ++it)
            res.balance.allowances.emplace_back(it.key(), it->is_string() ? it->get<std::string>()
                                                                          : it->dump());
    } else {
        const std::string single = StrOrNum(j, "allowance");
        if (!single.empty()) res.balance.allowances.emplace_back(std::string(), single);
    }
    res.balance.valid = true;
    res.ok = true;
    return res;
}

bool ClobGateway::IsOwnDepositWallet(std::string_view wallet) {
    // Computed once (two CREATE2) and then compared as strings.
    if (dw_owner_ != signer_address_) {
        dw_owner_ = signer_address_;
        if (!DepositWalletBeacon(signer_address_, &dw_beacon_)) dw_beacon_.clear();
        if (!DepositWalletUups(signer_address_, &dw_uups_)) dw_uups_.clear();
    }
    return (!dw_beacon_.empty() && EqualsNoCase(wallet, dw_beacon_)) ||
           (!dw_uups_.empty() && EqualsNoCase(wallet, dw_uups_));
}

ClobResult ClobGateway::GetBalanceAllowanceUpdate() {
    const std::uint64_t t0 = NowUs();
    ClobResult res;
    if (!creds_.complete()) {
        res.error = "incomplete credentials";
        return res;
    }
    // Parameters in the order of build_update_balance_allowance_request
    // (polymarket-client 0.24.0). COLLATERAL only: the pUSD after the wrap.
    std::string q;
    char st[4];
    const auto r = std::to_chars(st, st + sizeof st, static_cast<unsigned>(signature_type_));
    AddParam(&q, "asset_type", "COLLATERAL");
    AddParam(&q, "signature_type", std::string_view(st, static_cast<std::size_t>(r.ptr - st)));
    res = SendEx("GET", kPathBalanceAllowanceUpdate, q, std::string(), true, t0, std::move(res));
    if (!Delivered2(res)) {
        if (res.error.empty())
            res.error = "/balance-allowance/update: HTTP " + std::to_string(res.http_status) + " " +
                        res.raw_response.substr(0, 200);
        else
            res.error = "/balance-allowance/update: " + res.error;
        return res;
    }
    // The update body does not carry the balance: it is read again.
    ClobResult b = GetBalanceAllowance(false, "");
    b.latency_us = NowUs() - t0;
    if (!b.ok && !b.error.empty()) b.error = "after the update: " + b.error;
    return b;
}

ClobResult ClobGateway::GetRateLimitTier() {
    const std::uint64_t t0 = NowUs();
    ClobResult res;
    if (!creds_.complete()) {
        res.error = "incomplete credentials";
        return res;
    }
    res = SendEx("GET", kPathRateLimitTier, {}, std::string(), true, t0, std::move(res));
    if (!Delivered2(res)) return res;
    const auto j = nlohmann::json::parse(res.raw_response, nullptr, false);
    if (j.is_discarded() || !j.is_object()) {
        res.error = "rate-limit-tier response: invalid JSON";
        return res;
    }
    RateTier& t = res.tier;
    t.tier = StrField(j, "tier");
    const auto det = j.find("tier_details");
    if (t.tier.empty() || det == j.end() || !det->is_object()) {
        res.error = "rate-limit-tier response: missing tier or tier_details";
        return res;
    }
    t.period_days = U32Field(j, "period");
    const auto an = det->find("allow_negative");
    t.allow_negative = an != det->end() && an->is_boolean() && an->get<bool>();
    const auto mul = j.find("rate_limit_multiplier");
    if (mul != j.end() && mul->is_number()) t.multiplier = mul->get<double>();
    const auto eff = j.find("effective_limits");
    const nlohmann::json& lim = (eff != j.end() && eff->is_object()) ? *eff : *det;
    t.effective = (&lim != &*det);
    t.order_rate_per_sec = U32Field(lim, "order_rate_per_sec");
    t.order_burst = U32Field(lim, "order_burst");
    t.cancel_rate_per_sec = U32Field(lim, "cancel_rate_per_sec");
    t.cancel_burst = U32Field(lim, "cancel_burst");
    t.valid = true;
    res.status = t.tier;
    res.ok = true;
    return res;
}

namespace {
bool IsIsoDate(std::string_view d) noexcept {
    if (d.size() != 10 || d[4] != '-' || d[7] != '-') return false;
    for (std::size_t i = 0; i < d.size(); ++i)
        if (i != 4 && i != 7 && (d[i] < '0' || d[i] > '9')) return false;
    return true;
}
double JsonDouble(const nlohmann::json& j, const char* k, bool* ok) {
    const auto it = j.find(k);
    *ok = false;
    if (it == j.end()) return 0;
    if (it->is_number()) {
        *ok = true;
        return it->get<double>();
    }
    if (it->is_string()) {   // tolerated: numbers as strings
        const std::string& s = it->get_ref<const std::string&>();
        char* end = nullptr;
        const double v = std::strtod(s.c_str(), &end);
        *ok = !s.empty() && end == s.c_str() + s.size();
        return v;
    }
    return 0;
}
}  // namespace

ClobResult ClobGateway::GetRewardEarnings(std::string_view date, std::string_view maker_address, bool send_sig_type) {
    const std::uint64_t t0 = NowUs();
    ClobResult res;
    if (!IsIsoDate(date)) {
        res.error = "date: YYYY-MM-DD required";
        return res;
    }
    if (!maker_address.empty() && !SafeId(maker_address)) {
        res.error = "invalid maker_address";
        return res;
    }
    if (!creds_.complete()) {
        res.error = "incomplete credentials";
        return res;
    }
    char st[4];
    const auto r = std::to_chars(st, st + sizeof st, static_cast<unsigned>(signature_type_));
    std::vector<RewardEarning> all;
    std::string cursor = kInitialCursor;
    for (std::size_t page = 0;; ++page) {
        if (page >= kMaxOrderPages) {
            res.error = "/rewards/user: over " + std::to_string(kMaxOrderPages) + " pages";
            return res;
        }
        std::string q;
        AddParam(&q, "date", date);
        if (send_sig_type) AddParam(&q, "signature_type", std::string_view(st, static_cast<std::size_t>(r.ptr - st)));
        if (!maker_address.empty()) AddParam(&q, "maker_address", maker_address);
        if (page > 0) AddParam(&q, "next_cursor", cursor);
        res = SendEx("GET", kPathRewardsUser, q, std::string(), true, t0, ClobResult{});
        if (!Delivered2(res)) {
            if (res.error.empty())
                res.error = "/rewards/user: HTTP " + std::to_string(res.http_status) + " " + res.raw_response.substr(0, 160);
            return res;
        }
        const auto j = nlohmann::json::parse(res.raw_response, nullptr, false);
        const auto d = j.is_object() ? j.find("data") : j.end();
        if (j.is_discarded() || !j.is_object() || d == j.end() || !d->is_array()) {
            res.error = "/rewards/user response: {data[], next_cursor} required";
            return res;
        }
        for (const auto& e : *d) {
            if (!e.is_object()) continue;
            RewardEarning x;
            bool ok_e = false;
            x.condition_id = StrField(e, "condition_id");
            x.earnings = JsonDouble(e, "earnings", &ok_e);
            if (x.condition_id.empty() || !ok_e) {
                res.error = "/rewards/user response: entry without condition_id/earnings";
                return res;
            }
            x.date = StrField(e, "date");
            x.asset_address = StrField(e, "asset_address");
            x.maker_address = StrField(e, "maker_address");
            x.asset_rate = JsonDouble(e, "asset_rate", &x.has_rate);
            all.push_back(std::move(x));
        }
        const std::string next = StrField(j, "next_cursor");
        if (next.empty() || next == kEndCursor) break;
        if (next == cursor) {
            res.error = "/rewards/user: next_cursor does not advance";
            return res;
        }
        cursor = next;
    }
    res.earnings = std::move(all);
    res.ok = true;
    return res;
}

ClobResult ClobGateway::GetRewardPercentages(std::string_view maker_address, bool send_sig_type) {
    const std::uint64_t t0 = NowUs();
    ClobResult res;
    if (!maker_address.empty() && !SafeId(maker_address)) {
        res.error = "invalid maker_address";
        return res;
    }
    if (!creds_.complete()) {
        res.error = "incomplete credentials";
        return res;
    }
    std::string q;
    char st[4];
    const auto r = std::to_chars(st, st + sizeof st, static_cast<unsigned>(signature_type_));
    if (send_sig_type) AddParam(&q, "signature_type", std::string_view(st, static_cast<std::size_t>(r.ptr - st)));
    if (!maker_address.empty()) AddParam(&q, "maker_address", maker_address);
    res = SendEx("GET", kPathRewardsUserPct, q, std::string(), true, t0, std::move(res));
    if (!Delivered2(res)) {
        if (res.error.empty())
            res.error = "/rewards/user/percentages: HTTP " + std::to_string(res.http_status) + " " +
                        res.raw_response.substr(0, 160);
        return res;
    }
    const auto j = nlohmann::json::parse(res.raw_response, nullptr, false);
    if (j.is_discarded() || !j.is_object()) {
        res.error = "/rewards/user/percentages response: map condition_id -> percentage required";
        return res;
    }
    for (auto it = j.begin(); it != j.end(); ++it) {
        double v = 0;
        if (it->is_number()) {
            v = it->get<double>();
        } else {
            res.error = "/rewards/user/percentages response: non-numeric value for " + it.key();
            return res;
        }
        res.reward_pct.emplace_back(it.key(), v);
    }
    res.ok = true;
    return res;
}

namespace {
// Routes Send through TransportEx for the duration of an *Ex call.
struct RouteEx {
    bool* flag;
    explicit RouteEx(bool* f) noexcept : flag(f) { *flag = true; }
    ~RouteEx() { *flag = false; }
};
}  // namespace

ClobResult ClobGateway::PlaceOrderEx(const Order& o, Exchange ex, const std::uint8_t key[32],
                                     const OrderOptions& opt) {
    RouteEx g(&route_ex_);
    return PlaceOrders(&o, 1, ex, key, opt);
}

ClobResult ClobGateway::PlaceOrdersEx(const Order* o, std::size_t n, Exchange ex,
                                      const std::uint8_t key[32], const OrderOptions& opt) {
    RouteEx g(&route_ex_);
    return PlaceOrders(o, n, ex, key, opt);
}

ClobResult ClobGateway::CancelOrderEx(std::string_view order_id) {
    RouteEx g(&route_ex_);
    return CancelOrder(order_id);
}

}  // namespace pm
