// ===========================================================================
//  auth.cpp
//  L1 (ClobAuth EIP-712) and L2 (HMAC) authentication for the Polymarket
//  CLOB. See auth.hpp for the overview. ComputeClobAuthDigest makes zero
//  allocations; the rest runs only at startup or once per authenticated
//  request.
// ===========================================================================
#include "auth.hpp"

#include <openssl/crypto.h>  // OPENSSL_cleanse
#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <charconv>
#include <chrono>
#include <cstring>
#include <nlohmann/json.hpp>
#include <vector>

namespace pm {
namespace crypto = polymarket::crypto;

namespace {

constexpr char kDomainType[] = "EIP712Domain(string name,string version,uint256 chainId)";
constexpr char kDomainName[] = "ClobAuthDomain";
constexpr char kDomainVersion[] = "1";
constexpr char kClobAuthType[] =
    "ClobAuth(address address,string timestamp,uint256 nonce,string message)";

Hash256 DomainSeparator(std::uint64_t chain_id) noexcept {
    // Four words: no verifyingContract. With the Order domain (5 words) the
    // digest would change and the CLOB would answer 401.
    std::uint8_t dom[4 * 32];
    abi::PutString(dom, kDomainType);
    abi::PutString(dom + 32, kDomainName);
    abi::PutString(dom + 64, kDomainVersion);
    abi::PutUint64(dom + 96, chain_id);
    return crypto::Keccak256(dom, sizeof(dom));
}

struct ClobAuthConstants {
    Hash256 typehash;
    Hash256 domain_polygon;
};

// Function-local static: initialized once, thread-safe, then read-only.
const ClobAuthConstants& Constants() noexcept {
    static const ClobAuthConstants c = [] {
        ClobAuthConstants k;
        k.typehash = crypto::Keccak256(reinterpret_cast<const std::uint8_t*>(kClobAuthType),
                                       sizeof(kClobAuthType) - 1);
        k.domain_polygon = DomainSeparator(kPolygonChainId);
        return k;
    }();
    return c;
}

bool IsDecimal(std::string_view s) noexcept {
    if (s.empty()) return false;
    for (const char c : s)
        if (c < '0' || c > '9') return false;
    return true;
}

bool DigestImpl(const ClobAuth& a, const Hash256& domain, Hash256* digest,
                const char** error) noexcept {
    const auto fail = [error](const char* e) noexcept {
        if (error) *error = e;
        return false;
    };
    std::uint8_t addr[20], nonce[32];
    if (!abi::ParseAddress(a.address, addr))
        return fail("invalid address (need 0x + 40 hex)");
    if (!IsDecimal(a.timestamp)) return fail("timestamp: unix seconds in decimal required");
    if (a.nonce.empty() || !abi::ParseUint256(a.nonce, nonce))
        return fail("nonce: invalid uint256");

    std::uint8_t buf[5 * 32];
    std::memcpy(buf, Constants().typehash.data(), 32);
    abi::PutAddress(buf + 32, addr);
    abi::PutString(buf + 64, a.timestamp);  // string -> keccak of the bytes
    abi::PutUint256(buf + 96, nonce);
    abi::PutString(buf + 128, a.message);
    const Hash256 sh = crypto::Keccak256(buf, sizeof(buf));

    std::uint8_t pre[2 + 32 + 32];
    pre[0] = 0x19;
    pre[1] = 0x01;
    std::memcpy(pre + 2, domain.data(), 32);
    std::memcpy(pre + 34, sh.data(), 32);
    if (digest) *digest = crypto::Keccak256(pre, sizeof(pre));
    return true;
}

void SignImpl(const ClobAuth& a, const Hash256& domain, const std::uint8_t key[32],
              OrderResult* out) noexcept {
    if (out == nullptr) return;
    out->ok = false;
    out->v = 0;
    out->r.clear();
    out->s.clear();
    out->digest_hex.clear();
    out->error.clear();

    Hash256 digest{};
    const char* err = nullptr;
    if (!DigestImpl(a, domain, &digest, &err)) {
        out->error = err;
        return;
    }
    out->digest_hex = crypto::ToHex(digest, true);
    crypto::Signature sig = crypto::SignDigestRaw(key, digest);
    if (!sig.ok) {
        out->error = std::move(sig.error);
        return;
    }
    if (sig.v != 27 && sig.v != 28) {
        out->error = "recovery id >= 2: signature not usable on Ethereum";
        return;
    }
    out->r = std::move(sig.r);
    out->s = std::move(sig.s);
    out->v = sig.v;
    out->ok = true;
}

std::string U64ToString(std::uint64_t v) {
    char buf[24];
    const auto res = std::to_chars(buf, buf + sizeof(buf), v);
    return std::string(buf, res.ptr);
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

// EIP-55 address of the raw key. The temporary hex copy of the key is
// zeroed.
bool AddressOfKey(const std::uint8_t key[32], std::string* addr, std::string* err) {
    std::string hex = crypto::ToHex(key, 32, true);
    const bool ok = crypto::DeriveAddress(hex, addr, err);
    OPENSSL_cleanse(hex.data(), hex.size());
    return ok;
}

// Readable error message from a non-2xx HTTP response.
std::string HttpError(const char* what, long status, const std::string& body) {
    std::string msg = std::string(what) + ": HTTP " + U64ToString(static_cast<std::uint64_t>(
                                                         status < 0 ? 0 : status));
    const auto j = nlohmann::json::parse(body, nullptr, false);
    if (!j.is_discarded() && j.is_object()) {
        const auto it = j.find("error");
        if (it != j.end() && it->is_string()) return msg + " - " + it->get<std::string>();
    }
    if (!body.empty()) msg += " - " + body.substr(0, 200);
    return msg;
}

AuthResult L1Request(Transport t, std::string_view host, const char* method, const char* path,
                     const std::string& signer_address, const std::uint8_t key[32],
                     std::uint64_t nonce, const std::string& message) {
    AuthResult res;
    if (t == nullptr) {
        res.error = "transport not set";
        return res;
    }
    while (!host.empty() && host.back() == '/') host.remove_suffix(1);
    if (host.empty()) {
        res.error = "empty host";
        return res;
    }

    std::map<std::string, std::string> headers;
    if (!BuildL1Headers(signer_address, key, nonce, message, std::string(), &headers,
                        &res.error))
        return res;

    std::string url(host);
    url += path;
    const int rc = t(url, method, std::string(), headers, &res.raw_response, &res.http_status);
    if (rc != 0) {
        res.error = std::string(path) + ": transport error (code " +
                    U64ToString(static_cast<std::uint64_t>(rc < 0 ? -rc : rc)) + ")";
        return res;
    }
    if (res.http_status < 200 || res.http_status >= 300) {
        res.error = HttpError(path, res.http_status, res.raw_response);
        return res;
    }
    if (!ParseCredentials(res.raw_response, &res.creds, &res.error)) return res;
    res.ok = true;
    return res;
}

}  // namespace

// ---------------------------------------------------------------------------
//  HMAC
// ---------------------------------------------------------------------------
bool HmacSha256(const std::uint8_t* key, std::size_t key_len, const std::uint8_t* data,
                std::size_t data_len, std::uint8_t out[32]) noexcept {
    static const std::uint8_t kEmpty = 0;
    unsigned int len = 32;
    const unsigned char* r =
        HMAC(EVP_sha256(), key ? key : &kEmpty, static_cast<int>(key_len),
             data ? data : &kEmpty, data_len, out, &len);
    if (r == nullptr || len != 32) {
        std::memset(out, 0, 32);
        return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
//  ClobAuth
// ---------------------------------------------------------------------------
bool ComputeClobAuthDigest(const ClobAuth& a, Hash256* digest, const char** error) noexcept {
    return DigestImpl(a, Constants().domain_polygon, digest, error);
}

bool ComputeClobAuthDigestForChain(const ClobAuth& a, std::uint64_t chain_id, Hash256* digest,
                                   const char** error) noexcept {
    return DigestImpl(a, DomainSeparator(chain_id), digest, error);
}

void SignClobAuth(const ClobAuth& a, const std::uint8_t key[32], OrderResult* out) noexcept {
    SignImpl(a, Constants().domain_polygon, key, out);
}

void SignClobAuthForChain(const ClobAuth& a, std::uint64_t chain_id,
                          const std::uint8_t key[32], OrderResult* out) noexcept {
    SignImpl(a, DomainSeparator(chain_id), key, out);
}

// ---------------------------------------------------------------------------
//  L1
// ---------------------------------------------------------------------------
std::string UnixSecondsNow() {
    const auto s = std::chrono::duration_cast<std::chrono::seconds>(
                       std::chrono::system_clock::now().time_since_epoch())
                       .count();
    return U64ToString(static_cast<std::uint64_t>(s < 0 ? 0 : s));
}

bool BuildL1Headers(const std::string& signer_address, const std::uint8_t key[32],
                    std::uint64_t nonce, const std::string& message, std::string timestamp,
                    std::map<std::string, std::string>* out, std::string* error) {
    const auto fail = [error](std::string e) {
        if (error) *error = std::move(e);
        return false;
    };
    if (out == nullptr) return fail("null output");
    std::uint8_t tmp[20];
    if (!abi::ParseAddress(signer_address, tmp))
        return fail("invalid signer address (need 0x + 40 hex)");

    std::string addr, err;
    if (!AddressOfKey(key, &addr, &err)) return fail("key: " + err);
    if (!EqualsNoCase(addr, signer_address))
        return fail("the key matches " + addr + ", not " + signer_address);

    if (timestamp.empty()) timestamp = UnixSecondsNow();
    ClobAuth a{addr, timestamp, U64ToString(nonce), message};
    OrderResult sig;
    SignClobAuth(a, key, &sig);
    std::string sig_hex;
    if (!sig.ok || !SignatureHex(sig, &sig_hex)) return fail("ClobAuth signature: " + sig.error);

    out->clear();
    (*out)["POLY_ADDRESS"] = addr;  // EIP-55, like the SDK's signer.address()
    (*out)["POLY_SIGNATURE"] = std::move(sig_hex);
    (*out)["POLY_TIMESTAMP"] = std::move(a.timestamp);
    (*out)["POLY_NONCE"] = std::move(a.nonce);
    return true;
}

AuthResult DeriveApiKey(Transport t, std::string_view host, const std::string& signer_address,
                        const std::uint8_t key[32], std::uint64_t nonce,
                        const std::string& message) {
    return L1Request(t, host, "GET", kPathDeriveApiKey, signer_address, key, nonce, message);
}

AuthResult CreateApiKey(Transport t, std::string_view host, const std::string& signer_address,
                        const std::uint8_t key[32], std::uint64_t nonce,
                        const std::string& message) {
    return L1Request(t, host, "POST", kPathCreateApiKey, signer_address, key, nonce, message);
}

bool ParseCredentials(std::string_view json, Credentials* out, std::string* error) {
    const auto fail = [error](const char* e) {
        if (error) *error = e;
        return false;
    };
    if (out == nullptr) return fail("null output");
    // exception-free parse: invalid input -> "discarded" value.
    const auto j = nlohmann::json::parse(json.begin(), json.end(), nullptr, false);
    if (j.is_discarded() || !j.is_object()) return fail("credentials response: invalid JSON");

    const auto get = [&j](const char* k, std::string* dst) {
        const auto it = j.find(k);
        if (it == j.end() || !it->is_string()) return false;
        *dst = it->get<std::string>();
        return !dst->empty();
    };
    Credentials c;
    if (!get("apiKey", &c.api_key)) return fail("credentials response: missing apiKey");
    if (!get("secret", &c.secret)) return fail("credentials response: missing secret");
    if (!get("passphrase", &c.passphrase))
        return fail("credentials response: missing passphrase");
    // A secret that does not decode would break every L2 signature: better to
    // find out now.
    std::vector<std::uint8_t> raw;
    const bool decodes = Base64Decode(c.secret, &raw) && !raw.empty();
    if (!raw.empty()) OPENSSL_cleanse(raw.data(), raw.size());
    if (!decodes) return fail("credentials response: secret is not valid base64");
    *out = std::move(c);
    return true;
}

// ---------------------------------------------------------------------------
//  L2
// ---------------------------------------------------------------------------
bool BuildL2Headers(const Credentials& creds, std::string_view address,
                    std::string_view method, std::string_view path, std::string_view body,
                    std::string timestamp, L2Headers* out, std::string* error) {
    const auto fail = [error](const char* e) {
        if (error) *error = e;
        return false;
    };
    if (out == nullptr) return fail("null output");
    if (!creds.complete()) return fail("incomplete credentials (apiKey/secret)");
    if (creds.passphrase.empty()) return fail("incomplete credentials (passphrase)");
    std::uint8_t tmp[20];
    if (!abi::ParseAddress(address, tmp)) return fail("invalid address (need 0x + 40 hex)");
    if (method.empty()) return fail("empty method");
    for (const char c : method)
        if (c < 'A' || c > 'Z') return fail("method must be UPPERCASE (GET/POST/DELETE)");
    if (path.empty() || path[0] != '/') return fail("path must start with '/' (no host)");
    if (timestamp.empty()) timestamp = UnixSecondsNow();
    if (!IsDecimal(timestamp)) return fail("timestamp: unix seconds in decimal required");

    std::vector<std::uint8_t> secret;
    if (!Base64Decode(creds.secret, &secret) || secret.empty())
        return fail("secret is not valid base64");

    std::string msg;
    msg.reserve(timestamp.size() + method.size() + path.size() + body.size());
    msg.append(timestamp).append(method).append(path).append(body);

    std::uint8_t mac[32];
    const bool ok = HmacSha256(secret.data(), secret.size(),
                               reinterpret_cast<const std::uint8_t*>(msg.data()), msg.size(), mac);
    OPENSSL_cleanse(secret.data(), secret.size());
    if (!ok) return fail("HMAC-SHA256 failed (OpenSSL)");

    out->address.assign(address);
    out->api_key = creds.api_key;
    out->passphrase = creds.passphrase;
    out->signature = Base64UrlEncode(mac, sizeof(mac));
    out->timestamp = std::move(timestamp);
    OPENSSL_cleanse(mac, sizeof(mac));
    return true;
}

void L2HeadersToMap(const L2Headers& h, std::map<std::string, std::string>* out) {
    if (out == nullptr) return;
    out->clear();
    (*out)["POLY_ADDRESS"] = h.address;
    (*out)["POLY_SIGNATURE"] = h.signature;
    (*out)["POLY_TIMESTAMP"] = h.timestamp;
    (*out)["POLY_API_KEY"] = h.api_key;
    (*out)["POLY_PASSPHRASE"] = h.passphrase;
}

}  // namespace pm
