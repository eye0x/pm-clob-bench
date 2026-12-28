// ===========================================================================
//  auth_selftest.cpp
//  OFFLINE tests of authentication (base64, HMAC, ClobAuth, L1/L2 auth).
//  No network: the HTTP transport is a fake that records the request.
//  Prints "ALL OK" or "FAIL: <reason>" for every failed check; exit code 1
//  if anything failed.
//
//  References:
//   1. official py-clob-client tests (0.34.6): ClobAuth signature on Amoy
//      (ts 10000000, nonce 23) and HMAC signature ("ZwAdJKvo...");
//   2. ClobAuth vector on Polygon from the NautilusTrader tests (parity with
//      py_clob_client_v2);
//   3. values computed separately with Python's eth-account / hmac;
//   4. well-known HMAC-SHA256 vectors (RFC 4231 case 1 and "quick brown fox").
//  Key: Hardhat #0, public, test only.
// ===========================================================================
#include "auth.hpp"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <string>
#include <vector>

// Allocation counter (as in order_selftest.cpp): checks that
// ComputeClobAuthDigest makes zero allocations.
namespace {
std::atomic<std::size_t> g_allocs{0};
}
// GCC with sanitizers reports free() on operator new memory: a false
// positive, here new and delete are replaced together on malloc/free.
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmismatched-new-delete"
void* operator new(std::size_t n) {
    g_allocs.fetch_add(1, std::memory_order_relaxed);
    if (void* p = std::malloc(n ? n : 1)) return p;
    throw std::bad_alloc();
}
void* operator new[](std::size_t n) { return ::operator new(n); }
void operator delete(void* p) noexcept { std::free(p); }
void operator delete[](void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { std::free(p); }
void operator delete[](void* p, std::size_t) noexcept { std::free(p); }
#pragma GCC diagnostic pop

namespace {

namespace crypto = polymarket::crypto;

int g_fail = 0;

void Check(bool cond, const std::string& what) {
    if (!cond) {
        std::printf("FAIL: %s\n", what.c_str());
        ++g_fail;
    }
}

void CheckEq(const std::string& got, const std::string& expected, const std::string& what) {
    if (got != expected) {
        std::printf("FAIL: %s\n      expected %s\n      got      %s\n", what.c_str(),
                    expected.c_str(), got.c_str());
        ++g_fail;
    }
}

void Section(const char* name, int fails_before) {
    std::printf("[%-14s] %s\n", name, g_fail == fails_before ? "ok" : "ERRORS");
}

bool Contains(const std::string& s, const char* needle) {
    return s.find(needle) != std::string::npos;
}

std::string Bytes(const std::vector<std::uint8_t>& v) { return std::string(v.begin(), v.end()); }
std::string Enc(std::string_view s) {
    return pm::Base64UrlEncode(reinterpret_cast<const std::uint8_t*>(s.data()), s.size());
}

constexpr char kKeyHex[] = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
constexpr char kAddr[] = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
constexpr char kKHalfN[] = "0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0";
std::uint8_t g_key[32];

// Test secret: bytes 200..231, contains '-' and '_' in URL-safe base64.
constexpr char kSecret[] = "yMnKy8zNzs_Q0dLT1NXW19jZ2tvc3d7f4OHi4-Tl5uc=";

// ===========================================================================
void TestBase64() {
    const int f0 = g_fail;
    std::vector<std::uint8_t> v;
    struct D { const char* in; const char* out; } ok_cases[] = {
        {"Zm9v", "foo"},  {"Zm8=", "fo"},      {"Zm8", "fo"},          {"Zg==", "f"},
        {"Zg", "f"},      {"", ""},            {"Zm9vYmFy", "foobar"}, {"Zm9vYmE=", "fooba"},
    };
    for (const auto& c : ok_cases) {
        const bool ok = pm::Base64Decode(c.in, &v);
        Check(ok, std::string("Base64Decode rejects \"") + c.in + "\"");
        if (ok) CheckEq(Bytes(v), c.out, std::string("Base64Decode ") + c.in);
    }
    for (const char* s : {"-_8=", "-_8", "+/8=", "+/8"}) {
        Check(pm::Base64Decode(s, &v) && v.size() == 2 && v[0] == 0xfb && v[1] == 0xff,
              std::string("Base64Decode ") + s + " -> fb ff");
    }
    const char* bad[] = {"Zm9v=", "Z", "Zm9vZ", "Zm9v====", "Zg=", "Zm9v==", "Zm 9v", "Zm9v\n",
                         "Zm9v!", "Zg=a", "====", "="};
    for (const char* b : bad) {
        const bool ok = pm::Base64Decode(b, &v);
        Check(!ok && v.empty(), std::string("Base64Decode accepts invalid input: ") + b);
    }

    struct E { const char* in; const char* out; } enc[] = {
        {"", ""},         {"f", "Zg=="},         {"fo", "Zm8="},        {"foo", "Zm9v"},
        {"foob", "Zm9vYg=="}, {"fooba", "Zm9vYmE="}, {"foobar", "Zm9vYmFy"},
    };
    for (const auto& e : enc) CheckEq(Enc(e.in), e.out, std::string("Base64UrlEncode ") + e.in);
    const std::uint8_t fbff[] = {0xfb, 0xff};
    CheckEq(pm::Base64UrlEncode(fbff, 2), "-_8=", "Base64UrlEncode fb ff (alphabet -_)");

    // Round trip over all lengths 0..64 and all byte values.
    std::vector<std::uint8_t> data;
    for (int len = 0; len <= 64; ++len) {
        data.assign(static_cast<std::size_t>(len), 0);
        for (int i = 0; i < len; ++i) data[i] = static_cast<std::uint8_t>(i * 37 + len * 11);
        const std::string e = pm::Base64UrlEncode(data.data(), data.size());
        if (!pm::Base64Decode(e, &v) || v != data) {
            Check(false, "Base64 round trip, length " + std::to_string(len));
            break;
        }
    }
    Section("base64", f0);
}

void TestHmac() {
    const int f0 = g_fail;
    std::uint8_t mac[32];
    const std::string fox = "The quick brown fox jumps over the lazy dog";
    Check(pm::HmacSha256(reinterpret_cast<const std::uint8_t*>("key"), 3,
                         reinterpret_cast<const std::uint8_t*>(fox.data()), fox.size(), mac),
          "HmacSha256 failed");
    CheckEq(crypto::ToHex(mac, 32, false),
            "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8",
            "HMAC-SHA256 key/quick brown fox");
    // RFC 4231, case 1: key 20 x 0x0b, data "Hi There".
    std::uint8_t k[20];
    std::memset(k, 0x0b, sizeof(k));
    pm::HmacSha256(k, sizeof(k), reinterpret_cast<const std::uint8_t*>("Hi There"), 8, mac);
    CheckEq(crypto::ToHex(mac, 32, false),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            "HMAC-SHA256 RFC 4231 case 1");

    // Official py-clob-client vector (tests/signing/test_hmac.py): same formula
    // as the L2 POLY_SIGNATURE. The method "test-sign" is not an HTTP verb, so
    // the message is composed by hand here (BuildL2Headers would reject it).
    std::vector<std::uint8_t> sec;
    Check(pm::Base64Decode("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", &sec), "secret SDK");
    const std::string msg = std::string("1000000") + "test-sign" + "/orders" + "{\"hash\": \"0x123\"}";
    pm::HmacSha256(sec.data(), sec.size(), reinterpret_cast<const std::uint8_t*>(msg.data()),
                   msg.size(), mac);
    CheckEq(pm::Base64UrlEncode(mac, 32), "ZwAdJKvoYRlEKDkNMwd5BuwNNtg93kNaR_oU2HrfVvc=",
            "official py-clob-client HMAC");
    Section("hmac", f0);
}

pm::ClobAuth Auth(const char* ts, const char* nonce) {
    return pm::ClobAuth{kAddr, ts, nonce, pm::kClobAuthMessage};
}

std::string SigHex(const pm::OrderResult& r) {
    std::string s;
    if (!pm::SignatureHex(r, &s)) return "<invalid signature: " + r.error + ">";
    return s;
}

void TestClobAuth() {
    const int f0 = g_fail;
    pm::Hash256 d{};

    // Polygon digest with fixed values: eth-account reference.
    Check(pm::ComputeClobAuthDigest(Auth("1765900000", "0"), &d), "ComputeClobAuthDigest");
    CheckEq(crypto::ToHex(d), "0x42c6d8279a07867076cfd3cd43aecdf2e95382560fa14a9342e9aa58d63ceb3d",
            "digest ClobAuth Polygon");
    // Same message, but with a domain THAT HAD a verifyingContract (0x0):
    // eth-account gives 0x815f0313..; ours must be different.
    Check(crypto::ToHex(d) !=
              "0x815f0313ab0c1b31a11b5d26844437c03b2e7081fbac0765d1cb1eeb500396c6",
          "the ClobAuth domain seems to include verifyingContract");
    // Lower-case address: same bytes, same digest.
    pm::ClobAuth low = Auth("1765900000", "0");
    low.address = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266";
    pm::Hash256 d2{};
    Check(pm::ComputeClobAuthDigest(low, &d2) && d2 == d, "lower-case address changes the digest");

    pm::OrderResult r;
    pm::SignClobAuth(Auth("1765900000", "0"), g_key, &r);
    CheckEq(SigHex(r),
            "0x5483c962e1e5bda69426c2581a4a7ad2461befe42174bf16d866026edd4a8b68"
            "760547e3e8a20bccf0bc8bb5fe1b2ba6bb61ead4f7edd01b6b107722daaf418c1c",
            "ClobAuth signature on Polygon (eth-account)");

    // OFFICIAL py-clob-client vector: Amoy (80002), ts 10000000, nonce 23.
    pm::SignClobAuthForChain(Auth("10000000", "23"), 80002, g_key, &r);
    CheckEq(r.digest_hex, "0x8f442df8073c9cf2e36d7b20ca9d64d1a9352e982cc82a293b7de2df57920610",
            "digest ClobAuth Amoy");
    CheckEq(SigHex(r),
            "0xf62319a987514da40e57e2f4d7529f7bac38f0355bd88bb5adbb3768d80de6c1"
            "682518e0af677d5260366425f4361e7b70c25ae232aff0ab2331e2b164a1aedc1b",
            "official py-clob-client ClobAuth signature (Amoy)");
    // Same values on Polygon: NautilusTrader test vector.
    pm::SignClobAuth(Auth("10000000", "23"), g_key, &r);
    CheckEq(SigHex(r),
            "0x1a7118db6100dfd8efd102be36f472b59475dcac56eb4c9a2a94748d3655ba7c"
            "3c89deb8c19ee79eceb0a531122fbfbe88ed118034f9d8212e2b725e7b296b9d1c",
            "ClobAuth signature on Polygon (NautilusTrader)");
    pm::Hash256 d137{}, dfc{};
    pm::ComputeClobAuthDigest(Auth("10000000", "23"), &d137);
    pm::ComputeClobAuthDigestForChain(Auth("10000000", "23"), 137, &dfc);
    Check(d137 == dfc, "precomputed domain != domain recomputed for 137");

    // Signature properties.
    pm::OrderResult a, b;
    pm::SignClobAuth(Auth("1765900000", "0"), g_key, &a);
    pm::SignClobAuth(Auth("1765900000", "0"), g_key, &b);
    Check(a.ok && b.ok && a.r == b.r && a.s == b.s && a.v == b.v, "non-deterministic signature");
    Check(a.s <= std::string(kKHalfN), "high s (EIP-2)");
    std::string sh;
    Check(pm::SignatureHex(a, &sh) && sh.size() == 2 + 130, "SignatureHex: not 65 bytes");

    // Errors.
    const char* err = nullptr;
    pm::ClobAuth bad = Auth("1765900000", "0");
    bad.address = "0x1234";
    Check(!pm::ComputeClobAuthDigest(bad, &d, &err) && err != nullptr, "invalid address accepted");
    bad = Auth("17659x0000", "0");
    Check(!pm::ComputeClobAuthDigest(bad, &d, &err), "non-decimal timestamp accepted");
    bad = Auth("1765900000", "");
    Check(!pm::ComputeClobAuthDigest(bad, &d, &err), "empty nonce accepted");
    bad.nonce = "115792089237316195423570985008687907853269984665640564039457584007913129639936";
    Check(!pm::ComputeClobAuthDigest(bad, &d, &err), "nonce >= 2^256 accepted");
    pm::SignClobAuth(bad, g_key, &r);
    Check(!r.ok && !r.error.empty() && r.r.empty(), "SignClobAuth with invalid input");

    // Zero allocations.
    const pm::ClobAuth fixed = Auth("1765900000", "0");
    pm::ComputeClobAuthDigest(fixed, &d);  // initializes the constants
    const std::size_t before = g_allocs.load();
    for (int i = 0; i < 1000; ++i) pm::ComputeClobAuthDigest(fixed, &d);
    // Read the counter BEFORE building the Check message (std::string): the
    // evaluation order of the arguments is unspecified.
    const std::size_t allocs = g_allocs.load() - before;
    Check(allocs == 0, "ComputeClobAuthDigest allocates on the heap");
    Section("clobauth", f0);
}

// --- fake transport ----------------------------------------------------------
struct FakeCall {
    int calls = 0;
    std::string url, method, body;
    std::map<std::string, std::string> headers;
    // response to return
    int rc = 0;
    long status = 200;
    std::string response;
};
FakeCall g_fake;

int FakeTransport(const std::string& url, const std::string& method, const std::string& body,
                  const std::map<std::string, std::string>& headers, std::string* out_body,
                  long* out_status) {
    ++g_fake.calls;
    g_fake.url = url;
    g_fake.method = method;
    g_fake.body = body;
    g_fake.headers = headers;
    if (g_fake.rc != 0) return g_fake.rc;
    *out_body = g_fake.response;
    *out_status = g_fake.status;
    return 0;
}

void ResetFake(long status, const std::string& response, int rc = 0) {
    g_fake = FakeCall{};
    g_fake.status = status;
    g_fake.response = response;
    g_fake.rc = rc;
}

const std::string kCredsJson =
    std::string("{\"apiKey\":\"11111111-2222-3333-4444-555555555555\",\"secret\":\"") + kSecret +
    "\",\"passphrase\":\"pass-phrase-xyz\"}";

// Checks an L1 request recorded by the fake transport.
void CheckL1Request(const char* label, const char* url, const char* method) {
    const std::string l = label;
    Check(g_fake.calls == 1, l + ": transport called " + std::to_string(g_fake.calls) + " times");
    CheckEq(g_fake.url, url, l + ": URL");
    CheckEq(g_fake.method, method, l + ": method");
    Check(g_fake.body.empty(), l + ": body not empty");
    Check(g_fake.headers.size() == 4, l + ": exactly 4 headers expected");
    const auto& h = g_fake.headers;
    const auto get = [&h](const char* k) {
        const auto it = h.find(k);
        return it == h.end() ? std::string("<missing>") : it->second;
    };
    CheckEq(get("POLY_ADDRESS"), kAddr, l + ": POLY_ADDRESS");
    CheckEq(get("POLY_NONCE"), "0", l + ": POLY_NONCE");
    const std::string ts = get("POLY_TIMESTAMP");
    const long long now = std::atoll(pm::UnixSecondsNow().c_str());
    const long long got = std::atoll(ts.c_str());
    Check(got > 0 && std::llabs(now - got) <= 5, l + ": POLY_TIMESTAMP is not 'now': " + ts);
    // The signature must be the ClobAuth one with THAT timestamp and the official values.
    pm::OrderResult r;
    pm::SignClobAuth(pm::ClobAuth{kAddr, ts, "0", pm::kClobAuthMessage}, g_key, &r);
    CheckEq(get("POLY_SIGNATURE"), SigHex(r), l + ": POLY_SIGNATURE");
}

void TestL1() {
    const int f0 = g_fail;
    const std::string host = "https://clob.polymarket.com/";  // the trailing '/' must be removed

    ResetFake(200, kCredsJson);
    pm::AuthResult a = pm::DeriveApiKey(FakeTransport, host, kAddr, g_key, pm::kClobAuthNonce,
                                        pm::kClobAuthMessage);
    Check(a.ok, "DeriveApiKey: " + a.error);
    CheckL1Request("derive", "https://clob.polymarket.com/auth/derive-api-key", "GET");
    CheckEq(a.creds.api_key, "11111111-2222-3333-4444-555555555555", "derive: apiKey");
    CheckEq(a.creds.secret, kSecret, "derive: secret");
    CheckEq(a.creds.passphrase, "pass-phrase-xyz", "derive: passphrase");
    Check(a.http_status == 200 && a.raw_response == kCredsJson, "derive: status/raw");

    ResetFake(200, kCredsJson);
    a = pm::CreateApiKey(FakeTransport, "https://clob.polymarket.com", kAddr, g_key,
                         pm::kClobAuthNonce, pm::kClobAuthMessage);
    Check(a.ok && a.creds.complete(), "CreateApiKey: " + a.error);
    CheckL1Request("create", "https://clob.polymarket.com/auth/api-key", "POST");

    // Lower-case address: accepted, header in EIP-55 like the SDK.
    ResetFake(200, kCredsJson);
    a = pm::DeriveApiKey(FakeTransport, host, "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266",
                         g_key, 0, pm::kClobAuthMessage);
    Check(a.ok && g_fake.headers["POLY_ADDRESS"] == kAddr, "lower-case address -> EIP-55");

    // Errors.
    ResetFake(401, "{\"error\":\"Unauthorized/Invalid api key\"}");
    a = pm::DeriveApiKey(FakeTransport, host, kAddr, g_key, 0, pm::kClobAuthMessage);
    Check(!a.ok && a.http_status == 401 && Contains(a.error, "401") &&
              Contains(a.error, "Invalid api key"),
          "HTTP 401 not reported: " + a.error);
    ResetFake(200, "", 7);
    a = pm::DeriveApiKey(FakeTransport, host, kAddr, g_key, 0, pm::kClobAuthMessage);
    Check(!a.ok && Contains(a.error, "transport"), "transport error not reported");
    const char* bad_bodies[] = {
        "not json", "[]", "{\"apiKey\":\"k\",\"secret\":\"" "yMnK" "\"}",
        "{\"apiKey\":\"k\",\"secret\":\"%%%\",\"passphrase\":\"p\"}",
        "{\"apiKey\":7,\"secret\":\"yMnK\",\"passphrase\":\"p\"}",
        "{\"apiKey\":\"\",\"secret\":\"yMnK\",\"passphrase\":\"p\"}",
    };
    for (const char* bb : bad_bodies) {
        ResetFake(200, bb);
        a = pm::DeriveApiKey(FakeTransport, host, kAddr, g_key, 0, pm::kClobAuthMessage);
        Check(!a.ok && !a.error.empty(), std::string("invalid response accepted: ") + bb);
    }
    // Key and address do not match: no request is sent.
    ResetFake(200, kCredsJson);
    a = pm::DeriveApiKey(FakeTransport, host, "0x2c7536E3605D9C16a7a3D7b1898e529396a65c23", g_key,
                         0, pm::kClobAuthMessage);
    Check(!a.ok && g_fake.calls == 0 && Contains(a.error, kAddr),
          "key/address mismatch not caught before the network");
    ResetFake(200, kCredsJson);
    a = pm::DeriveApiKey(nullptr, host, kAddr, g_key, 0, pm::kClobAuthMessage);
    Check(!a.ok, "null transport accepted");

    // BuildL1Headers with a fixed timestamp: signature = eth-account vector.
    std::map<std::string, std::string> h;
    std::string err;
    Check(pm::BuildL1Headers(kAddr, g_key, 0, pm::kClobAuthMessage, "1765900000", &h, &err),
          "BuildL1Headers: " + err);
    CheckEq(h["POLY_SIGNATURE"],
            "0x5483c962e1e5bda69426c2581a4a7ad2461befe42174bf16d866026edd4a8b68"
            "760547e3e8a20bccf0bc8bb5fe1b2ba6bb61ead4f7edd01b6b107722daaf418c1c",
            "BuildL1Headers: POLY_SIGNATURE with a fixed timestamp");
    CheckEq(h["POLY_TIMESTAMP"], "1765900000", "BuildL1Headers: POLY_TIMESTAMP");
    Section("auth L1", f0);
}

void TestL2() {
    const int f0 = g_fail;
    pm::Credentials c{"11111111-2222-3333-4444-555555555555", kSecret, "pass-phrase-xyz"};
    const std::string body =
        "{\"order\":{\"salt\":\"123\",\"side\":\"BUY\"},\"owner\":\"k-1\",\"orderType\":\"GTC\"}";
    pm::L2Headers h;
    std::string err;

    // Reference: Python hmac/base64, same formula as the SDK.
    Check(pm::BuildL2Headers(c, kAddr, "POST", "/order", body, "1765900000", &h, &err),
          "BuildL2Headers POST: " + err);
    CheckEq(h.signature, "Z61V-LQJkmwWbX5ime6y_0JJuiXYdBb4g5LQt3VHKPA=", "L2 POST /order");
    CheckEq(h.timestamp, "1765900000", "L2 timestamp");
    CheckEq(h.address, kAddr, "L2 address");
    CheckEq(h.api_key, c.api_key, "L2 api_key");
    CheckEq(h.passphrase, c.passphrase, "L2 passphrase");
    Check(pm::BuildL2Headers(c, kAddr, "GET", "/data/orders", "", "1765900000", &h, &err),
          "BuildL2Headers GET: " + err);
    CheckEq(h.signature, "y3mSXFOxbWFjb6Up0g7TfIHkJt0t1Htn07HcUFTqwN4=", "L2 GET without body");

    // The same secret in the standard alphabet (+/) signs the same.
    pm::Credentials std_alpha = c;
    for (char& ch : std_alpha.secret) {
        if (ch == '-') ch = '+';
        if (ch == '_') ch = '/';
    }
    Check(std_alpha.secret != c.secret, "the test secret must contain - or _");
    Check(pm::BuildL2Headers(std_alpha, kAddr, "POST", "/order", body, "1765900000", &h, &err) &&
              h.signature == "Z61V-LQJkmwWbX5ime6y_0JJuiXYdBb4g5LQt3VHKPA=",
          "secret in the standard alphabet signs differently");
    // One different body byte changes the signature.
    std::string body2 = body;
    body2[body2.size() - 2] = 'D';
    Check(pm::BuildL2Headers(c, kAddr, "POST", "/order", body2, "1765900000", &h, &err) &&
              h.signature != "Z61V-LQJkmwWbX5ime6y_0JJuiXYdBb4g5LQt3VHKPA=",
          "different body, same signature");
    // Empty timestamp -> now.
    Check(pm::BuildL2Headers(c, kAddr, "DELETE", "/order", "{}", "", &h, &err) &&
              std::llabs(std::atoll(h.timestamp.c_str()) -
                         std::atoll(pm::UnixSecondsNow().c_str())) <= 5,
          "empty timestamp not replaced with the current time");

    std::map<std::string, std::string> m;
    pm::L2HeadersToMap(h, &m);
    Check(m.size() == 5 && m["POLY_API_KEY"] == c.api_key && m["POLY_PASSPHRASE"] == c.passphrase &&
              m["POLY_SIGNATURE"] == h.signature && m["POLY_TIMESTAMP"] == h.timestamp &&
              m["POLY_ADDRESS"] == kAddr,
          "L2HeadersToMap");

    // Errors.
    struct B { const char* what; pm::Credentials cr; const char* method; const char* path; };
    const B bad[] = {
        {"lower-case method", c, "post", "/order"},
        {"empty method", c, "", "/order"},
        {"path with host", c, "POST", "https://clob.polymarket.com/order"},
        {"empty apiKey", {"", kSecret, "p"}, "POST", "/order"},
        {"empty passphrase", {"k", kSecret, ""}, "POST", "/order"},
        {"secret not base64", {"k", "!!!", "p"}, "POST", "/order"},
    };
    for (const B& x : bad) {
        err.clear();
        Check(!pm::BuildL2Headers(x.cr, kAddr, x.method, x.path, "", "1765900000", &h, &err) &&
                  !err.empty(),
              std::string("BuildL2Headers accepts: ") + x.what);
    }
    Check(!pm::BuildL2Headers(c, "0x12", "GET", "/x", "", "1", &h, &err), "invalid L2 address");
    Check(!pm::BuildL2Headers(c, kAddr, "GET", "/x", "", "12a", &h, &err), "invalid L2 timestamp");
    Section("auth L2", f0);
}

}  // namespace

int main() {
    std::printf("pm_auth_selftest - L1/L2 authentication for the Polymarket CLOB\n");
    std::printf("signing backend: %s\n", crypto::SignerBackend());
    std::string err;
    if (!pm::KeyFromHex(kKeyHex, g_key, kAddr, &err)) {
        std::printf("FAIL: test key: %s\n", err.c_str());
        return 1;
    }
    TestBase64();
    TestHmac();
    TestClobAuth();
    TestL1();
    TestL2();
    if (g_fail != 0) {
        std::printf("FAIL: %d checks failed\n", g_fail);
        return 1;
    }
    std::printf("ALL OK\n");
    return 0;
}
