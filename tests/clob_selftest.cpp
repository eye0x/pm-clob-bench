// ===========================================================================
//  clob_selftest.cpp
//  OFFLINE tests of the REST order gateway and of the v2 gateway endpoints.
//  No external network: the transport is a fake that records the request
//  and returns a prepared response; CurlTransportEx is tested against a
//  local HTTP/1.1 server on the loopback. Prints "ALL OK" or "FAIL: <reason>" for every
//  failed check; exit code 1 if anything failed.
//
//  Parity reference: the expected bodies below are the EXACT output of
//  py-clob-client-v2 1.2.3 (ExchangeOrderBuilderV2.build_signed_order +
//  order_to_json_v2 + json.dumps(separators=(",",":"), ensure_ascii=False)),
//  with salt and timestamp fixed. The expected HMACs also come from the SDK
//  (signing/hmac.build_hmac_signature). The order signatures match the
//  official vectors already used in order_selftest.cpp.
//  Key: Hardhat #0, public, test only.
// ===========================================================================
#include "clob.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <nlohmann/json.hpp>
#include <string>
#include <thread>
#include <vector>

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

bool Contains(const std::string& s, const char* needle) {
    return s.find(needle) != std::string::npos;
}

void Section(const char* name, int fails_before) {
    std::printf("[%-14s] %s\n", name, g_fail == fails_before ? "ok" : "ERRORS");
}

// --- test data -------------------------------------------------------------
constexpr char kKeyHex[] = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
constexpr char kAddr[] = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
constexpr char kTokenId[] =
    "71321045679252212594626385532706912750332728571942532289631379312455583992563";
constexpr char kApiKey[] = "11111111-2222-3333-4444-555555555555";
constexpr char kSecret[] = "yMnKy8zNzs_Q0dLT1NXW19jZ2tvc3d7f4OHi4-Tl5uc=";
constexpr char kPassphrase[] = "pass-phrase-xyz";
constexpr char kHost[] = "https://clob.polymarket.com/";  // the trailing '/' must be removed
std::uint8_t g_key[32];

// ---- references generated with py-clob-client-v2 1.2.3 ---------------------
// Order 1: BUY on CtfExchange, default options (GTC).
const std::string kBody1 =
    R"({"order":{"salt":123456789,"maker":"0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",)"
    R"("signer":"0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",)"
    R"("tokenId":"71321045679252212594626385532706912750332728571942532289631379312455583992563",)"
    R"("makerAmount":"100000000","takerAmount":"50000000","side":"BUY","expiration":"0",)"
    R"("signatureType":0,"timestamp":"1713398400000",)"
    R"("metadata":"0x0000000000000000000000000000000000000000000000000000000000000000",)"
    R"("builder":"0x0000000000000000000000000000000000000000000000000000000000000000",)"
    R"("signature":"0x89f178136333c8ebb32a19146cb891233e3202d474be6ef730c24dbc06ae4d2a)"
    R"(0c99948a86d9b57de0f2c0bb8ec6964aa244ecf17cfa3a95b86878d0b64ad78a1b"},)"
    R"("owner":"11111111-2222-3333-4444-555555555555","orderType":"GTC",)"
    R"("deferExec":false,"postOnly":false})";
// SDK HMAC of kBody1 with timestamp 1765900000.
constexpr char kHmac1[] = "Ax-2oNRRjxPZVGa1igOjoUhQ1QRNWLOvHp5HIYvmt5Y=";

// Batch [order 1, order 2] on CtfExchange, GTC.
const std::string kOrder2Json =
    R"({"order":{"salt":987654321,"maker":"0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",)"
    R"("signer":"0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",)"
    R"("tokenId":"71321045679252212594626385532706912750332728571942532289631379312455583992563",)"
    R"("makerAmount":"50000000","takerAmount":"100000000","side":"SELL",)"
    R"("expiration":"1765990000","signatureType":0,"timestamp":"1713398400000",)"
    R"("metadata":"0x0000000000000000000000000000000000000000000000000000000000000000",)"
    R"("builder":"0x0000000000000000000000000000000000000000000000000000000000000001",)"
    R"("signature":"0x5355a52c7d7b7d136abc4ade355c913cae2156af717cdaad965f21a2ddad2378)"
    R"(70f0bd8782e8c7427e82c7091aeed6aa22b7a3a3523449f1513fa081b9406df31b"},)"
    R"("owner":"11111111-2222-3333-4444-555555555555","orderType":"GTC",)"
    R"("deferExec":false,"postOnly":false})";
const std::string kBatch = "[" + kBody1 + "," + kOrder2Json + "]";
constexpr char kHmacBatch[] = "-fMMBIEms9FBrrw8KB6Z9ZomtFZRXCPgBSAlQNBqCSE=";

// Order 3: SELL on NegRiskCtfExchange, GTD + postOnly + deferExec.
const std::string kBody3 =
    R"({"order":{"salt":987654321,"maker":"0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",)"
    R"("signer":"0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",)"
    R"("tokenId":"71321045679252212594626385532706912750332728571942532289631379312455583992563",)"
    R"("makerAmount":"50000000","takerAmount":"100000000","side":"SELL",)"
    R"("expiration":"1765990000","signatureType":0,"timestamp":"1713398400000",)"
    R"("metadata":"0x0000000000000000000000000000000000000000000000000000000000000000",)"
    R"("builder":"0x0000000000000000000000000000000000000000000000000000000000000000",)"
    R"("signature":"0xf7d60d64364e2615b08d9f69f3ea9afd3b4f83ecfbf05ddd3ca83f4916277fb9)"
    R"(7d2d080758d17c8e91c928aceb8ff252477ebaec051b672832500f63b4d36b061c"},)"
    R"("owner":"11111111-2222-3333-4444-555555555555","orderType":"GTD",)"
    R"("deferExec":true,"postOnly":true})";

constexpr char kCancelBody[] = R"({"orderID":"0xabc123"})";
constexpr char kHmacCancel[] = "2S55AjK1_6p2UbJwKi9TtyE7PjF0L75LcHmxsilYuOc=";

pm::Order Order1() {
    pm::Order o;
    o.salt = "123456789";
    o.maker = kAddr;
    o.signer = kAddr;
    o.token_id = kTokenId;
    o.maker_amount = "100000000";
    o.taker_amount = "50000000";
    o.side = pm::Side::Buy;
    o.signature_type = pm::SignatureType::Eoa;
    o.timestamp = "1713398400000";
    return o;
}

pm::Order Order2(bool with_builder) {
    pm::Order o = Order1();
    o.salt = "987654321";
    o.maker_amount = "50000000";
    o.taker_amount = "100000000";
    o.side = pm::Side::Sell;
    o.expiration = "1765990000";
    if (with_builder) o.builder = "0x0000000000000000000000000000000000000000000000000000000000000001";
    return o;
}

pm::Credentials Creds() { return pm::Credentials{kApiKey, kSecret, kPassphrase}; }

// --- fake transport ----------------------------------------------------------
struct FakeCall {
    int calls = 0;
    std::string url, method, body;
    std::map<std::string, std::string> headers;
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

pm::ClobGateway LiveGateway() {
    pm::ClobGateway gw(kHost, Creds(), kAddr);
    gw.SetTransport(&FakeTransport);
    gw.set_dry_run(false);
    return gw;
}

std::string Header(const std::map<std::string, std::string>& h, const char* k) {
    const auto it = h.find(k);
    return it == h.end() ? std::string("<missing>") : it->second;
}

// L2 headers: 5 consistent POLY_* and HMAC signature = the one recomputed on the
// exact body with the declared timestamp.
void CheckL2(const std::map<std::string, std::string>& h, const char* method, const char* path,
             const std::string& body, const std::string& label) {
    int poly = 0;
    for (const auto& kv : h)
        if (kv.first.rfind("POLY_", 0) == 0) ++poly;
    Check(poly == 5, label + ": 5 POLY_* headers expected, found " + std::to_string(poly));
    CheckEq(Header(h, "POLY_ADDRESS"), kAddr, label + ": POLY_ADDRESS");
    CheckEq(Header(h, "POLY_API_KEY"), kApiKey, label + ": POLY_API_KEY");
    CheckEq(Header(h, "POLY_PASSPHRASE"), kPassphrase, label + ": POLY_PASSPHRASE");
    CheckEq(Header(h, "Content-Type"), "application/json", label + ": Content-Type");
    const std::string ts = Header(h, "POLY_TIMESTAMP");
    const long long d = std::atoll(ts.c_str()) - std::atoll(pm::UnixSecondsNow().c_str());
    Check(d >= -5 && d <= 5, label + ": POLY_TIMESTAMP is not 'now': " + ts);
    pm::L2Headers l2;
    std::string err;
    Check(pm::BuildL2Headers(Creds(), kAddr, method, path, body, ts, &l2, &err), label + ": " + err);
    CheckEq(Header(h, "POLY_SIGNATURE"), l2.signature, label + ": POLY_SIGNATURE on the exact body");
}

// ===========================================================================
void TestSerialization() {
    const int f0 = g_fail;
    std::string err;

    // SDK HMAC on the reference bodies: confirms that the references and
    // BuildL2Headers talk about the same message.
    pm::L2Headers l2;
    pm::BuildL2Headers(Creds(), kAddr, "POST", "/order", kBody1, "1765900000", &l2, &err);
    CheckEq(l2.signature, kHmac1, "SDK HMAC of POST /order");
    pm::BuildL2Headers(Creds(), kAddr, "POST", "/orders", kBatch, "1765900000", &l2, &err);
    CheckEq(l2.signature, kHmacBatch, "SDK HMAC of POST /orders");
    pm::BuildL2Headers(Creds(), kAddr, "DELETE", "/order", kCancelBody, "1765900000", &l2, &err);
    CheckEq(l2.signature, kHmacCancel, "SDK HMAC of DELETE /order");

    // Direct envelope, signature taken from SignOrder.
    const pm::OrderResult r = pm::SignOrder(Order1(), pm::Exchange::CtfExchange, g_key);
    std::string sig, body;
    Check(r.ok && pm::SignatureHex(r, &sig), "SignOrder order 1");
    Check(pm::AppendOrderEnvelope(Order1(), sig, kApiKey, {}, &body, &err), "envelope: " + err);
    CheckEq(body, kBody1, "SDK parity: order 1 body");

    // Types in the JSON: salt and signatureType are numbers, the rest strings; no
    // V1 field.
    const auto j = nlohmann::json::parse(body, nullptr, false);
    Check(!j.is_discarded(), "body is not valid JSON");
    if (!j.is_discarded()) {
        // find/contains instead of operator[]: on a const json a missing key
        // with operator[] is an assertion, not a readable FAIL.
        static const nlohmann::json kNull;
        const auto at = [](const nlohmann::json& x, const char* k) -> const nlohmann::json& {
            return (x.is_object() && x.contains(k)) ? x.at(k) : kNull;
        };
        const auto& o = at(j, "order");
        Check(at(o, "salt").is_number_unsigned() && at(o, "signatureType").is_number_integer(),
              "salt/signatureType must be numbers");
        for (const char* k : {"maker", "signer", "tokenId", "makerAmount", "takerAmount", "side",
                              "expiration", "timestamp", "metadata", "builder", "signature"})
            Check(at(o, k).is_string(), std::string("string field expected: ") + k);
        for (const char* k : {"taker", "nonce", "feeRateBps"})
            Check(!o.contains(k), std::string("V1 field in the body: ") + k);
        Check(o.size() == 13 && j.size() == 5, "unexpected number of fields");
    }

    // salt with leading zeros: signed with the same value, in the body as the
    // SDK's int() -> same body.
    pm::Order z = Order1();
    z.salt = "000123456789";
    const pm::OrderResult rz = pm::SignOrder(z, pm::Exchange::CtfExchange, g_key);
    std::string sz, bz;
    pm::SignatureHex(rz, &sz);
    Check(pm::AppendOrderEnvelope(z, sz, kApiKey, {}, &bz, &err) && bz == kBody1,
          "salt with leading zeros: body differs from the SDK");

    // Rejected fields (the server would read them differently from how they are signed).
    struct B { const char* what; void (*mut)(pm::Order&); };
    const B bad[] = {
        {"salt hex", [](pm::Order& o) { o.salt = "0x75bcd15"; }},
        {"salt > 2^53-1", [](pm::Order& o) { o.salt = "9007199254740992"; }},
        {"empty salt", [](pm::Order& o) { o.salt.clear(); }},
        {"tokenId hex", [](pm::Order& o) { o.token_id = "0x1234"; }},
        {"negative makerAmount", [](pm::Order& o) { o.maker_amount = "-1"; }},
        {"empty timestamp", [](pm::Order& o) { o.timestamp.clear(); }},
        {"non-numeric expiration", [](pm::Order& o) { o.expiration = "tomorrow"; }},
        {"invalid maker", [](pm::Order& o) { o.maker = "0x12"; }},
        {"short metadata", [](pm::Order& o) { o.metadata = "0x01"; }},
        {"signatureType 3 with a 65-byte signature", [](pm::Order& o) { o.signature_type = pm::SignatureType::Poly1271; }},
        {"signatureType 9", [](pm::Order& o) { o.signature_type = static_cast<pm::SignatureType>(9); }},
    };
    for (const B& b : bad) {
        pm::Order o = Order1();
        b.mut(o);
        std::string out = "PREFIX";
        Check(!pm::AppendOrderEnvelope(o, sig, kApiKey, {}, &out, &err) && out == "PREFIX",
              std::string("serialization accepts: ") + b.what);
    }
    std::string out;
    Check(!pm::AppendOrderEnvelope(Order1(), "0x12", kApiKey, {}, &out, &err), "short signature accepted");
    Check(!pm::AppendOrderEnvelope(Order1(), sig, "", {}, &out, &err), "empty owner accepted");
    Check(!pm::AppendOrderEnvelope(Order1(), sig, kApiKey, {"XYZ"}, &out, &err), "unknown orderType");
    Check(!pm::AppendOrderEnvelope(Order1(), sig, kApiKey, {"FOK", true, false}, &out, &err),
          "postOnly with FOK accepted");
    Section("serialization", f0);
}

void TestDryRun() {
    const int f0 = g_fail;
    ResetFake(200, R"({"success":true,"orderID":"0x1","status":"live"})");
    pm::ClobGateway gw(kHost, Creds(), kAddr);
    gw.SetTransport(&FakeTransport);
    Check(gw.dry_run(), "dry-run must be on by default");

    const pm::ClobResult r = gw.PlaceOrder(Order1(), pm::Exchange::CtfExchange, g_key);
    Check(g_fake.calls == 0, "dry-run: the transport must NOT be called");
    Check(!r.ok && r.error == "dry-run (not sent)", "dry-run: ok/error: " + r.error);
    CheckEq(r.request_body, kBody1, "dry-run: request_body = SDK");
    const pm::OrderResult s = pm::SignOrder(Order1(), pm::Exchange::CtfExchange, g_key);
    std::string sig;
    pm::SignatureHex(s, &sig);
    Check(Contains(r.request_body, ("\"signature\":\"" + sig + "\"").c_str()),
          "dry-run: SignOrder signature missing from the body");
    CheckL2(r.request_headers, "POST", "/order", r.request_body, "dry-run");
    Check(r.sign_us > 0 && r.latency_us >= r.sign_us, "dry-run: sign_us/latency_us not measured");

    // Same order sent for real: body and headers (apart from the timestamp)
    // identical byte for byte.
    pm::ClobGateway live = LiveGateway();
    const pm::ClobResult l = live.PlaceOrder(Order1(), pm::Exchange::CtfExchange, g_key);
    CheckEq(l.request_body, r.request_body, "dry-run and real: different body");
    CheckEq(g_fake.body, r.request_body, "sent body differs from the recorded body");
    Section("dry-run", f0);
}

void TestPlaceOrder() {
    const int f0 = g_fail;
    ResetFake(200, R"({"success":true,"orderID":"0xdeadbeef","status":"live",)"
                   R"("makingAmount":"100000000","takingAmount":"","errorMsg":""})");
    pm::ClobGateway gw = LiveGateway();
    pm::ClobResult r = gw.PlaceOrder(Order1(), pm::Exchange::CtfExchange, g_key);
    Check(r.ok, "PlaceOrder: " + r.error);
    Check(g_fake.calls == 1, "PlaceOrder: one transport call");
    CheckEq(g_fake.url, "https://clob.polymarket.com/order", "PlaceOrder: URL");
    CheckEq(g_fake.method, "POST", "PlaceOrder: method");
    CheckEq(g_fake.body, kBody1, "PlaceOrder: body = SDK");
    CheckL2(g_fake.headers, "POST", "/order", g_fake.body, "PlaceOrder");
    CheckEq(r.order_id, "0xdeadbeef", "PlaceOrder: order_id");
    CheckEq(r.status, "live", "PlaceOrder: status");
    Check(r.http_status == 200 && r.acks.size() == 1 && r.acks[0].making_amount == "100000000",
          "PlaceOrder: acks");

    // Options and NegRisk: GTD + postOnly + deferExec.
    ResetFake(200, R"({"success":true,"orderID":"0x3","status":"delayed"})");
    r = gw.PlaceOrder(Order2(false), pm::Exchange::NegRiskCtfExchange, g_key,
                      pm::OrderOptions{"GTD", true, true});
    Check(r.ok && r.status == "delayed", "PlaceOrder NegRisk/GTD: " + r.error);
    CheckEq(g_fake.body, kBody3, "PlaceOrder NegRisk GTD postOnly deferExec: body = SDK");

    // matched: ok.
    ResetFake(200, R"({"success":true,"orderID":"0x4","status":"matched","tradeIDs":["t1"]})");
    r = gw.PlaceOrder(Order1(), pm::Exchange::CtfExchange, g_key);
    Check(r.ok && r.status == "matched", "status matched must be ok");
    Section("PlaceOrder", f0);
}

void TestBatch() {
    const int f0 = g_fail;
    const pm::Order orders[2] = {Order1(), Order2(true)};
    ResetFake(200, R"([{"success":true,"orderID":"0xa","status":"live"},)"
                   R"({"success":true,"orderID":"0xb","status":"matched"}])");
    pm::ClobGateway gw = LiveGateway();
    pm::ClobResult r = gw.PlaceOrders(orders, 2, pm::Exchange::CtfExchange, g_key);
    Check(r.ok, "PlaceOrders: " + r.error);
    CheckEq(g_fake.url, "https://clob.polymarket.com/orders", "PlaceOrders: URL");
    CheckEq(g_fake.method, "POST", "PlaceOrders: method");
    CheckEq(g_fake.body, kBatch, "PlaceOrders: body = SDK");
    const auto j = nlohmann::json::parse(g_fake.body, nullptr, false);
    Check(j.is_array() && j.size() == 2, "PlaceOrders: array of 2 envelopes");
    CheckL2(g_fake.headers, "POST", "/orders", g_fake.body, "PlaceOrders");
    // The HMAC covers the whole array, not the first element.
    pm::L2Headers first;
    std::string err;
    pm::BuildL2Headers(Creds(), kAddr, "POST", "/orders", kBody1,
                       Header(g_fake.headers, "POLY_TIMESTAMP"), &first, &err);
    Check(first.signature != Header(g_fake.headers, "POLY_SIGNATURE"),
          "batch HMAC computed on a single order");
    Check(r.acks.size() == 2 && r.acks[0].order_id == "0xa" && r.acks[1].status == "matched" &&
              r.order_id == "0xa",
          "PlaceOrders: per-order results");

    // Mixed result: overall ok false, per-order details.
    ResetFake(200, R"([{"success":true,"orderID":"0xa","status":"live"},)"
                   R"({"success":false,"orderID":"","status":"","errorMsg":"not enough balance / allowance"}])");
    r = gw.PlaceOrders(orders, 2, pm::Exchange::CtfExchange, g_key);
    Check(!r.ok && r.acks.size() == 2 && r.acks[0].ok && !r.acks[1].ok &&
              Contains(r.error, "order 1") && Contains(r.error, "not enough balance"),
          "PlaceOrders mixed result: " + r.error);
    // Wrong number of results.
    ResetFake(200, R"([{"success":true,"orderID":"0xa","status":"live"}])");
    r = gw.PlaceOrders(orders, 2, pm::Exchange::CtfExchange, g_key);
    Check(!r.ok && Contains(r.error, "results"), "PlaceOrders: missing results not detected");
    // Limits 1..15: no call.
    std::vector<pm::Order> many(16, Order1());
    ResetFake(200, "[]");
    r = gw.PlaceOrders(many.data(), 16, pm::Exchange::CtfExchange, g_key);
    Check(!r.ok && g_fake.calls == 0, "PlaceOrders with 16 orders accepted");
    r = gw.PlaceOrders(orders, 0, pm::Exchange::CtfExchange, g_key);
    Check(!r.ok && g_fake.calls == 0, "PlaceOrders with 0 orders accepted");
    // One invalid order in the batch blocks everything, with its index in the message.
    pm::Order bad[2] = {Order1(), Order1()};
    bad[1].maker = "0x12";
    r = gw.PlaceOrders(bad, 2, pm::Exchange::CtfExchange, g_key);
    Check(!r.ok && g_fake.calls == 0 && Contains(r.error, "order 1"),
          "invalid order in the batch: " + r.error);
    Section("PlaceOrders", f0);
}

void TestCancel() {
    const int f0 = g_fail;
    ResetFake(200, R"({"canceled":["0xabc123"],"not_canceled":{}})");
    pm::ClobGateway gw = LiveGateway();
    pm::ClobResult r = gw.CancelOrder("0xabc123");
    Check(r.ok && r.status == "canceled" && r.order_id == "0xabc123", "CancelOrder: " + r.error);
    CheckEq(g_fake.method, "DELETE", "CancelOrder: method");
    CheckEq(g_fake.url, "https://clob.polymarket.com/order", "CancelOrder: URL");
    CheckEq(g_fake.body, kCancelBody, "CancelOrder: body = SDK");
    CheckL2(g_fake.headers, "DELETE", "/order", g_fake.body, "CancelOrder");

    ResetFake(200, R"({"canceled":[],"not_canceled":{"0xabc123":"order not found"}})");
    r = gw.CancelOrder("0xabc123");
    Check(!r.ok && Contains(r.error, "order not found"), "not_canceled: " + r.error);
    Check(r.not_canceled.size() == 1 && r.not_canceled[0].first == "0xabc123" &&
              r.not_canceled[0].second == "order not found",
          "not_canceled: id and reason in res.not_canceled (definitive answer for the caller)");
    ResetFake(200, R"({"canceled":["0xother"],"not_canceled":{}})");
    r = gw.CancelOrder("0xabc123");
    Check(!r.ok, "id missing from the response accepted");
    ResetFake(200, "{}");
    r = gw.CancelOrder("");
    Check(!r.ok && g_fake.calls == 0, "empty orderID accepted");
    // JSON escaping of the id.
    r = gw.CancelOrder("a\"b\\c\n");
    CheckEq(g_fake.body, R"({"orderID":"a\"b\\c\n"})", "orderID escaping");
    // Dry-run: nothing sent, body and headers ready.
    pm::ClobGateway dry(kHost, Creds(), kAddr);
    dry.SetTransport(&FakeTransport);
    ResetFake(200, "{}");
    r = dry.CancelOrder("0xabc123");
    Check(g_fake.calls == 0 && r.request_body == kCancelBody && !r.ok, "cancel in dry-run");
    Section("CancelOrder", f0);
}

void TestErrors() {
    const int f0 = g_fail;
    pm::ClobGateway gw = LiveGateway();
    struct E { long status; const char* body; const char* expect1; const char* expect2; };
    const E http[] = {
        {400, R"({"error":"Invalid order payload"})", "400", "Invalid order payload"},
        {401, R"({"error":"Invalid API key"})", "401", "Invalid API key"},
        {429, R"({"error":"Too Many Requests"})", "429", "Too Many Requests"},
        {503, R"({"error":"post only","code":"post_only_mode","retry_after_seconds":79})", "post_only_mode", "79"},
        {500, "upstream connect error", "500", "upstream connect error"},
    };
    for (const E& e : http) {
        ResetFake(e.status, e.body);
        const pm::ClobResult r = gw.PlaceOrder(Order1(), pm::Exchange::CtfExchange, g_key);
        Check(!r.ok && r.http_status == e.status && Contains(r.error, e.expect1) &&
                  Contains(r.error, e.expect2) && r.raw_response == e.body,
              "HTTP " + std::to_string(e.status) + " not reported: " + r.error);
    }
    ResetFake(200, "", 28);  // CURLE_OPERATION_TIMEDOUT
    pm::ClobResult r = gw.PlaceOrder(Order1(), pm::Exchange::CtfExchange, g_key);
    Check(!r.ok && Contains(r.error, "transport") && Contains(r.error, "28"),
          "transport error: " + r.error);
    const char* bad_json[] = {"not json", "[]", "{\"success\":true}",
                              R"({"success":false,"errorMsg":"invalid signature"})",
                              R"({"success":true,"orderID":"0x1","status":"not live"})",
                              R"({"success":true,"orderID":"0x1","status":"unmatched"})"};
    for (const char* b : bad_json) {
        ResetFake(200, b);
        r = gw.PlaceOrder(Order1(), pm::Exchange::CtfExchange, g_key);
        Check(!r.ok && !r.error.empty(), std::string("invalid 200 response accepted: ") + b);
    }
    ResetFake(200, R"({"success":false,"errorMsg":"invalid signature"})");
    r = gw.PlaceOrder(Order1(), pm::Exchange::CtfExchange, g_key);
    Check(Contains(r.error, "invalid signature"), "errorMsg not reported: " + r.error);

    // Invalid order / different signer / credentials: nothing sent.
    ResetFake(200, "{}");
    pm::Order o = Order1();
    o.token_id = "abc";
    r = gw.PlaceOrder(o, pm::Exchange::CtfExchange, g_key);
    Check(!r.ok && g_fake.calls == 0 && Contains(r.error, "signature"), "invalid order: " + r.error);
    o = Order1();
    o.signer = "0x2c7536E3605D9C16a7a3D7b1898e529396a65c23";
    o.maker = o.signer;
    r = gw.PlaceOrder(o, pm::Exchange::CtfExchange, g_key);
    Check(!r.ok && g_fake.calls == 0 && Contains(r.error, "signer"), "different signer: " + r.error);
    pm::ClobGateway nocreds(kHost, pm::Credentials{}, kAddr);
    nocreds.SetTransport(&FakeTransport);
    nocreds.set_dry_run(false);
    r = nocreds.PlaceOrder(Order1(), pm::Exchange::CtfExchange, g_key);
    Check(!r.ok && g_fake.calls == 0, "empty credentials accepted");
    pm::ClobGateway badsecret(kHost, pm::Credentials{kApiKey, "%%%", kPassphrase}, kAddr);
    badsecret.SetTransport(&FakeTransport);
    badsecret.set_dry_run(false);
    r = badsecret.PlaceOrder(Order1(), pm::Exchange::CtfExchange, g_key);
    Check(!r.ok && g_fake.calls == 0 && Contains(r.error, "L2"), "invalid secret: " + r.error);
    r = gw.PlaceOrder(Order1(), pm::Exchange::CtfExchange, g_key, pm::OrderOptions{"FAK", true, false});
    Check(!r.ok && g_fake.calls == 0, "postOnly + FAK accepted");

    // CheckKey.
    std::string err;
    Check(gw.CheckKey(g_key, &err), "CheckKey: " + err);
    pm::ClobGateway other(kHost, Creds(), "0x2c7536E3605D9C16a7a3D7b1898e529396a65c23");
    Check(!other.CheckKey(g_key, &err) && Contains(err, kAddr), "CheckKey: different address");
    Section("errors", f0);
}

void TestCurlOffline() {
    const int f0 = g_fail;
    std::string out;
    long st = 0;
    // Invalid arguments: rejected before touching the network.
    Check(pm::CurlTransport("http://127.0.0.1:1/", "POST", "", {{"X", "a\r\nInjected: 1"}}, &out,
                            &st) == -1,
          "CurlTransport: CR/LF in a header accepted");
    Check(pm::CurlTransport("http://127.0.0.1:1/", "GET", "x", {}, &out, &st) == -1,
          "CurlTransport: GET with a body accepted");
    Check(pm::CurlTransport("", "GET", "", {}, &out, &st) == -1, "CurlTransport: empty URL");
    // Closed port on the loopback: connection error, no response.
    pm::SetCurlTimeouts(1000, 500);
    const int rc = pm::CurlTransport("http://127.0.0.1:1/order", "POST", "{}", {}, &out, &st);
    Check(rc > 0 && st == 0, "CurlTransport: closed port not reported (rc=" + std::to_string(rc) + ")");
    Section("curl offline", f0);
}

// ===========================================================================
//  v2 gateway endpoints
// ===========================================================================
// ---- references generated with py-clob-client-v2 1.2.3 ---------------------
// ClobClient(signature_type=2) with _get_timestamp fixed at 1765900000 and the
// httpx client replaced by a fake that records method, URL, body and
// POLY_SIGNATURE: these are the requests the SDK would really send.
constexpr char kTs[] = "1765900000";
constexpr char kMkt[] = "0xa1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
constexpr char kOid1[] = "0xf1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1";
constexpr char kOid2[] = "0x0badf1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1";
constexpr char kHbId[] = "7f3c1a52-9d1e-4b7a-8e55-0c2f6a1d9b44";

struct SdkReq { const char* method; const char* path; const char* query; const char* body; const char* sig; };
const SdkReq kSdk[] = {
    {"POST", "/v1/heartbeats", "", R"({"heartbeat_id":""})", "yiuCAOUaSmpWGU_-MtPoc-C6q0fcEJ7DvF7gBn6QAIE="},
    {"POST", "/v1/heartbeats", "", R"({"heartbeat_id":"7f3c1a52-9d1e-4b7a-8e55-0c2f6a1d9b44"})",
     "Q5jEL0GY32DbXFP58vby-64DwHQ-io1yNpI3jpZwf34="},
    {"DELETE", "/orders", "",
     R"(["0xf1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1",)"
     R"("0x0badf1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1"])",
     "6kpurmr1NpqHyqCO-7WZuHeKNCHkyXP0HSY5mdz3BDA="},
    {"DELETE", "/cancel-market-orders", "",
     R"({"asset_id":"71321045679252212594626385532706912750332728571942532289631379312455583992563"})",
     "IPe4AOmMJbZlU0LZ0K1Op5HSEQaOjCQ0neJPCViCofI="},
    {"DELETE", "/cancel-market-orders", "",
     R"({"market":"0xa1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",)"
     R"("asset_id":"71321045679252212594626385532706912750332728571942532289631379312455583992563"})",
     "EW14zGCmrA_HnCUi5clPfyDrFZXxYTcmtB-UsrsjCSw="},
    {"DELETE", "/cancel-all", "", "", "MSGooJKTuHC_lRxtIDYQKsYDU_1qfHXK9Dv5JCyw6v8="},
    {"GET", "/data/orders",
     "?market=0xa1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
     "&asset_id=71321045679252212594626385532706912750332728571942532289631379312455583992563"
     "&next_cursor=MA%3D%3D",
     "", "y3mSXFOxbWFjb6Up0g7TfIHkJt0t1Htn07HcUFTqwN4="},
    {"GET", "/data/order/0xf1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1", "", "",
     "I9Ne4-tt49j8NjTs0n1JXXFPhMVteu7aTDngn4_z4xY="},
    {"GET", "/balance-allowance",
     "?signature_type=2&asset_type=CONDITIONAL"
     "&token_id=71321045679252212594626385532706912750332728571942532289631379312455583992563",
     "", "m4bos8grzIqQUv08qENuwXnchTbaHsJAlFi-fYAXJcI="},
    {"GET", "/balance-allowance", "?signature_type=2&asset_type=COLLATERAL", "",
     "m4bos8grzIqQUv08qENuwXnchTbaHsJAlFi-fYAXJcI="},
};

// --- fake Ex transport --------------------------------------------------------
// Queued responses (one per call; the last one repeats) and rate-limit header
// lines returned through ParseRateHeaderLine, as curl would do.
struct FakeEx {
    int calls = 0;
    std::vector<std::string> urls;
    std::string url, method, body;
    std::map<std::string, std::string> headers;
    int rc = 0;
    long status = 200;
    std::vector<long> statuses;   // if not empty: status per call (the last one repeats)
    std::vector<std::string> responses;
    std::vector<std::string> rl_lines;
    bool saw_cancel_bucket = false;   // value of meta->cancel_bucket on entry
};
FakeEx g_ex;

int FakeTransportEx(const std::string& url, const std::string& method, const std::string& body,
                    const std::map<std::string, std::string>& headers, std::string* out_body,
                    long* out_status, pm::RateMeta* meta) {
    ++g_ex.calls;
    g_ex.urls.push_back(url);
    g_ex.url = url;
    g_ex.method = method;
    g_ex.body = body;
    g_ex.headers = headers;
    g_ex.saw_cancel_bucket = meta && meta->cancel_bucket;
    if (meta) *meta = pm::RateMeta{};   // like CurlTransportEx: no leftovers
    if (g_ex.rc != 0) return g_ex.rc;
    if (meta)
        for (const auto& l : g_ex.rl_lines) pm::ParseRateHeaderLine(l, meta);
    const std::size_t i = static_cast<std::size_t>(g_ex.calls - 1);
    *out_body = g_ex.responses.empty() ? std::string()
                                       : g_ex.responses[i < g_ex.responses.size() ? i : g_ex.responses.size() - 1];
    *out_status = g_ex.statuses.empty() ? g_ex.status
                                        : g_ex.statuses[i < g_ex.statuses.size() ? i : g_ex.statuses.size() - 1];
    return 0;
}

void ResetEx(long status, std::vector<std::string> responses, int rc = 0) {
    g_ex = FakeEx{};
    g_ex.status = status;
    g_ex.responses = std::move(responses);
    g_ex.rc = rc;
    g_ex.rl_lines = {"Poly-RateLimit-Remaining: 41.5\r\n", "Poly-RateLimit-Reset: 1765900123\r\n",
                     "Poly-RateLimit-Tier: gold\r\n"};
}

pm::ClobGateway LiveGatewayEx() {
    pm::ClobGateway gw(kHost, Creds(), kAddr);
    gw.SetTransport(&FakeTransport);
    gw.SetTransportEx(&FakeTransportEx);
    gw.set_dry_run(false);
    return gw;
}

// L2 headers of the fake request: path WITHOUT the query in the signature.
void CheckL2Ex(const char* method, const char* path, const std::string& label) {
    std::map<std::string, std::string> h = g_ex.headers;
    if (g_ex.body.empty()) h["Content-Type"] = "application/json";   // CheckL2 always requires it
    CheckL2(h, method, path, g_ex.body, label);
    if (g_ex.body.empty()) Check(g_ex.headers.count("Content-Type") == 0, label + ": Content-Type without a body");
}

const char* kOrderJson =
    R"({"id":"0xf1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1","status":"LIVE",)"
    R"("owner":"11111111-2222-3333-4444-555555555555","maker_address":"0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",)"
    R"("market":"0xa1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",)"
    R"("asset_id":"71321045679252212594626385532706912750332728571942532289631379312455583992563",)"
    R"("side":"BUY","original_size":"100","size_matched":"12.5","price":"0.52","outcome":"Yes",)"
    R"("expiration":"0","order_type":"GTC","associate_trades":[],"created_at":1765899000})";

// ---------------------------------------------------------------------------
void TestRateHeaders() {
    const int f0 = g_fail;
    pm::RateMeta m;
    Check(pm::ParseRateHeaderLine("Poly-RateLimit-Remaining: 12.5\r\n", &m) && m.valid && m.remaining == 12.5,
          "Remaining");
    Check(pm::ParseRateHeaderLine("poly-ratelimit-remaining:-3.25", &m) && m.remaining == -3.25,
          "negative Remaining, lower-case name");
    Check(pm::ParseRateHeaderLine("Poly-RateLimit-Reset: 1765900123", &m) && m.reset_s == 1765900123ULL, "Reset");
    Check(pm::ParseRateHeaderLine("Poly-RateLimit-Reset: 1765900124.75", &m) && m.reset_s == 1765900124ULL,
          "fractional Reset");
    Check(pm::ParseRateHeaderLine("Retry-After: 7", &m) && m.retry_after_s == 7, "Retry-After");
    Check(!pm::ParseRateHeaderLine("Retry-After: Wed, 21 Oct 2026 07:28:00 GMT", &m) && m.retry_after_s == 7,
          "Retry-After in date form: ignored");
    Check(pm::ParseRateHeaderLine("Poly-RateLimit-Warning: TRUE", &m) && m.warning, "Warning true");
    Check(pm::ParseRateHeaderLine("Poly-RateLimit-Warning: false", &m) && !m.warning, "Warning false");
    Check(pm::ParseRateHeaderLine("Poly-RateLimit-Tier: platinum-extended-tier", &m) &&
              std::string(m.tier) == "platinum-exten" + std::string("d") && std::strlen(m.tier) == 15,
          "Tier truncated to 15 characters");
    Check(pm::ParseRateHeaderLine("Poly-RateLimit-Tier: abcdefghijklmno", &m) &&
              std::string(m.tier) == "abcdefghijklmno",
          "15-character Tier kept whole");
    Check(pm::ParseRateHeaderLine("Poly-RateLimit-Tier: abcdefghijklmnop", &m) &&
              std::string(m.tier) == "abcdefghijklmno" && m.tier[15] == 0,
          "16-character Tier truncated and terminated");
    Check(pm::ParseRateHeaderLine("Poly-RateLimit-Tier:  gold \r\n", &m) && std::string(m.tier) == "gold", "Tier");
    pm::RateMeta z;
    Check(!pm::ParseRateHeaderLine("Content-Type: application/json", &z) && !z.valid, "unrelated header");
    Check(!pm::ParseRateHeaderLine("HTTP/1.1 200 OK", &z) && !pm::ParseRateHeaderLine("", &z) && !z.valid,
          "status line / empty");
    Check(!pm::ParseRateHeaderLine("Poly-RateLimit-Remaining: abc", &z) && !z.valid, "non-numeric Remaining");
    Check(!pm::ParseRateHeaderLine("X-Poly-RateLimit-Remaining: 5", &z) && !z.valid, "name only similar");
    Section("header RL", f0);
}

void TestSdkParityV2() {
    const int f0 = g_fail;
    // HMAC: same message as the SDK (path without the query) with a fixed timestamp.
    for (const SdkReq& r : kSdk) {
        pm::L2Headers l2;
        std::string err;
        const bool ok = pm::BuildL2Headers(Creds(), kAddr, r.method, r.path, r.body, kTs, &l2, &err);
        CheckEq(ok ? l2.signature : err, r.sig, std::string("HMAC SDK ") + r.method + " " + r.path + r.query);
    }
    // Body and URL produced by the gateway = those of the SDK.
    pm::ClobGateway gw = LiveGatewayEx();
    gw.set_signature_type(pm::SignatureType::PolyGnosisSafe);
    const std::string host = "https://clob.polymarket.com";
    std::string next;
    const auto expect = [&](const SdkReq& r, const std::string& label) {
        CheckEq(g_ex.method, r.method, label + ": method");
        CheckEq(g_ex.url, host + r.path + r.query, label + ": URL = SDK");
        CheckEq(g_ex.body, r.body, label + ": body = SDK");
        CheckL2Ex(r.method, r.path, label);
    };
    ResetEx(200, {R"({"status":"ok"})"});
    gw.PostHeartbeat("", &next);
    expect(kSdk[0], "empty heartbeat");
    ResetEx(200, {R"({"status":"ok"})"});
    gw.PostHeartbeat(kHbId, &next);
    expect(kSdk[1], "heartbeat with id");
    ResetEx(200, {R"({"canceled":[],"not_canceled":{}})"});
    const std::string_view ids[] = {kOid1, kOid2};
    gw.CancelOrders(ids, 2);
    expect(kSdk[2], "DELETE /orders");
    gw.CancelMarketOrders(kTokenId);
    expect(kSdk[3], "cancel-market asset only");
    gw.CancelMarketOrders(kTokenId, kMkt);
    expect(kSdk[4], "cancel-market market+asset");
    gw.CancelAll();
    expect(kSdk[5], "cancel-all");
    ResetEx(200, {R"({"data":[],"next_cursor":"LTE="})"});
    gw.GetOpenOrders(kMkt, kTokenId);
    expect(kSdk[6], "GET /data/orders");
    ResetEx(200, {kOrderJson});
    gw.GetOrder(kOid1);
    expect(kSdk[7], "GET /data/order");
    ResetEx(200, {R"({"balance":"1","allowances":{}})"});
    gw.GetBalanceAllowance(true, kTokenId);
    expect(kSdk[8], "balance CONDITIONAL");
    gw.GetBalanceAllowance(false, "");
    expect(kSdk[9], "balance COLLATERAL");
    Section("SDK parity v2", f0);
}

void TestEndpointsV2() {
    const int f0 = g_fail;
    pm::ClobGateway gw = LiveGatewayEx();
    std::string next = "leftover";

    // Heartbeat: id returned, or "" if missing.
    ResetEx(200, {R"({"heartbeat_id":"aaaa-bbbb","status":"ok"})"});
    pm::ClobResult r = gw.PostHeartbeat(kHbId, &next);
    Check(r.ok && next == "aaaa-bbbb" && r.status == "ok", "heartbeat: id returned: " + r.error);
    ResetEx(200, {R"({"status":"ok"})"});
    r = gw.PostHeartbeat("aaaa-bbbb", &next);
    Check(r.ok && next.empty(), "heartbeat: response without id -> \"\"");
    ResetEx(200, {R"({"heartbeat_id":"x'y"})"});
    r = gw.PostHeartbeat("", &next);
    Check(!r.ok && next.empty(), "heartbeat: unsafe returned id accepted");

    // Multiple cancels.
    const std::string_view ids[] = {kOid1, kOid2};
    ResetEx(200, {std::string(R"({"canceled":[")") + kOid2 + R"(",")" + kOid1 + R"("],"not_canceled":{}})"});
    r = gw.CancelOrders(ids, 2);
    Check(r.ok && r.canceled.size() == 2 && r.status == "canceled", "CancelOrders: " + r.error);
    ResetEx(200, {std::string(R"({"canceled":[")") + kOid1 + R"("],"not_canceled":{")" + kOid2 +
                  R"(":"order not found"}})"});
    r = gw.CancelOrders(ids, 2);
    Check(!r.ok && r.canceled.size() == 1 && r.not_canceled.size() == 1 && Contains(r.error, "order not found") &&
              Contains(r.error, kOid2),
          "CancelOrders: id not found: " + r.error);
    ResetEx(200, {std::string(R"({"canceled":[")") + kOid1 + R"("],"not_canceled":{}})"});
    r = gw.CancelOrders(ids, 2);
    Check(!r.ok && Contains(r.error, "in neither"), "CancelOrders: id missing from both: " + r.error);

    // cancel-market: canceled[] / not_canceled{}.
    ResetEx(200, {std::string(R"({"canceled":[")") + kOid1 + R"(",")" + kOid2 + R"("],"not_canceled":{}})"});
    r = gw.CancelMarketOrders(kTokenId);
    Check(r.ok && r.canceled.size() == 2 && r.not_canceled.empty(), "cancel-market: " + r.error);
    CheckEq(g_ex.url, "https://clob.polymarket.com/cancel-market-orders", "cancel-market: URL");
    ResetEx(200, {std::string(R"({"canceled":[],"not_canceled":{")") + kOid1 + R"(":"already matched"}})"});
    r = gw.CancelMarketOrders(kTokenId);
    Check(!r.ok && r.not_canceled.size() == 1 && r.not_canceled[0].second == "already matched",
          "cancel-market: not_canceled: " + r.error);
    ResetEx(200, {R"({"canceled":[],"not_canceled":{}})"});
    r = gw.CancelMarketOrders(kTokenId);
    Check(r.ok && r.canceled.empty(), "cancel-market without open orders: ok");
    ResetEx(200, {R"({"canceled":[],"not_canceled":{}})"});
    r = gw.CancelAll();
    Check(r.ok && g_ex.body.empty() && g_ex.method == "DELETE", "cancel-all: " + r.error);
    CheckEq(g_ex.url, "https://clob.polymarket.com/cancel-all", "cancel-all: URL");

    // /data/orders: array of orders, paginated.
    ResetEx(200, {std::string(R"({"data":[)") + kOrderJson + R"(],"next_cursor":"MTAw","limit":100,"count":1})",
                  std::string(R"({"data":[)") + kOrderJson + R"(],"next_cursor":"LTE="})"});
    r = gw.GetOpenOrders(kMkt, kTokenId);
    Check(r.ok && r.orders.size() == 2 && g_ex.calls == 2, "GetOpenOrders paginated: " + r.error);
    Check(g_ex.urls.size() == 2 && Contains(g_ex.urls[1], "next_cursor=MTAw") &&
              Contains(g_ex.urls[0], "next_cursor=MA%3D%3D"),
          "GetOpenOrders: second page cursor");
    if (!r.orders.empty()) {
        const pm::OpenOrderInfo& o = r.orders[0];
        Check(o.id == kOid1 && o.status == "LIVE" && o.market == kMkt && o.asset_id == kTokenId && o.side == "BUY" &&
                  o.original_size == "100" && o.size_matched == "12.5" && o.price == "0.52" &&
                  o.order_type == "GTC" && o.created_at == 1765899000ULL && o.maker_address == kAddr,
              "GetOpenOrders: fields");
    }
    ResetEx(200, {R"({"data":[],"next_cursor":"LTE="})"});
    r = gw.GetOpenOrders(kMkt, "");
    Check(r.ok && r.orders.empty(), "GetOpenOrders empty");
    CheckEq(g_ex.url, std::string("https://clob.polymarket.com/data/orders?market=") + kMkt +
                          "&next_cursor=MA%3D%3D", "GetOpenOrders: empty asset_id omitted");
    // NEX: asset_id without market -> 400 on the server; here it is rejected earlier.
    ResetEx(200, {R"({"data":[],"next_cursor":"LTE="})"});
    r = gw.GetOpenOrders("", kTokenId);
    Check(!r.ok && r.orders.empty() && g_ex.calls == 0 && Contains(r.error, "asset_id requires market"),
          "NEX: asset_id without market rejected without a call: " + r.error);
    // NEX: a 400 from the server (e.g. "asset_id requires market", malformed id) =
    // unknown state: ok=false, no order returned as "empty".
    ResetEx(400, {R"({"error":"asset_id requires market"})"});
    r = gw.GetOpenOrders(kMkt, kTokenId);
    Check(!r.ok && r.orders.empty() && r.http_status == 400, "NEX: 400 on /data/orders -> ok=false (unknown)");
    ResetEx(200, {std::string(R"({"data":[)") + kOrderJson + R"(],"next_cursor":"MTAw"})",
                  R"({"error":"invalid next_cursor"})"});
    g_ex.statuses = {200, 400};
    r = gw.GetOpenOrders(kMkt, kTokenId);
    Check(!r.ok && r.orders.empty(), "NEX: 400 on the second page -> no partial list");
    ResetEx(200, {R"({"data":[],"next_cursor":"MTAw"})"});
    r = gw.GetOpenOrders(kMkt, kTokenId);
    Check(!r.ok && Contains(r.error, "does not advance") && g_ex.calls == 2, "cursor that does not advance: " + r.error);
    ResetEx(200, {R"([])"});
    r = gw.GetOpenOrders(kMkt, kTokenId);
    Check(!r.ok, "/data/orders: bare array accepted");
    ResetEx(200, {R"({"data":[{"status":"LIVE"}],"next_cursor":"LTE="})"});
    r = gw.GetOpenOrders(kMkt, kTokenId);
    Check(!r.ok, "/data/orders: order without id accepted");

    // /data/order/{id}.
    ResetEx(200, {kOrderJson});
    r = gw.GetOrder(kOid1);
    Check(r.ok && r.orders.size() == 1 && r.status == "LIVE" && r.orders[0].size_matched == "12.5",
          "GetOrder: " + r.error);
    for (const char* nf : {"null", "\"\"", "{}"}) {
        ResetEx(200, {nf});
        r = gw.GetOrder(kOid1);
        Check(!r.ok && Contains(r.error, "not found"), std::string("GetOrder not found (") + nf + "): " + r.error);
    }
    ResetEx(200, {std::string(R"({"id":")") + kOid2 + R"("})"});
    r = gw.GetOrder(kOid1);
    Check(!r.ok && Contains(r.error, "different"), "GetOrder: different id accepted");

    // /balance-allowance.
    ResetEx(200, {R"({"balance":"25000000","allowances":{"0xE111180000d2663C0091e4f400237545B87B996B":"115792089237316195423570985008687907853269984665640564039457584007913129639935","0xe2222d279d744050d28e00520010520000310F59":"0"}})"});
    r = gw.GetBalanceAllowance(false, "");
    Check(r.ok && r.balance.valid && r.balance.balance == "25000000" && r.balance.allowances.size() == 2 &&
              r.balance.allowances[0].first == "0xE111180000d2663C0091e4f400237545B87B996B",
          "balance-allowance V2: " + r.error);
    Check(Contains(g_ex.url, "signature_type=0&asset_type=COLLATERAL"), "default signature_type 0 (EOA)");
    ResetEx(200, {R"({"balance":"5000000","allowance":"0"})"});
    r = gw.GetBalanceAllowance(true, kTokenId);
    Check(r.ok && r.balance.allowances.size() == 1 && r.balance.allowances[0].first.empty(),
          "balance-allowance old form");
    ResetEx(200, {R"({"allowances":{}})"});
    r = gw.GetBalanceAllowance(false, "");
    Check(!r.ok, "missing balance accepted");
    ResetEx(200, {R"({"balance":"1"})"});
    r = gw.GetBalanceAllowance(true, "");
    Check(!r.ok && g_ex.calls == 0, "CONDITIONAL without token accepted");

    // rate-limit-tier (example from the documentation).
    const char* kTierJson =
        R"({"tier":"gold","usdc_volume":"612345.67","next_tier_threshold":2500000,"period":30,)"
        R"("tier_details":{"name":"gold","volume_threshold":500000,"cancel_rate_per_sec":800,)"
        R"("order_rate_per_sec":400,"order_burst":600,"cancel_burst":1200,"allow_negative":true},)"
        R"("rate_limit_multiplier":0.5,"effective_limits":{"order_rate_per_sec":200,"order_burst":300,)"
        R"("cancel_rate_per_sec":400,"cancel_burst":1200}})";
    ResetEx(200, {kTierJson});
    r = gw.GetRateLimitTier();
    Check(r.ok && r.tier.valid && r.tier.tier == "gold" && r.tier.period_days == 30 && r.tier.effective &&
              r.tier.order_rate_per_sec == 200 && r.tier.order_burst == 300 && r.tier.cancel_rate_per_sec == 400 &&
              r.tier.cancel_burst == 1200 && r.tier.allow_negative && r.tier.multiplier == 0.5,
          "rate-limit-tier: " + r.error);
    CheckEq(g_ex.url, "https://clob.polymarket.com/v1/user/rate-limit-tier", "tier: URL");
    CheckL2Ex("GET", "/v1/user/rate-limit-tier", "tier");
    ResetEx(200, {R"({"tier":"bronze","period":30,"tier_details":{"order_rate_per_sec":10,"order_burst":20,"cancel_rate_per_sec":30,"cancel_burst":40,"allow_negative":false}})"});
    r = gw.GetRateLimitTier();
    Check(r.ok && !r.tier.effective && r.tier.order_rate_per_sec == 10 && r.tier.cancel_burst == 40 &&
              !r.tier.allow_negative,
          "tier without effective_limits");
    ResetEx(200, {R"({"tier":"gold"})"});
    r = gw.GetRateLimitTier();
    Check(!r.ok, "tier without tier_details accepted");
    Section("endpoint v2", f0);
}

void TestErrorsV2() {
    const int f0 = g_fail;
    pm::ClobGateway gw = LiveGatewayEx();
    std::string next;
    const std::string_view ids[] = {kOid1};
    struct Call { const char* name; pm::ClobResult (*fn)(pm::ClobGateway&); };
    const Call calls[] = {
        {"CancelOrders", [](pm::ClobGateway& g) { const std::string_view x[] = {kOid1}; return g.CancelOrders(x, 1); }},
        {"CancelMarketOrders", [](pm::ClobGateway& g) { return g.CancelMarketOrders(kTokenId); }},
        {"CancelAll", [](pm::ClobGateway& g) { return g.CancelAll(); }},
        {"PostHeartbeat", [](pm::ClobGateway& g) { std::string n; return g.PostHeartbeat("", &n); }},
        {"GetOpenOrders", [](pm::ClobGateway& g) { return g.GetOpenOrders(kMkt, kTokenId); }},
        {"GetOrder", [](pm::ClobGateway& g) { return g.GetOrder(kOid1); }},
        {"GetBalanceAllowance", [](pm::ClobGateway& g) { return g.GetBalanceAllowance(false, ""); }},
        {"GetRateLimitTier", [](pm::ClobGateway& g) { return g.GetRateLimitTier(); }},
    };
    struct E { long status; const char* body; const char* expect; };
    const E http[] = {
        {401, R"({"error":"Invalid API key"})", "Invalid API key"},
        {429, R"({"error":"Too Many Requests"})", "429"},
        {500, "upstream connect error", "upstream connect error"},
        {503, R"({"error":"cancel only","code":"cancel_only_mode","retry_after_seconds":30})", "cancel_only_mode"},
    };
    for (const Call& c : calls) {
        for (const E& e : http) {
            ResetEx(e.status, {e.body});
            if (e.status == 429) g_ex.rl_lines.push_back("Retry-After: 3");
            const pm::ClobResult r = c.fn(gw);
            Check(!r.ok && r.http_status == e.status && Contains(r.error, e.expect) && r.raw_response == e.body,
                  std::string(c.name) + ": HTTP " + std::to_string(e.status) + " not reported: " + r.error);
            // The rate-limit headers stay available on errors too.
            Check(r.rl.valid && r.rl.remaining == 41.5 && (e.status != 429 || r.rl.retry_after_s == 3),
                  std::string(c.name) + ": RateMeta lost on HTTP " + std::to_string(e.status));
        }
        ResetEx(200, {"{not json"});
        pm::ClobResult r = c.fn(gw);
        Check(!r.ok && !r.error.empty(), std::string(c.name) + ": malformed JSON accepted");
        ResetEx(200, {}, 28);
        r = c.fn(gw);
        Check(!r.ok && Contains(r.error, "transport") && Contains(r.error, "28") && !r.rl.valid,
              std::string(c.name) + ": transport error: " + r.error);
    }

    // Unsafe ids: nothing sent.
    ResetEx(200, {"{}"});
    const std::string_view bad_ids[] = {"0xab'cd", "a b", "x/y", "", "a\"b", "a\\b", "a?b", "a%2F"};
    for (const std::string_view b : bad_ids) {
        gw.CancelOrders(&b, 1);
        gw.GetOrder(b);
        if (!b.empty()) {
            gw.PostHeartbeat(b, &next);
            gw.CancelMarketOrders(b);
            gw.GetOpenOrders(b, "");
            gw.GetBalanceAllowance(true, b);
        }
    }
    Check(g_ex.calls == 0, "unsafe id sent (" + std::to_string(g_ex.calls) + " sends)");
    Check(!gw.CancelOrders(ids, 0).ok && !gw.CancelOrders(nullptr, 1).ok && !gw.CancelMarketOrders("", "").ok &&
              !gw.GetOpenOrders("", "").ok && g_ex.calls == 0,
          "empty arguments sent");

    // dry-run: DELETE and heartbeat are not sent, GETs are.
    pm::ClobGateway dry(kHost, Creds(), kAddr);
    dry.SetTransportEx(&FakeTransportEx);
    ResetEx(200, {R"({"canceled":[],"not_canceled":{}})"});
    pm::ClobResult r = dry.CancelAll();
    Check(!r.ok && r.error == "dry-run (not sent)" && g_ex.calls == 0 &&
              r.request_headers.count("POLY_SIGNATURE") == 1,
          "dry-run: cancel-all sent");
    r = dry.CancelOrders(ids, 1);
    Check(!r.ok && g_ex.calls == 0 && r.request_body == std::string("[\"") + kOid1 + "\"]", "dry-run: CancelOrders");
    r = dry.CancelMarketOrders(kTokenId);
    Check(!r.ok && g_ex.calls == 0, "dry-run: cancel-market sent");
    r = dry.PostHeartbeat("", &next);
    Check(!r.ok && g_ex.calls == 0 && r.request_body == R"({"heartbeat_id":""})",
          "dry-run: HEARTBEAT SENT (must be impossible)");
    ResetEx(200, {R"({"balance":"1","allowances":{}})"});
    r = dry.GetBalanceAllowance(false, "");
    Check(r.ok && g_ex.calls == 1, "dry-run: the read-only GET must be sent");
    ResetEx(200, {R"({"data":[],"next_cursor":"LTE="})"});
    r = dry.GetOpenOrders(kMkt, kTokenId);
    Check(r.ok && g_ex.calls == 1, "dry-run: GetOpenOrders must be sent");
    ResetEx(200, {kOrderJson});
    r = dry.GetOrder(kOid1);
    Check(r.ok && g_ex.calls == 1, "dry-run: GetOrder must be sent");
    ResetEx(200, {R"({"tier":"gold","period":30,"tier_details":{}})"});
    r = dry.GetRateLimitTier();
    Check(r.ok && g_ex.calls == 1, "dry-run: GetRateLimitTier must be sent");

    // Incomplete credentials: nothing is sent.
    pm::ClobGateway nocreds(kHost, pm::Credentials{}, kAddr);
    nocreds.SetTransportEx(&FakeTransportEx);
    nocreds.set_dry_run(false);
    ResetEx(200, {"{}"});
    for (const Call& c : calls) {
        const pm::ClobResult x = c.fn(nocreds);
        Check(!x.ok && Contains(x.error, "credentials"), std::string(c.name) + ": without credentials");
    }
    Check(g_ex.calls == 0, "without credentials: something was sent");
    pm::ClobGateway noex = LiveGatewayEx();
    noex.SetTransportEx(nullptr);
    r = noex.CancelAll();
    Check(!r.ok && Contains(r.error, "Ex transport not set"), "null TransportEx");
    Section("errors v2", f0);
}

void TestRateMetaBuckets() {
    const int f0 = g_fail;
    pm::ClobGateway gw = LiveGatewayEx();
    struct B { const char* name; bool cancel; pm::ClobResult (*fn)(pm::ClobGateway&); const char* resp; };
    const B all[] = {
        {"CancelOrders", true, [](pm::ClobGateway& g) { const std::string_view x[] = {kOid1}; return g.CancelOrders(x, 1); },
         R"({"canceled":["0xf1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1"],"not_canceled":{}})"},
        {"CancelMarketOrders", true, [](pm::ClobGateway& g) { return g.CancelMarketOrders(kTokenId); },
         R"({"canceled":[],"not_canceled":{}})"},
        {"CancelAll", true, [](pm::ClobGateway& g) { return g.CancelAll(); }, R"({"canceled":[],"not_canceled":{}})"},
        {"CancelOrderEx", true, [](pm::ClobGateway& g) { return g.CancelOrderEx("0xabc123"); },
         R"({"canceled":["0xabc123"],"not_canceled":{}})"},
        {"PostHeartbeat", false, [](pm::ClobGateway& g) { std::string n; return g.PostHeartbeat("", &n); },
         R"({"status":"ok"})"},
        {"GetOpenOrders", false, [](pm::ClobGateway& g) { return g.GetOpenOrders(kMkt, kTokenId); },
         R"({"data":[],"next_cursor":"LTE="})"},
        {"GetOrder", false, [](pm::ClobGateway& g) { return g.GetOrder(kOid1); }, kOrderJson},
        {"GetBalanceAllowance", false, [](pm::ClobGateway& g) { return g.GetBalanceAllowance(false, ""); },
         R"({"balance":"1","allowances":{}})"},
        {"GetRateLimitTier", false, [](pm::ClobGateway& g) { return g.GetRateLimitTier(); },
         R"({"tier":"gold","period":30,"tier_details":{}})"},
        {"PlaceOrderEx", false,
         [](pm::ClobGateway& g) { return g.PlaceOrderEx(Order1(), pm::Exchange::CtfExchange, g_key); },
         R"({"success":true,"orderID":"0x1","status":"live"})"},
    };
    for (const B& b : all) {
        ResetEx(200, {b.resp});
        g_ex.rl_lines.push_back(b.cancel ? "Poly-RateLimit-Remaining: -7" : "Poly-RateLimit-Remaining: 99");
        g_ex.rl_lines.push_back("Poly-RateLimit-Warning: true");
        const pm::ClobResult r = b.fn(gw);
        Check(r.ok, std::string(b.name) + ": " + r.error);
        Check(r.rl.valid && r.rl.cancel_bucket == b.cancel && g_ex.saw_cancel_bucket == b.cancel &&
                  r.rl.remaining == (b.cancel ? -7.0 : 99.0) && r.rl.reset_s == 1765900123ULL &&
                  std::string(r.rl.tier) == "gold" && r.rl.warning,
              std::string(b.name) + ": wrong RateMeta or bucket");
    }
    // The original variants stay on Transport and do not touch rl.
    ResetEx(200, {"{}"});
    ResetFake(200, R"({"success":true,"orderID":"0x1","status":"live"})");
    pm::ClobResult r = gw.PlaceOrder(Order1(), pm::Exchange::CtfExchange, g_key);
    Check(r.ok && g_fake.calls == 1 && g_ex.calls == 0 && !r.rl.valid, "PlaceOrder must stay on Transport");
    CheckEq(g_fake.body, kBody1, "PlaceOrder: body unchanged");
    ResetFake(200, R"({"canceled":["0xabc123"],"not_canceled":{}})");
    r = gw.CancelOrder("0xabc123");
    Check(r.ok && g_fake.calls == 1 && g_ex.calls == 0, "CancelOrder must stay on Transport");
    // PlaceOrdersEx: same body as the original, but on TransportEx; then back to Transport.
    const pm::Order two[] = {Order1(), Order2(true)};
    ResetEx(200, {R"([{"success":true,"orderID":"0x1","status":"live"},{"success":true,"orderID":"0x2","status":"live"}])"});
    ResetFake(200, "{}");
    r = gw.PlaceOrdersEx(two, 2, pm::Exchange::CtfExchange, g_key);
    Check(r.ok && g_ex.calls == 1 && g_fake.calls == 0 && r.rl.valid && !r.rl.cancel_bucket, "PlaceOrdersEx: " + r.error);
    CheckEq(g_ex.body, kBatch, "PlaceOrdersEx: body = SDK");
    CheckL2(g_ex.headers, "POST", "/orders", g_ex.body, "PlaceOrdersEx");
    ResetFake(200, R"({"canceled":["0xabc123"],"not_canceled":{}})");
    ResetEx(200, {"{}"});
    r = gw.CancelOrder("0xabc123");
    Check(g_fake.calls == 1 && g_ex.calls == 0, "after an Ex variant the gateway must go back to Transport");
    Section("RateMeta bucket", f0);
}

// ---------------------------------------------------------------------------
//  Local HTTP/1.1 server (loopback) for CurlTransportEx
// ---------------------------------------------------------------------------
// One thread, poll on the listening socket + connections, keep-alive. The response
// depends on the path. Counts the accepted connections (curl pool).
class LocalHttp {
public:
    bool Start() {
        lfd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        if (lfd_ < 0) return false;
        const int one = 1;
        ::setsockopt(lfd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a.sin_port = 0;
        if (::bind(lfd_, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0 || ::listen(lfd_, 8) != 0) return false;
        socklen_t len = sizeof a;
        ::getsockname(lfd_, reinterpret_cast<sockaddr*>(&a), &len);
        port_ = ntohs(a.sin_port);
        th_ = std::thread([this] { Loop(); });
        return true;
    }
    ~LocalHttp() {
        stop_ = true;
        if (th_.joinable()) th_.join();
        for (auto& c : conns_) ::close(c.fd);
        if (lfd_ >= 0) ::close(lfd_);
    }
    std::string Url(const char* path) const { return "http://127.0.0.1:" + std::to_string(port_) + path; }
    int accepts() const { return accepts_.load(); }
    std::string last_method() { std::lock_guard<std::mutex> g(mu_); return last_method_; }
    std::string last_body() { std::lock_guard<std::mutex> g(mu_); return last_body_; }

private:
    struct Conn { int fd; std::string buf; };

    static std::string Response(const std::string& path) {
        std::string status = "200 OK", extra, body = "{}";
        if (path == "/rl-ok") {
            extra = "Poly-RateLimit-Remaining: 12.5\r\nPoly-RateLimit-Reset: 1765900123\r\nPoly-RateLimit-Tier: gold\r\n";
        } else if (path == "/rl-429") {
            status = "429 Too Many Requests";
            extra = "Retry-After: 7\r\nPoly-RateLimit-Remaining: 0\r\nPoly-RateLimit-Reset: 1765900130\r\n"
                    "Poly-RateLimit-Tier: gold\r\n";
            body = R"({"error":"Too Many Requests"})";
        } else if (path == "/rl-neg") {
            extra = "Poly-RateLimit-Remaining: -3.5\r\nPoly-RateLimit-Tier: platinum-extended-tier\r\n"
                    "Poly-RateLimit-Warning: true\r\n";
        } else if (path == "/rl-lower") {
            extra = "poly-ratelimit-remaining: 4\r\npoly-ratelimit-tier: silver\r\n";
        } else if (path == "/interim") {
            // 1xx with a rate-limit header, then the final one without: only the
            // final one must count.
            return "HTTP/1.1 100 Continue\r\nPoly-RateLimit-Remaining: 1\r\nPoly-RateLimit-Tier: stale\r\n\r\n"
                   "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n"
                   "Connection: keep-alive\r\nPoly-RateLimit-Reset: 1765900999\r\n\r\n{}";
        } else if (path == "/cancel-all") {
            extra = "Poly-RateLimit-Remaining: -12\r\nPoly-RateLimit-Reset: 1765900200\r\nPoly-RateLimit-Tier: gold\r\n";
            body = R"({"canceled":["0x1","0x2"],"not_canceled":{}})";
        }
        return "HTTP/1.1 " + status + "\r\nContent-Type: application/json\r\nContent-Length: " +
               std::to_string(body.size()) + "\r\nConnection: keep-alive\r\n" + extra + "\r\n" + body;
    }

    // A complete request in c.buf? Then answer and consume it.
    bool Serve(Conn& c) {
        for (;;) {
            const std::size_t end = c.buf.find("\r\n\r\n");
            if (end == std::string::npos) return true;
            std::size_t clen = 0;
            std::string lower = c.buf.substr(0, end);
            for (auto& ch : lower) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
            const std::size_t cl = lower.find("\r\ncontent-length:");
            if (cl != std::string::npos) clen = std::strtoul(lower.c_str() + cl + 17, nullptr, 10);
            if (c.buf.size() < end + 4 + clen) return true;
            const std::size_t sp1 = c.buf.find(' ');
            const std::size_t sp2 = c.buf.find(' ', sp1 + 1);
            const std::string method = c.buf.substr(0, sp1);
            std::string path = c.buf.substr(sp1 + 1, sp2 - sp1 - 1);
            const std::size_t q = path.find('?');
            if (q != std::string::npos) path.resize(q);
            {
                std::lock_guard<std::mutex> g(mu_);
                last_method_ = method;
                last_body_ = c.buf.substr(end + 4, clen);
            }
            c.buf.erase(0, end + 4 + clen);
            const std::string resp = Response(path);
            if (::send(c.fd, resp.data(), resp.size(), MSG_NOSIGNAL) != static_cast<ssize_t>(resp.size())) return false;
        }
    }

    void Loop() {
        while (!stop_) {
            std::vector<pollfd> p;
            p.push_back({lfd_, POLLIN, 0});
            for (const auto& c : conns_) p.push_back({c.fd, POLLIN, 0});
            if (::poll(p.data(), p.size(), 20) <= 0) continue;
            if (p[0].revents & POLLIN) {
                const int fd = ::accept(lfd_, nullptr, nullptr);
                if (fd >= 0) {
                    ++accepts_;
                    conns_.push_back({fd, {}});
                }
            }
            for (std::size_t i = 1; i < p.size(); ++i) {
                if (!(p[i].revents & (POLLIN | POLLHUP | POLLERR))) continue;
                Conn* c = nullptr;
                for (auto& x : conns_) if (x.fd == p[i].fd) c = &x;
                if (!c) continue;
                char buf[4096];
                const ssize_t n = ::recv(c->fd, buf, sizeof buf, 0);
                if (n <= 0 || (c->buf.append(buf, static_cast<std::size_t>(n)), !Serve(*c))) {
                    ::close(c->fd);
                    c->fd = -1;
                }
            }
            conns_.erase(std::remove_if(conns_.begin(), conns_.end(), [](const Conn& c) { return c.fd < 0; }),
                         conns_.end());
        }
    }

    int lfd_{-1};
    std::uint16_t port_{0};
    std::thread th_;
    std::atomic<bool> stop_{false};
    std::atomic<int> accepts_{0};
    std::vector<Conn> conns_;
    std::mutex mu_;
    std::string last_method_, last_body_;
};

// Per-thread timeout (e.g. a heartbeat thread): a server that accepts the connection
// (backlog) but never answers. With SetThreadCurlTimeouts(300) the request
// drops in ~0.3 s; another thread stays on the global timeouts (1 s).
void TestThreadTimeouts() {
    const int f0 = g_fail;
    const int lfd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t al = sizeof a;
    if (lfd < 0 || ::bind(lfd, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0 || ::listen(lfd, 8) != 0 ||
        ::getsockname(lfd, reinterpret_cast<sockaddr*>(&a), &al) != 0) {
        Check(false, "mute server: startup failed");
        if (lfd >= 0) ::close(lfd);
        Section("timeout thread", f0);
        return;
    }
    const std::string url = "http://127.0.0.1:" + std::to_string(ntohs(a.sin_port)) + "/mute";
    pm::SetCurlTimeouts(1000, 500);
    auto timed = [&url](long* ms) {
        std::string out;
        long st = 0;
        pm::RateMeta meta;
        const auto t0 = std::chrono::steady_clock::now();
        const int rc = pm::CurlTransportEx(url, "GET", "", {}, &out, &st, &meta);
        *ms = static_cast<long>(
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
        return rc;
    };
    long other_ms = 0;
    int other_rc = 0;
    std::thread other([&] { other_rc = timed(&other_ms); });
    pm::SetThreadCurlTimeouts(300, 200);
    long ms = 0;
    const int rc = timed(&ms);
    pm::SetThreadCurlTimeouts(0, 0);
    other.join();
    Check(rc != 0 && ms >= 250 && ms < 800, "thread timeout: " + std::to_string(ms) + " ms (expected ~300)");
    Check(other_rc != 0 && other_ms >= 900, "other thread on the globals: " + std::to_string(other_ms) + " ms (expected ~1000)");
    long back = 0;
    (void)timed(&back);
    Check(back >= 900, "SetThreadCurlTimeouts(0, 0): globals again (" + std::to_string(back) + " ms)");
    ::close(lfd);
    Section("timeout thread", f0);
}

void TestCurlLocal() {
    const int f0 = g_fail;
    pm::SetCurlTimeouts(3000, 1000);
    LocalHttp srv;
    if (!srv.Start()) {
        Check(false, "local server: startup failed");
        Section("local curl", f0);
        return;
    }
    std::string out;
    long st = 0;
    pm::RateMeta m;
    int rc = pm::CurlTransportEx(srv.Url("/rl-ok"), "GET", "", {}, &out, &st, &m);
    Check(rc == 0 && st == 200 && m.valid && m.remaining == 12.5 && m.reset_s == 1765900123ULL &&
              std::string(m.tier) == "gold" && !m.warning && m.retry_after_s == 0,
          "CurlTransportEx: meta from a 200 (rc=" + std::to_string(rc) + ")");
    rc = pm::CurlTransportEx(srv.Url("/rl-429"), "POST", "{}", {}, &out, &st, &m);
    Check(rc == 0 && st == 429 && m.valid && m.retry_after_s == 7 && m.remaining == 0 && m.reset_s == 1765900130ULL &&
              out == R"({"error":"Too Many Requests"})",
          "CurlTransportEx: 429 with Retry-After");
    rc = pm::CurlTransportEx(srv.Url("/rl-neg"), "DELETE", "", {}, &out, &st, &m);
    Check(rc == 0 && m.remaining == -3.5 && m.warning && std::strlen(m.tier) == 15 && m.retry_after_s == 0,
          "CurlTransportEx: negative remaining, warning, truncated tier, no leftovers from the 429");
    rc = pm::CurlTransportEx(srv.Url("/rl-lower"), "GET", "", {}, &out, &st, &m);
    Check(rc == 0 && m.remaining == 4 && std::string(m.tier) == "silver", "CurlTransportEx: lower-case headers");
    m.cancel_bucket = true;
    rc = pm::CurlTransportEx(srv.Url("/plain"), "GET", "", {}, &out, &st, &m);
    Check(rc == 0 && st == 200 && !m.valid && m.remaining == 0 && m.tier[0] == 0 && m.cancel_bucket,
          "CurlTransportEx: response without headers clears meta (caller's bucket kept)");
    rc = pm::CurlTransportEx(srv.Url("/interim"), "GET", "", {}, &out, &st, &m);
    Check(rc == 0 && st == 200 && m.valid && m.reset_s == 1765900999ULL && m.remaining == 0 && m.tier[0] == 0 &&
              m.cancel_bucket,
          "CurlTransportEx: 1xx block headers not cleared by the final response");
    rc = pm::CurlTransportEx(srv.Url("/rl-ok"), "GET", "", {}, &out, &st, nullptr);
    Check(rc == 0 && st == 200, "CurlTransportEx with null meta");
    Check(pm::CurlTransportEx(srv.Url("/x"), "GET", "", {{"X", "a\r\nB: c"}}, &out, &st, &m) == -1,
          "CurlTransportEx: CR/LF in a header accepted");

    // Real gateway on the loopback: cancel-all, negative remaining preserved.
    pm::ClobGateway gw(srv.Url(""), Creds(), kAddr);
    gw.set_dry_run(false);
    pm::ClobResult r = gw.CancelAll();
    Check(r.ok && r.canceled.size() == 2 && r.rl.valid && r.rl.cancel_bucket && r.rl.remaining == -12 &&
              r.rl.reset_s == 1765900200ULL && srv.last_method() == "DELETE" && srv.last_body().empty(),
          "gateway on the loopback: cancel-all with negative remaining: " + r.error);
    const std::string_view one[] = {kOid1};
    r = gw.CancelOrders(one, 1);
    Check(srv.last_method() == "DELETE" && srv.last_body() == std::string("[\"") + kOid1 + "\"]",
          "gateway on the loopback: DELETE with a body reached the server");

    // Shared pool: new server, 4 alternating requests -> only 1 connection.
    LocalHttp pool;
    if (pool.Start()) {
        int bad = 0;
        bad += pm::CurlTransport(pool.Url("/plain"), "GET", "", {}, &out, &st) != 0;
        bad += pm::CurlTransportEx(pool.Url("/rl-ok"), "GET", "", {}, &out, &st, &m) != 0;
        bad += pm::CurlTransport(pool.Url("/plain"), "POST", "{}", {}, &out, &st) != 0;
        bad += pm::CurlTransportEx(pool.Url("/rl-neg"), "DELETE", "", {}, &out, &st, &m) != 0;
        Check(bad == 0, "pool: failed requests");
        Check(pool.accepts() == 1, "CurlTransport and CurlTransportEx do not share the pool: " +
                                       std::to_string(pool.accepts()) + " connections");
    } else {
        Check(false, "pool server: startup failed");
    }
    // Closed port: error, meta cleared.
    m.valid = true;
    rc = pm::CurlTransportEx("http://127.0.0.1:1/x", "GET", "", {}, &out, &st, &m);
    Check(rc > 0 && st == 0 && !m.valid, "CurlTransportEx: closed port");
    Section("local curl", f0);
}

}  // namespace

// ---------------------------------------------------------------------------
// Type 3 (deposit wallet). The expected signature is the polymarket-client
// 0.24.0 vector (see order_selftest.cpp, TestPoly1271): same order as Order1 with
// maker = signer = beacon deposit wallet of Hardhat #0 and builder 0xab..ab.
constexpr char kDw[] = "0xBc0fF067b7740Eff76C1ca93c875Ba6B890d6B50";     // beacon of kAddr
constexpr char kDwUups[] = "0xdf8b9E8f9AB23f261F6e1B171B7454ae6E46Ba76";  // UUPS of kAddr
constexpr char kSigT3Head[] =
    "0x47246b3257c366a41fd6f5fdaa75d72a74721ffe0a834c2a2ca6106f0d339a112b1a5c91ba036c2be1717f2fbe2934c16c"
    "0fdaa71672820cc715556a85938ba51b3264e159346253e26a64e00b69032db0e7d32f94628de3e6eecb50304d7af3d2eb"
    "d7fcbf4a9c027cc1cf3c21b640108b9fb650255024f36f7ecb3274565835d34f726465722875696e743235362073616c74";

pm::Order OrderT3(const char* wallet) {
    pm::Order o = Order1();
    o.maker = wallet;
    o.signer = wallet;
    o.signature_type = pm::SignatureType::DepositWallet;
    o.builder = "0xabababababababababababababababababababababababababababababababab";
    return o;
}

void TestDepositWalletGateway() {
    const int f0 = g_fail;
    pm::ClobGateway gw = LiveGatewayEx();
    ResetEx(200, {R"({"success":true,"orderID":"0xc902d3e0c6ee216c4b7120ead88ac7dd1684679c49feb81948af2598b7d74e78","status":"live"})"});
    pm::ClobResult r = gw.PlaceOrderEx(OrderT3(kDw), pm::Exchange::CtfExchange, g_key, {"GTC", true, false});
    Check(r.ok && r.order_id == "0xc902d3e0c6ee216c4b7120ead88ac7dd1684679c49feb81948af2598b7d74e78",
          "type 3: PlaceOrderEx: " + r.error);
    Check(Contains(g_ex.body, (std::string("\"maker\":\"") + kDw + "\"").c_str()) &&
              Contains(g_ex.body, (std::string("\"signer\":\"") + kDw + "\"").c_str()) &&
              Contains(g_ex.body, "\"signatureType\":3") &&
              Contains(g_ex.body, "\"builder\":\"0xabababab") && Contains(g_ex.body, "\"postOnly\":true"),
          "type 3: body fields");
    Check(Contains(g_ex.body, (std::string("\"signature\":\"") + kSigT3Head).c_str()), "type 3: signature differs from the SDK");
    const auto sp = g_ex.body.find("\"signature\":\"");
    const auto se = sp == std::string::npos ? sp : g_ex.body.find('"', sp + 13);
    Check(se != std::string::npos && se - (sp + 13) == 636, "type 3: 317-byte signature in the body");
    CheckL2Ex("POST", "/order", "type 3");   // POLY_ADDRESS = EOA, not the wallet
    // UUPS wallet of the same EOA: accepted.
    ResetEx(200, {R"({"success":true,"orderID":"0x2","status":"live"})"});
    r = gw.PlaceOrderEx(OrderT3(kDwUups), pm::Exchange::NegRiskCtfExchange, g_key);
    Check(r.ok, "type 3: UUPS wallet rejected: " + r.error);
    // Local rejections (nothing sent).
    ResetEx(200, {R"({"success":true,"orderID":"0x3","status":"live"})"});
    pm::Order bad = OrderT3(kDw);
    bad.maker = kAddr;
    r = gw.PlaceOrderEx(bad, pm::Exchange::CtfExchange, g_key);
    Check(!r.ok && g_ex.calls == 0 && Contains(r.error, "maker"), "type 3: maker != signer accepted");
    r = gw.PlaceOrderEx(OrderT3("0x94bF330955A0b957662fEaF878dE77bf25f76cD9"), pm::Exchange::CtfExchange, g_key);
    Check(!r.ok && g_ex.calls == 0 && Contains(r.error, "is not a deposit wallet"),
          "type 3: wallet of another EOA accepted");
    r = gw.PlaceOrderEx(OrderT3(kAddr), pm::Exchange::CtfExchange, g_key);
    Check(!r.ok && g_ex.calls == 0, "type 3: EOA as wallet accepted");
    // Type 0 regression: signer must stay POLY_ADDRESS.
    ResetEx(200, {R"({"success":true,"orderID":"0x4","status":"live"})"});
    r = gw.PlaceOrderEx(Order1(), pm::Exchange::CtfExchange, g_key);
    Check(r.ok && Contains(g_ex.body, "\"signatureType\":0"), "type 0 after type 3: " + r.error);
    pm::Order t0w = Order1();
    t0w.signer = kDw;
    t0w.maker = kDw;
    r = gw.PlaceOrderEx(t0w, pm::Exchange::CtfExchange, g_key);
    Check(!r.ok && Contains(r.error, "POLY_ADDRESS"), "type 0 with signer = wallet accepted");
    // Malformed type 3 signature in the serializer.
    std::string out, err;
    Check(!pm::AppendOrderEnvelope(OrderT3(kDw), "0x" + std::string(130, 'a'), kApiKey, {}, &out, &err),
          "type 3: signature without trailer accepted");
    Check(!pm::AppendOrderEnvelope(OrderT3(kDw), "0x" + std::string(2 * (65 + 64 + 2), 'a') + "", kApiKey, {}, &out, &err),
          "type 3: inconsistent type length accepted");
    Check(pm::AppendOrderEnvelope(OrderT3(kDw), "0x" + std::string(2 * (65 + 64 + 3), 'a') + "0003", kApiKey, {}, &out, &err),
          "type 3: consistent trailer rejected: " + err);
    Section("type 3 gateway", f0);

    // /balance-allowance/update + read back.
    const int f1 = g_fail;
    gw.set_signature_type(pm::SignatureType::DepositWallet);
    ResetEx(200, {"", R"({"balance":"1000000","allowances":{"0xE111180000d2663C0091e4f400237545B87B996B":"115792089237316195423570985008687907853269984665640564039457584007913129639935"}})"});
    r = gw.GetBalanceAllowanceUpdate();
    Check(r.ok && r.balance.valid && r.balance.balance == "1000000" && g_ex.calls == 2,
          "update: " + r.error);
    Check(g_ex.urls.size() == 2 &&
              g_ex.urls[0] == "https://clob.polymarket.com/balance-allowance/update?asset_type=COLLATERAL&signature_type=3" &&
              g_ex.urls[1] == "https://clob.polymarket.com/balance-allowance?signature_type=3&asset_type=COLLATERAL",
          "update: URL (" + (g_ex.urls.empty() ? std::string() : g_ex.urls[0]) + ")");
    ResetEx(500, {R"({"error":"boom"})"});
    r = gw.GetBalanceAllowanceUpdate();
    Check(!r.ok && g_ex.calls == 1 && Contains(r.error, "update") && Contains(r.error, "500"),
          "update: HTTP 500 not reported: " + r.error);
    CheckL2Ex("GET", "/balance-allowance/update", "update");   // HMAC on the path without the query
    ResetEx(200, {"{}", R"({"allowances":{}})"});
    r = gw.GetBalanceAllowanceUpdate();
    Check(!r.ok && g_ex.calls == 2 && Contains(r.error, "after the update"), "update: read back without balance accepted");
    ResetEx(0, {}, 7);
    r = gw.GetBalanceAllowanceUpdate();
    Check(!r.ok && Contains(r.error, "update"), "update: transport error not reported: " + r.error);
    pm::ClobGateway dry(kHost, Creds(), kAddr);
    dry.SetTransportEx(&FakeTransportEx);
    dry.set_signature_type(pm::SignatureType::DepositWallet);
    ResetEx(200, {"", R"({"balance":"7"})"});
    r = dry.GetBalanceAllowanceUpdate();
    Check(r.ok && g_ex.calls == 2, "update: not sent in dry-run: " + r.error);
    pm::Credentials none;
    pm::ClobGateway nocred(kHost, none, kAddr);
    nocred.SetTransportEx(&FakeTransportEx);
    ResetEx(200, {""});
    r = nocred.GetBalanceAllowanceUpdate();
    Check(!r.ok && g_ex.calls == 0, "update without credentials sent");
    Section("balance update", f1);
}

// /rewards/user and /rewards/user/percentages (CLOB documentation, L2).
void TestRewardsEndpoints() {
    const int f0 = g_fail;
    pm::ClobGateway gw = LiveGatewayEx();
    const char* kWallet = "0x1111111111111111111111111111111111111111";
    ResetEx(200, {std::string(R"({"limit":100,"count":1,"next_cursor":"MTAw","data":[{"date":"2026-12-24T00:00:00Z","condition_id":")") +
                      kMkt + R"(","asset_address":"0xC011","maker_address":"0x1111","earnings":0.237519,"asset_rate":1}]})",
                  R"({"limit":100,"count":1,"next_cursor":"LTE=","data":[{"date":"2026-12-24T00:00:00Z","condition_id":"0xother","earnings":"0.5"}]})"});
    pm::ClobResult r = gw.GetRewardEarnings("2026-12-24", kWallet);
    Check(r.ok && r.earnings.size() == 2 && g_ex.calls == 2, "GetRewardEarnings paginated: " + r.error);
    if (r.earnings.size() == 2)
        Check(r.earnings[0].condition_id == kMkt && r.earnings[0].earnings == 0.237519 && r.earnings[0].has_rate &&
                  r.earnings[0].asset_rate == 1 && r.earnings[1].earnings == 0.5 && !r.earnings[1].has_rate,
              "GetRewardEarnings: fields (number and string)");
    Check(g_ex.urls.size() == 2 &&
              g_ex.urls[0] == std::string("https://clob.polymarket.com/rewards/user?date=2026-12-24&signature_type=0&maker_address=") + kWallet &&
              Contains(g_ex.urls[1], "next_cursor=MTAw"),
          "GetRewardEarnings: query (" + (g_ex.urls.empty() ? std::string() : g_ex.urls[0]) + ")");
    CheckL2Ex("GET", "/rewards/user", "GetRewardEarnings");
    ResetEx(200, {R"({"data":[],"next_cursor":"LTE="})"});
    r = gw.GetRewardEarnings("2026-12-24", kWallet, false);
    Check(r.ok && r.earnings.empty() && !Contains(g_ex.url, "signature_type"), "GetRewardEarnings without signature_type");
    Check(!gw.GetRewardEarnings("24/12/2026", kWallet).ok && !gw.GetRewardEarnings("2026-12-24", "0x1?a").ok,
          "GetRewardEarnings: invalid date or address rejected");
    ResetEx(400, {R"({"error":"invalid signature_type"})"});
    r = gw.GetRewardEarnings("2026-12-24", kWallet);
    Check(!r.ok && r.http_status == 400 && Contains(r.error, "invalid signature_type"), "GetRewardEarnings 400: " + r.error);

    ResetEx(200, {std::string("{\"") + kMkt + R"(":12.5,"0xother":20})"});
    r = gw.GetRewardPercentages(kWallet);
    Check(r.ok && r.reward_pct.size() == 2 && r.reward_pct[0].first == kMkt && r.reward_pct[0].second == 12.5,
          "GetRewardPercentages: " + r.error);
    CheckEq(g_ex.url, std::string("https://clob.polymarket.com/rewards/user/percentages?signature_type=0&maker_address=") + kWallet,
            "GetRewardPercentages: query");
    CheckL2Ex("GET", "/rewards/user/percentages", "GetRewardPercentages");
    ResetEx(200, {R"({})"});
    Check(gw.GetRewardPercentages(kWallet).ok, "GetRewardPercentages: empty map ok");
    ResetEx(200, {R"([1,2])"});
    Check(!gw.GetRewardPercentages(kWallet).ok, "GetRewardPercentages: array accepted");
    Section("user rewards", f0);
}

// NEX / changelog 12/9/2026: market fees from "fd" of /clob-markets/{cid};
// fee_rate_bps and base_fee deprecated (ignored even when present).
void TestMarketFees() {
    const int f0 = g_fail;
    pm::MarketFees m;
    std::string err;
    Check(pm::ParseMarketFees(R"({"c":"0x5f","t":[{"t":"71","o":"Yes"}],"mts":0.01,"mos":5,"mbf":1000,"tbf":1000,)"
                              R"("fd":{"r":0.05,"e":1,"to":true}})", &m, &err) &&
              m.enabled && m.rate == 0.05 && m.exponent == 1 && m.exponent_known && m.taker_only && m.taker_only_known,
          "fd: rate/exponent/taker-only: " + err);
    // mbf/tbf (= base_fee, flag 1000/0) do not enter the rate.
    Check(pm::ParseMarketFees(R"({"mbf":1000,"tbf":1000,"fd":{"r":"0.01","e":"1"}})", &m, &err) && m.enabled &&
              m.rate == 0.01 && m.taker_only && !m.taker_only_known,
          "fd with strings, missing to = taker-only; base fees ignored: " + err);
    Check(pm::ParseMarketFees(R"({"mbf":0,"tbf":0,"c":"0x5f"})", &m, &err) && !m.enabled && m.rate == 0,
          "fd missing: market without fees");
    Check(pm::ParseMarketFees(R"({"fd":null})", &m, &err) && !m.enabled, "fd null: no fees");
    Check(!pm::ParseMarketFees(R"({"fd":{"e":1}})", &m, &err) && !m.enabled, "fd without r: error");
    Check(!pm::ParseMarketFees(R"({"fd":{"r":-0.1}})", &m, &err), "negative fd.r: error");
    Check(!pm::ParseMarketFees(R"({"fd":{"r":"x"}})", &m, &err), "unreadable fd.r: error");
    Check(!pm::ParseMarketFees(R"({"fd":{"r":0.05,"to":"yes"}})", &m, &err), "non-boolean fd.to: error");
    Check(!pm::ParseMarketFees(R"({"fd":5})", &m, &err) && !pm::ParseMarketFees("[]", &m, &err) &&
              !pm::ParseMarketFees("nope", &m, &err),
          "malformed responses rejected");
    CheckEq(pm::kPathClobMarkets, "/clob-markets/", "path /clob-markets/");
    Section("market fees", f0);
}

int main() {
    std::printf("pm_clob_selftest - REST order gateway for the Polymarket CLOB\n");
    std::printf("signing backend: %s\n", crypto::SignerBackend());
    std::string err;
    if (!pm::KeyFromHex(kKeyHex, g_key, kAddr, &err)) {
        std::printf("FAIL: test key: %s\n", err.c_str());
        return 1;
    }
    TestSerialization();
    TestDryRun();
    TestPlaceOrder();
    TestBatch();
    TestCancel();
    TestErrors();
    TestCurlOffline();
    // v2 gateway endpoints
    TestRateHeaders();
    TestSdkParityV2();
    TestEndpointsV2();
    TestErrorsV2();
    TestRateMetaBuckets();
    TestDepositWalletGateway();
    TestRewardsEndpoints();
    TestMarketFees();
    TestThreadTimeouts();
    TestCurlLocal();
    if (g_fail != 0) {
        std::printf("FAIL: %d checks failed\n", g_fail);
        return 1;
    }
    std::printf("ALL OK\n");
    return 0;
}
