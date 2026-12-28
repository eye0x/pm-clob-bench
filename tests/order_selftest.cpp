// ===========================================================================
//  order_selftest.cpp
//  OFFLINE tests of EIP-712 order signing. No network.
//  Prints "ALL OK" or one "FAIL: <reason>" line for every failed check;
//  exit code 1 if anything failed.
//
//  References, strongest first:
//   1. py_clob_client_v2 parity vectors (official Polymarket SDK), as
//      reported in the NautilusTrader tests: digest AND 65-byte signature;
//   2. values computed separately with eth-account (Python), independent of
//      this code: domainSeparator, typehash, legacy V1 order, ExchangeV3;
//   3. well-known Keccak-256 vectors and addresses of public test keys.
//  The keys here are public TEST keys (Hardhat #0, web3.py docs): never use
//  them with real funds.
// ===========================================================================
#include "order.hpp"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <string>
#include <thread>
#include <vector>

// ---------------------------------------------------------------------------
//  Allocation counter: replaces the global operator new in this executable
//  only, to check that the hot path does not touch the heap.
// ---------------------------------------------------------------------------
namespace {
std::atomic<std::size_t> g_allocs{0};
}
// GCC 14+ flags free() inside a replaced operator delete as mismatched with
// operator new. Here new and delete are replaced together on malloc/free, so
// the pairing is correct (same pragma as the other selftests and pm_bench).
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

void Check(bool cond, const char* what) {
    if (!cond) {
        std::printf("FAIL: %s\n", what);
        ++g_fail;
    }
}

void CheckEq(const std::string& got, const std::string& expected, const char* what) {
    if (got != expected) {
        std::printf("FAIL: %s\n      expected %s\n      got      %s\n", what, expected.c_str(),
                    got.c_str());
        ++g_fail;
    }
}

bool Contains(const std::string& s, const char* needle) {
    return s.find(needle) != std::string::npos;
}

void Section(const char* name, int fails_before) {
    std::printf("[%-14s] %s\n", name, g_fail == fails_before ? "ok" : "ERRORS");
}

std::string Word(const std::uint8_t w[32]) { return crypto::ToHex(w, 32, true); }
std::string Rep(const char* byte_hex, int n) {
    std::string s;
    for (int i = 0; i < n; ++i) s += byte_hex;
    return s;
}

// --- test data ------------------------------------------------------------
// Hardhat account #0: public test key, never with real funds.
constexpr char kKeyHex[] = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
constexpr char kAddr[] = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
constexpr char kTokenId[] =
    "71321045679252212594626385532706912750332728571942532289631379312455583992563";
constexpr char kUintMax[] =
    "115792089237316195423570985008687907853269984665640564039457584007913129639935";
constexpr char kUintMaxPlus1[] =
    "115792089237316195423570985008687907853269984665640564039457584007913129639936";
// n/2 of secp256k1: a "low" s (EIP-2) is <= this value.
constexpr char kHalfN[] = "0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0";

struct Parity {
    const char* name;
    pm::Exchange ex;
    const char* salt;
    pm::Side side;
    const char* maker_amount;
    const char* taker_amount;
    const char* timestamp;
    const char* builder;  // "" = zero
    const char* digest;
    const char* signature;
};

// py_clob_client_v2 parity vectors (as reported in the NautilusTrader tests).
const Parity kParity[] = {
    {"buy_standard_eoa", pm::Exchange::CtfExchange, "123456789", pm::Side::Buy, "100000000",
     "50000000", "1713398400000", "",
     "0x32961c48ddac87ed3582f8e02097cd0eff4fcf80460306bd44b3710438dfa64c",
     "0x89f178136333c8ebb32a19146cb891233e3202d474be6ef730c24dbc06ae4d2a"
     "0c99948a86d9b57de0f2c0bb8ec6964aa244ecf17cfa3a95b86878d0b64ad78a1b"},
    {"sell_neg_risk_eoa", pm::Exchange::NegRiskCtfExchange, "987654321", pm::Side::Sell,
     "50000000", "100000000", "1713398400000", "",
     "0x8b878404bd92dea2bfea9975c9fcd816ec70a57ae431cb20d67bb773744aaef3",
     "0xf7d60d64364e2615b08d9f69f3ea9afd3b4f83ecfbf05ddd3ca83f4916277fb9"
     "7d2d080758d17c8e91c928aceb8ff252477ebaec051b672832500f63b4d36b061c"},
    {"buy_builder_eoa", pm::Exchange::CtfExchange, "1", pm::Side::Buy, "100000000", "50000000",
     "1713398500000",
     "0x0000000000000000000000000000000000000000000000000000000000000001",
     "0x3df0b6f6ddfca837bc36964cae968b34ad35640b5d98f557c104da97e804e36a",
     "0xf4d2b34659e8bc07a9572d40ee5a1639a1157409613b4c21566b1f33fd8fe11a"
     "364b3f306668cae7248ca7cdf72378f9266bc5628585aa939644400030671e081c"},
};

pm::Order MakeOrder(const Parity& p) {
    pm::Order o;
    o.salt = p.salt;
    o.maker = kAddr;
    o.signer = kAddr;
    o.token_id = kTokenId;
    o.maker_amount = p.maker_amount;
    o.taker_amount = p.taker_amount;
    o.side = p.side;
    o.signature_type = pm::SignatureType::Eoa;
    o.timestamp = p.timestamp;
    o.builder = p.builder;
    return o;
}

std::string SigHex(const pm::OrderResult& r) {
    std::string s;
    if (!pm::SignatureHex(r, &s)) return "<invalid signature: " + r.error + ">";
    return s;
}

std::uint8_t g_key[32];

// ===========================================================================
void TestKeccak() {
    const int f0 = g_fail;
    CheckEq(crypto::ToHex(crypto::Keccak256(std::string())),
            "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
            "keccak256(\"\")");
    CheckEq(crypto::ToHex(crypto::Keccak256(std::string("abc"))),
            "0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
            "keccak256(\"abc\")");
    Section("keccak", f0);
}

void TestAbi() {
    const int f0 = g_fail;
    std::uint8_t w[32], v[32], a[20];

    // address 0x00..0abc -> 12 zero bytes of padding, then 18 zero bytes and 0a bc
    std::memset(a, 0, 20);
    a[18] = 0x0a;
    a[19] = 0xbc;
    std::memset(w, 0xEE, 32);
    pm::abi::PutAddress(w, a);
    CheckEq(Word(w), "0x" + Rep("00", 30) + "0abc", "PutAddress(0x..0abc)");

    std::memset(w, 0xEE, 32);
    pm::abi::PutUint8(w, 0x2a);
    CheckEq(Word(w), "0x" + Rep("00", 31) + "2a", "PutUint8(0x2a): value in [31]");

    for (int i = 0; i < 32; ++i) v[i] = static_cast<std::uint8_t>(i + 1);
    pm::abi::PutUint256(w, v);
    CheckEq(Word(w), "0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
            "PutUint256 plain big-endian");
    pm::abi::PutBytes32(w, v);
    CheckEq(Word(w), "0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
            "PutBytes32");

    pm::abi::PutUint64(w, 137);
    CheckEq(Word(w), "0x" + Rep("00", 31) + "89", "PutUint64(137)");
    pm::abi::PutUint64(w, 0x0102030405060708ULL);
    CheckEq(Word(w), "0x" + Rep("00", 24) + "0102030405060708", "PutUint64 byte order");
    pm::abi::PutString(w, "abc");
    CheckEq(Word(w), "0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
            "PutString = keccak(bytes)");

    // ParseUint256: decimal and hexadecimal
    struct U { const char* in; const char* out; } ok_cases[] = {
        {"0", "0x" "0000000000000000000000000000000000000000000000000000000000000000"},
        {"1", "0x" "0000000000000000000000000000000000000000000000000000000000000001"},
        {"256", "0x" "0000000000000000000000000000000000000000000000000000000000000100"},
        {"123456789", "0x" "00000000000000000000000000000000000000000000000000000000075bcd15"},
        {"18446744073709551616", "0x" "0000000000000000000000000000000000000000000000010000000000000000"},
        {"0x75bcd15", "0x" "00000000000000000000000000000000000000000000000000000000075bcd15"},
        {"0XABC", "0x" "0000000000000000000000000000000000000000000000000000000000000abc"},
        {"000042", "0x" "000000000000000000000000000000000000000000000000000000000000002a"},
    };
    for (const auto& c : ok_cases) {
        const bool ok = pm::abi::ParseUint256(c.in, v);
        Check(ok, "ParseUint256: valid input rejected");
        if (ok) CheckEq(Word(v), c.out, c.in);
    }
    Check(pm::abi::ParseUint256(kUintMax, v) && Word(v) == "0x" + Rep("ff", 32),
          "ParseUint256(2^256-1)");
    const char* bad_u[] = {kUintMaxPlus1, "", "-1", "+1", " 1", "1 ", "12a", "0x", "0xg1",
                           "1.5"};
    for (const char* b : bad_u) Check(!pm::abi::ParseUint256(b, v), "ParseUint256 accepts invalid input");
    const std::string hex65 = "0x" + Rep("f", 65);
    Check(!pm::abi::ParseUint256(hex65, v), "ParseUint256 accepts 65 hex digits");

    // ParseAddress / ParseBytes32
    Check(pm::abi::ParseAddress(kAddr, a) && a[0] == 0xf3 && a[19] == 0x66, "ParseAddress");
    Check(!pm::abi::ParseAddress("0xabc", a), "ParseAddress accepts a short address");
    Check(!pm::abi::ParseAddress("f39Fd6e51aad88F6F4ce6aB8827279cffFb9226600", a),
          "ParseAddress accepts an address without 0x");
    Check(!pm::abi::ParseAddress("0xZ39Fd6e51aad88F6F4ce6aB8827279cffFb92266", a),
          "ParseAddress accepts a non-hex digit");
    Check(pm::abi::ParseBytes32("0x" + Rep("00", 31) + "01", v) && v[31] == 1, "ParseBytes32");
    Check(!pm::abi::ParseBytes32("0x01", v), "ParseBytes32 accepts a short value");

    // EIP-55
    Check(pm::abi::IsValidChecksumAddress(kAddr), "EIP-55: Hardhat address");
    for (std::size_t i = 0; i < pm::kExchangeCount; ++i)
        Check(pm::abi::IsValidChecksumAddress(
                  pm::SpecFor(static_cast<pm::Exchange>(i)).verifying_contract_hex),
              "EIP-55: verifying contract from the table");
    Check(!pm::abi::IsValidChecksumAddress("0xf39fd6e51aad88F6F4ce6aB8827279cffFb92266"),
          "EIP-55: corrupted checksum accepted");
    Check(pm::abi::IsValidChecksumAddress("0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"),
          "EIP-55: all lower-case must pass");
    Section("abi", f0);
}

// First use of ConstantsFor raced from several threads: same signature everywhere.
void TestThreads() {
    const int f0 = g_fail;
    constexpr int kThreads = 4;
    std::vector<std::string> out(kThreads);
    std::vector<std::thread> th;
    for (int t = 0; t < kThreads; ++t) {
        th.emplace_back([t, &out] {
            const pm::Order o = MakeOrder(kParity[0]);
            for (int i = 0; i < 5; ++i) {
                const pm::OrderResult r = pm::SignOrder(o, pm::Exchange::CtfExchange, g_key);
                out[t] = SigHex(r);
            }
        });
    }
    for (auto& x : th) x.join();
    for (int t = 0; t < kThreads; ++t)
        CheckEq(out[t], kParity[0].signature, "signature from concurrent threads");
    Section("thread", f0);
}

void TestConstants() {
    const int f0 = g_fail;
    pm::Eip712Constants c;

    // typehash: eth-account reference. V1 matches the ORDER_TYPEHASH of the
    // original ctf-exchange contract.
    pm::ExchangeSpec spec{pm::Exchange::CtfExchange, "Polymarket CTF Exchange", "1", 137,
                          "0x4bFb41d5B3570DeFd03C39a9A4D8dE6Bd8B8982E", pm::kOrderTypeV1};
    Check(pm::BuildConstants(spec, &c), "BuildConstants V1 legacy");
    CheckEq(crypto::ToHex(c.order_typehash),
            "0xa852566c4e14d00869b6db0220888a9090a13eccdaea03713ff0a3d27bf9767c", "typehash V1");
    Check(c.field_count == 12, "V1: 12 fields");
    CheckEq(crypto::ToHex(c.domain_separator),
            "0x1a573e3617c78403b5b4b892827992f027b03d4eaf570048b8ee8cdd84d151be",
            "domainSeparator V1 legacy (version 1, 0x4bFb..)");

    struct D { pm::Exchange ex; const char* ds; } dom[] = {
        {pm::Exchange::CtfExchange, "0x3264e159346253e26a64e00b69032db0e7d32f94628de3e6eecb50304d7af3d2"},
        {pm::Exchange::NegRiskCtfExchange, "0x9b858f53327b0bd13af8ec14cfb35234fb9eb7b0504d1a4e61f433840d30e81a"},
        {pm::Exchange::ExchangeV3, "0x466c63910185bbd55e8679264200c4e0abdcbb0c6264eb3d41d13326022e095b"},
    };
    for (const auto& d : dom) {
        const pm::Eip712Constants& k = pm::ConstantsFor(d.ex);
        Check(k.ok, "ConstantsFor: invalid constants");
        CheckEq(crypto::ToHex(k.domain_separator), d.ds, "domainSeparator table");
        CheckEq(crypto::ToHex(k.order_typehash),
                "0xbb86318a2138f5fa8ae32fbe8e659f8fcf13cc6ae4014a707893055433818589",
                "typehash V2");
        Check(k.field_count == 11, "V2: 11 fields");
    }
    Check(!pm::ConstantsFor(static_cast<pm::Exchange>(9)).ok, "exchange outside the enum accepted");

    // Non-canonical / inconsistent type strings: all must be rejected.
    const char* bad_types[] = {
        "Order(uint256 salt, address maker)",     // space after the comma
        "Order(uint256  salt)",                   // double space
        "Order(uint256 salt,address wallet)",     // unknown field
        "Order(uint256 salt,uint256 salt)",       // repeated
        "Order(address side)",                    // incompatible type
        "Order(uint256 maker)",                   // maker must be address
        "Order(uint256 metadata)",                // metadata must be bytes32
        "Order(uint256 salt)Asset(uint256 x)",    // referenced type
        "Order(uint salt)",                       // non-canonical uint
        "Order(uint7 salt)",
        "Order(uint264 salt)",
        "Order(uint256 salt,)",
        "Order()",
        "(uint256 salt)",
        "Order uint256 salt",
    };
    for (const char* t : bad_types) {
        pm::ExchangeSpec s2 = spec;
        s2.order_type = t;
        if (pm::BuildConstants(s2, &c)) {
            std::printf("FAIL: non-canonical type accepted: %s\n", t);
            ++g_fail;
        }
    }
    pm::ExchangeSpec s3 = spec;
    s3.verifying_contract_hex = "0x4bfb41d5B3570DeFd03C39a9A4D8dE6Bd8B8982E";  // 'B' -> 'b'
    Check(!pm::BuildConstants(s3, &c) && Contains(c.error, "EIP-55"),
          "verifyingContract with a bad checksum accepted");
    pm::ExchangeSpec s4 = spec;
    s4.name = nullptr;
    Check(!pm::BuildConstants(s4, &c), "spec with a null pointer accepted");
    Section("constants", f0);
}

void TestDeriveAddress() {
    const int f0 = g_fail;
    std::string addr, err;
    Check(pm::DeriveAddress(kKeyHex, &addr, &err), "DeriveAddress Hardhat");
    CheckEq(addr, kAddr, "Hardhat #0 address");
    Check(pm::DeriveAddress("0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318",
                            &addr, &err),
          "DeriveAddress web3.py");
    CheckEq(addr, "0x2c7536E3605D9C16a7a3D7b1898e529396a65c23", "address of the web3.py docs key");

    std::uint8_t k[32];
    Check(pm::KeyFromHex(kKeyHex, k, "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266", &err) &&
              k[0] == 0xac && k[31] == 0x80,
          "KeyFromHex with an expected address (lower-case)");
    Check(!pm::KeyFromHex(kKeyHex, k, "0x2c7536E3605D9C16a7a3D7b1898e529396a65c23", &err) &&
              Contains(err, kAddr),
          "KeyFromHex: different address not detected");
    Check(!pm::KeyFromHex("0x1234", k, "", &err), "KeyFromHex: short key accepted");
    Check(!pm::KeyFromHex(
              "0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", k, "", &err),
          "KeyFromHex: key = n accepted");
    Section("addresses", f0);
}

void TestParity() {
    const int f0 = g_fail;
    for (const Parity& p : kParity) {
        const pm::OrderResult r = pm::SignOrder(MakeOrder(p), p.ex, g_key);
        Check(r.ok, r.error.c_str());
        CheckEq(r.digest_hex, p.digest, p.name);
        CheckEq(SigHex(r), p.signature, p.name);
    }

    // Same order written differently -> same digest.
    pm::Order o = MakeOrder(kParity[0]);
    pm::OrderResult base = pm::SignOrder(o, pm::Exchange::CtfExchange, g_key);
    o.salt = "0x75bcd15";  // 123456789 in hex
    o.metadata = "0x" + Rep("00", 32);
    o.builder = "0x" + Rep("00", 32);
    o.taker = "0x000000000000000000000000000000000000dEaD";  // V1 fields: ignored in V2
    o.nonce = "99";
    o.fee_rate_bps = "100";
    o.expiration = "1999999999";
    pm::OrderResult alt = pm::SignOrder(o, pm::Exchange::CtfExchange, g_key);
    CheckEq(alt.digest_hex, base.digest_hex, "hex salt / explicit bytes32 / V1 fields ignored");
    Section("V2 parity", f0);
}

void TestOtherLayouts() {
    const int f0 = g_fail;
    // ExchangeV3 (domain "3"): eth-account reference. The domain itself is also
    // checked against the official SDKs, byte for byte, in parity/.
    pm::Order o3;
    o3.salt = "555";
    o3.maker = kAddr;
    o3.signer = kAddr;
    o3.token_id = kTokenId;
    o3.maker_amount = "100000000";
    o3.taker_amount = "50000000";
    o3.side = pm::Side::Buy;
    o3.timestamp = "1713398400000";
    pm::OrderResult r3 = pm::SignOrder(o3, pm::Exchange::ExchangeV3, g_key);
    CheckEq(r3.digest_hex, "0x9daca40bde9795019f299605ba22a48fcdb42a2b678241997aba30273e069bfe",
            "digest ExchangeV3");
    CheckEq(SigHex(r3),
            "0x8dbe9ff5a43a307ec5599705613bb3c2bf8b68db15cce6bc48a3e8d158ab190b"
            "0c7f9306cffdd029b88a5ebbdd25d7e1e33f57f03a6506e170feddddbfa47f341c",
            "ExchangeV3 signature");

    // V1 struct on the same encoder: changing the type string is enough.
    pm::ExchangeSpec v1{pm::Exchange::CtfExchange, "Polymarket CTF Exchange", "1", 137,
                        "0x4bFb41d5B3570DeFd03C39a9A4D8dE6Bd8B8982E", pm::kOrderTypeV1};
    pm::Eip712Constants c1;
    Check(pm::BuildConstants(v1, &c1), "BuildConstants V1");
    pm::Order o1;
    o1.salt = "42";
    o1.maker = kAddr;
    o1.signer = kAddr;
    o1.taker = "";  // -> address(0)
    o1.token_id = kTokenId;
    o1.maker_amount = "1000000";
    o1.taker_amount = "2000000";
    o1.expiration = "0";
    o1.nonce = "7";
    o1.fee_rate_bps = "0";
    o1.side = pm::Side::Sell;
    o1.timestamp = "123";  // not in the V1 type: ignored
    pm::OrderResult r1;
    pm::SignOrder(o1, c1, g_key, &r1);
    CheckEq(r1.digest_hex, "0xb8a38f56329c397cecf947a196388a276d06116043f85c3a5128bc6831992a51",
            "digest V1 legacy");
    CheckEq(SigHex(r1),
            "0xc16cefe9d34dcedbfed1133f08bc6b64014e2b9bed6c20f2a3d5ee4dafd987a3"
            "6ec389062fee072aaae93120ed20fe8a05550a37f59a6b88f3570102cb6212841c",
            "legacy V1 signature");

    // uintN < 256: width check.
    pm::ExchangeSpec narrow = v1;
    narrow.order_type = "Order(uint64 salt,uint8 timestamp)";
    pm::Eip712Constants cn;
    Check(pm::BuildConstants(narrow, &cn), "BuildConstants uint64/uint8");
    pm::Order on;
    on.salt = "18446744073709551615";
    on.timestamp = "255";
    {
        pm::Hash256 d{};
        Check(pm::ComputeOrderDigest(on, cn, nullptr, &d), "uint64 max / uint8 255 rejected");
        on.timestamp = "256";
        const char* e = nullptr;
        pm::Field bf = pm::Field::Salt;
        Check(!pm::ComputeOrderDigest(on, cn, nullptr, &d, &e, &bf) &&
                  bf == pm::Field::Timestamp,
              "uint8 = 256 accepted");
        on.timestamp = "1";
        on.salt = "18446744073709551616";
        Check(!pm::ComputeOrderDigest(on, cn, nullptr, &d, &e, &bf) && bf == pm::Field::Salt,
              "uint64 = 2^64 accepted");
    }
    Section("layout V1/V3", f0);
}

void TestSignatureProperties() {
    const int f0 = g_fail;
    const pm::Order o = MakeOrder(kParity[1]);
    const pm::OrderResult a = pm::SignOrder(o, pm::Exchange::NegRiskCtfExchange, g_key);
    const pm::OrderResult b = pm::SignOrder(o, pm::Exchange::NegRiskCtfExchange, g_key);
    Check(a.ok && b.ok, "signing failed");
    Check(a.r == b.r && a.s == b.s && a.v == b.v, "non-deterministic signature");
    Check(a.r.size() == 66 && a.s.size() == 66, "r/s not 32 bytes");
    Check(a.s <= std::string(kHalfN), "high s (EIP-2)");
    Check(a.v == 27 || a.v == 28, "v outside 27/28");

    // low s over a wider sample (different salts).
    pm::Order oo = o;
    pm::OrderResult rr;
    for (int i = 0; i < 64; ++i) {
        oo.salt = std::to_string(1000 + i);
        pm::SignOrder(oo, pm::ConstantsFor(pm::Exchange::CtfExchange), g_key, &rr);
        if (!rr.ok || rr.s > std::string(kHalfN) || (rr.v != 27 && rr.v != 28)) {
            Check(false, "low s / v over a sample");
            break;
        }
    }

    // Active backend == OpenSSL reference, byte for byte.
    pm::Hash256 d{};
    Check(pm::ComputeOrderDigest(o, pm::ConstantsFor(pm::Exchange::NegRiskCtfExchange), nullptr,
                                 &d),
          "ComputeOrderDigest");
    const crypto::Signature ref = crypto::SignDigestOpenSSL(g_key, d);
    Check(ref.ok && ref.r == a.r && ref.s == a.s && ref.v == a.v,
          "active backend differs from the OpenSSL reference");
    Section("signature", f0);
}

// Type 3 (deposit wallet, ERC-7739). Vectors generated with polymarket-client
// 0.24.0: build_order_typed_data + sign_typed_data + build_order_signature +
// wrap_deposit_wallet_signature(signer_type="OWNER"), Hardhat #0 key,
// maker = signer = its beacon deposit wallet, builder = 0xab..ab.
void TestPoly1271() {
    const int f0 = g_fail;
    std::string w, u;
    // Derivation: vectors from the py-builder-relayer-client 0.0.3 tests.
    Check(pm::DepositWalletBeacon("0x0000000000000000000000000000000000000001", &w) &&
              w == "0x94bF330955A0b957662fEaF878dE77bf25f76cD9", "beacon deposit wallet (SDK vector)");
    Check(pm::DepositWalletUups("0xA60601A4d903af91855C52BFB3814f6bA342f201", &u) &&
              u == "0x8b60BF0f650Bf7a0d93F10D72375b37De18F8c40", "UUPS deposit wallet (SDK vector)");
    Check(pm::DepositWalletUups("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266", &u,
                                "0x801c740Bcd28531d75a5da176D5511F3329Ab049",
                                "0x24f3257BF9451bA575E864777ab6f8D7Eac0139B") &&
              u == "0x3c6D4D368D1Af2C1555Effbf17Da30Add851A6Ae", "UUPS deposit wallet, other factory (SDK vector)");
    Check(pm::DepositWalletBeacon(kAddr, &w) && w == "0xBc0fF067b7740Eff76C1ca93c875Ba6B890d6B50",
          "beacon deposit wallet of Hardhat #0");
    Check(pm::DepositWalletUups(kAddr, &u) && u == "0xdf8b9E8f9AB23f261F6e1B171B7454ae6E46Ba76",
          "UUPS deposit wallet of Hardhat #0");
    Check(pm::IsDepositWalletOf(w, kAddr) && pm::IsDepositWalletOf(u, kAddr) &&
              pm::IsDepositWalletOf("0xbc0ff067b7740eff76c1ca93c875ba6b890d6b50", kAddr),
          "IsDepositWalletOf: own wallets");
    Check(!pm::IsDepositWalletOf(kAddr, kAddr) &&
              !pm::IsDepositWalletOf("0x94bF330955A0b957662fEaF878dE77bf25f76cD9", kAddr) &&
              !pm::IsDepositWalletOf("0x12", kAddr),
          "IsDepositWalletOf: someone else's wallet accepted");

    struct V {
        pm::Exchange ex;
        pm::Side side;
        const char* digest;
        const char* sig;
    };
    const char* kTail =
        "4f726465722875696e743235362073616c742c61646472657373206d616b65722c61646472657373207369676e65722c"
        "75696e7432353620746f6b656e49642c75696e74323536206d616b6572416d6f756e742c75696e743235362074616b65"
        "72416d6f756e742c75696e743820736964652c75696e7438207369676e6174757265547970652c75696e743235362074"
        "696d657374616d702c62797465733332206d657461646174612c62797465733332206275696c6465722900ba";
    const V vec[] = {
        {pm::Exchange::CtfExchange, pm::Side::Buy,
         "0xc902d3e0c6ee216c4b7120ead88ac7dd1684679c49feb81948af2598b7d74e78",
         "0x47246b3257c366a41fd6f5fdaa75d72a74721ffe0a834c2a2ca6106f0d339a112b1a5c91ba036c2be1717f2fbe2934c16c"
         "0fdaa71672820cc715556a85938ba51b3264e159346253e26a64e00b69032db0e7d32f94628de3e6eecb50304d7af3d2eb"
         "d7fcbf4a9c027cc1cf3c21b640108b9fb650255024f36f7ecb3274565835d3"},
        {pm::Exchange::NegRiskCtfExchange, pm::Side::Sell,
         "0xf0cfef7b61faf11e9644f568e6cec5962a19a9dc86575ea9fcc2da249159592c",
         "0xf4c1d1c9d53eecca5f760a51c542e49d08723022677ea93796cab3d7252db00c102522f686e10dae769ea3a2d6e1a78b"
         "d85bb8b55809158c51d03ce3ac73fd3d1b9b858f53327b0bd13af8ec14cfb35234fb9eb7b0504d1a4e61f433840d30e81"
         "a26ad07d4e2b2ad7f4576dffe0c5602e037ac21fa931f17becb5102f222233d81"},
    };
    pm::OrderResult r;
    std::string sig;
    for (const V& v : vec) {
        pm::Order o;
        o.salt = "123456789";
        o.maker = w = "0xBc0fF067b7740Eff76C1ca93c875Ba6B890d6B50";
        o.signer = o.maker;
        o.token_id = kTokenId;
        o.maker_amount = "100000000";
        o.taker_amount = "50000000";
        o.side = v.side;
        o.signature_type = pm::SignatureType::DepositWallet;
        o.timestamp = "1713398400000";
        o.builder = "0xabababababababababababababababababababababababababababababababab";
        pm::SignOrder(o, pm::ConstantsFor(v.ex), g_key, &r);
        Check(r.ok && r.wrapped, ("type 3: signing failed: " + r.error).c_str());
        CheckEq(r.digest_hex, v.digest, "type 3: Order digest (orderID) differs from the SDK");
        Check(pm::SignatureHex(r, &sig), "type 3: SignatureHex");
        CheckEq(sig, std::string(v.sig) + kTail, "type 3: ERC-7739 signature differs from the SDK");
        Check(sig.size() == 2 + 2 * (65 + 32 + 32 + 186 + 2), "type 3: signature length");
        // The Order digest is NOT the signed one: with a flat signature (type 0) on
        // the same fields the signature and digest change, nothing else.
        pm::Hash256 sh{}, dg{};
        Check(pm::ComputeOrderDigest(o, pm::ConstantsFor(v.ex), &sh, &dg), "type 3: ComputeOrderDigest");
        Check(crypto::ToHex(dg) == r.digest_hex, "type 3: ComputeOrderDigest != digest_hex");
    }
    // Reusing the same OrderResult: a type 0 after a type 3 does not inherit the trailer.
    pm::SignOrder(MakeOrder(kParity[0]), pm::ConstantsFor(pm::Exchange::CtfExchange), g_key, &r);
    Check(r.ok && !r.wrapped && pm::SignatureHex(r, &sig) && sig.size() == 132 && sig == kParity[0].signature,
          "type 0 after type 3: signature changed (regression)");
    Section("type 3 7739", f0);
}

void TestErrors() {
    const int f0 = g_fail;
    const pm::Eip712Constants& c = pm::ConstantsFor(pm::Exchange::CtfExchange);
    struct E {
        const char* what;
        void (*mutate)(pm::Order&);
        const char* expect;
    };
    const E cases[] = {
        {"side=2", [](pm::Order& o) { o.side = static_cast<pm::Side>(2); }, "side"},
        {"signatureType=9", [](pm::Order& o) { o.signature_type = static_cast<pm::SignatureType>(9); }, "signatureType"},
        {"short maker", [](pm::Order& o) { o.maker = "0x123"; }, "maker"},
        {"empty signer", [](pm::Order& o) { o.signer.clear(); }, "signer"},
        {"tokenId overflow", [](pm::Order& o) { o.token_id = kUintMaxPlus1; }, "tokenId"},
        {"empty salt", [](pm::Order& o) { o.salt.clear(); }, "salt"},
        {"negative makerAmount", [](pm::Order& o) { o.maker_amount = "-5"; }, "makerAmount"},
        {"empty timestamp", [](pm::Order& o) { o.timestamp.clear(); }, "timestamp"},
        {"short metadata", [](pm::Order& o) { o.metadata = "0x12"; }, "metadata"},
    };
    pm::OrderResult r;
    for (const E& e : cases) {
        pm::Order o = MakeOrder(kParity[0]);
        e.mutate(o);
        pm::SignOrder(o, c, g_key, &r);
        if (r.ok || !Contains(r.error, e.expect) || !r.r.empty() || !r.digest_hex.empty()) {
            std::printf("FAIL: error not detected (%s): ok=%d error='%s'\n", e.what, r.ok,
                        r.error.c_str());
            ++g_fail;
        }
    }
    pm::Eip712Constants broken;  // ok=false
    pm::SignOrder(MakeOrder(kParity[0]), broken, g_key, &r);
    Check(!r.ok && !r.error.empty(), "invalid constants not detected");
    std::string sh;
    Check(!pm::SignatureHex(r, &sh), "SignatureHex on a failed result");
    Section("errors", f0);
}

void TestAllocationsAndTiming() {
    const int f0 = g_fail;
    const pm::Eip712Constants& c = pm::ConstantsFor(pm::Exchange::CtfExchange);
    const pm::Order o = MakeOrder(kParity[2]);
    pm::Hash256 sh{}, d{};

    // Pure hot path: must make zero allocations.
    std::size_t before = g_allocs.load();
    for (int i = 0; i < 1000; ++i) pm::ComputeOrderDigest(o, c, &sh, &d);
    const std::size_t digest_allocs = g_allocs.load() - before;
    Check(digest_allocs == 0, "ComputeOrderDigest allocates on the heap");

    // SignOrder in steady state: only the allocations inside the crypto.
    pm::OrderResult r;
    pm::SignOrder(o, c, g_key, &r);  // warmup: digest_hex capacity
    constexpr int kSigns = 200;
    before = g_allocs.load();
    for (int i = 0; i < kSigns; ++i) pm::SignOrder(o, c, g_key, &r);
    const double sign_allocs = static_cast<double>(g_allocs.load() - before) / kSigns;

    using Clock = std::chrono::steady_clock;
    constexpr int kDigests = 200000;
    auto t0 = Clock::now();
    for (int i = 0; i < kDigests; ++i) {
        pm::ComputeOrderDigest(o, c, &sh, &d);
        asm volatile("" : : "r"(d.data()) : "memory");
    }
    const double ns_digest =
        std::chrono::duration<double, std::nano>(Clock::now() - t0).count() / kDigests;
    t0 = Clock::now();
    for (int i = 0; i < kSigns; ++i) pm::SignOrder(o, c, g_key, &r);
    const double us_sign =
        std::chrono::duration<double, std::micro>(Clock::now() - t0).count() / kSigns;

    std::printf("[%-14s] %s\n", "allocations", g_fail == f0 ? "ok" : "ERRORS");
    std::printf("    ComputeOrderDigest : %zu allocations over 1000, %.0f ns/order\n", digest_allocs,
                ns_digest);
    std::printf("    SignOrder steady   : %.1f allocations/order (all in crypto), %.1f us/order\n",
                sign_allocs, us_sign);
}

}  // namespace

int main() {
    std::printf("pm_order_selftest - EIP-712 signing of Polymarket CLOB orders\n");
    std::printf("signing backend: %s\n", crypto::SignerBackend());

    std::string err;
    if (!pm::KeyFromHex(kKeyHex, g_key, kAddr, &err)) {
        std::printf("FAIL: test key: %s\n", err.c_str());
        return 1;
    }

    TestKeccak();
    TestAbi();
    TestThreads();  // first use of ConstantsFor: must stay the first
    TestConstants();
    TestDeriveAddress();
    TestParity();
    TestOtherLayouts();
    TestSignatureProperties();
    TestErrors();
    TestPoly1271();
    TestAllocationsAndTiming();

    if (g_fail != 0) {
        std::printf("FAIL: %d checks failed\n", g_fail);
        return 1;
    }
    std::printf("ALL OK\n");
    return 0;
}
