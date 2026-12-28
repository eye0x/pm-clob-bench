// ===========================================================================
//  order.cpp
//  EIP-712 signing of Polymarket CLOB orders. See order.hpp for the overview.
//
//  Hot path (ComputeOrderDigest): field parsing into 32-byte words on a
//  stack buffer, two Keccak-256 calls, no heap and no exceptions. Everything
//  else (type parsing, domainSeparator, EIP-55 checksum) runs once at
//  startup.
// ===========================================================================
#include "order.hpp"

#include <openssl/crypto.h>  // OPENSSL_cleanse

#include <cstring>
#include <vector>

namespace pm {
namespace crypto = polymarket::crypto;

namespace {

__extension__ typedef unsigned __int128 U128;

constexpr char kHexDigits[] = "0123456789abcdef";

inline int HexNibble(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

inline bool HasHexPrefix(std::string_view s) noexcept {
    return s.size() >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X');
}

// Exactly 2*n hex digits -> n bytes.
bool HexToBytesExact(std::string_view hex, std::uint8_t* out, std::size_t n) noexcept {
    if (hex.size() != 2 * n) return false;
    for (std::size_t i = 0; i < n; ++i) {
        const int hi = HexNibble(hex[2 * i]);
        const int lo = HexNibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<std::uint8_t>((hi << 4) | lo);
    }
    return true;
}

inline void BytesToHex(const std::uint8_t* in, std::size_t n, char* out) noexcept {
    for (std::size_t i = 0; i < n; ++i) {
        out[2 * i] = kHexDigits[in[i] >> 4];
        out[2 * i + 1] = kHexDigits[in[i] & 0x0F];
    }
}

inline void CopyHash(std::uint8_t out[32], const Hash256& h) noexcept {
    std::memcpy(out, h.data(), 32);
}

}  // namespace

// ---------------------------------------------------------------------------
//  abi
// ---------------------------------------------------------------------------
namespace abi {

void PutUint256(std::uint8_t out[32], const std::uint8_t v[32]) noexcept {
    std::memcpy(out, v, 32);
}

void PutAddress(std::uint8_t out[32], const std::uint8_t a20[20]) noexcept {
    std::memset(out, 0, 12);
    std::memcpy(out + 12, a20, 20);
}

void PutUint8(std::uint8_t out[32], std::uint8_t u) noexcept {
    std::memset(out, 0, 31);
    out[31] = u;
}

void PutBytes32(std::uint8_t out[32], const std::uint8_t v[32]) noexcept {
    std::memcpy(out, v, 32);
}

void PutUint64(std::uint8_t out[32], std::uint64_t u) noexcept {
    std::memset(out, 0, 24);
    for (int i = 0; i < 8; ++i) out[31 - i] = static_cast<std::uint8_t>(u >> (8 * i));
}

void PutString(std::uint8_t out[32], std::string_view s) noexcept {
    CopyHash(out, crypto::Keccak256(reinterpret_cast<const std::uint8_t*>(s.data()),
                                    s.size()));
}

bool ParseUint256(std::string_view s, std::uint8_t out[32]) noexcept {
    if (s.empty()) return false;

    if (HasHexPrefix(s)) {
        // Hexadecimal: right-aligned, 1..64 digits.
        const std::string_view h = s.substr(2);
        if (h.empty() || h.size() > 64) return false;
        std::memset(out, 0, 32);
        for (std::size_t i = 0; i < h.size(); ++i) {
            const int nb = HexNibble(h[h.size() - 1 - i]);
            if (nb < 0) return false;
            const std::size_t byte = 31 - i / 2;
            out[byte] |= static_cast<std::uint8_t>((i % 2 == 0) ? nb : (nb << 4));
        }
        return true;
    }

    // Decimal: 4 64-bit limbs (limb[0] least significant), x10 + digit.
    // A carry out of the top limb is overflow beyond 2^256 - 1.
    std::uint64_t limb[4] = {0, 0, 0, 0};
    for (const char ch : s) {
        if (ch < '0' || ch > '9') return false;
        U128 carry = static_cast<U128>(ch - '0');
        for (int k = 0; k < 4; ++k) {
            const U128 t = static_cast<U128>(limb[k]) * 10u + carry;
            limb[k] = static_cast<std::uint64_t>(t);
            carry = t >> 64;
        }
        if (carry != 0) return false;
    }
    for (int k = 0; k < 4; ++k) {
        const std::uint64_t w = limb[3 - k];
        for (int b = 0; b < 8; ++b)
            out[8 * k + b] = static_cast<std::uint8_t>(w >> (56 - 8 * b));
    }
    return true;
}

bool ParseAddress(std::string_view s, std::uint8_t out[20]) noexcept {
    return s.size() == 42 && HasHexPrefix(s) && HexToBytesExact(s.substr(2), out, 20);
}

bool ParseBytes32(std::string_view s, std::uint8_t out[32]) noexcept {
    return s.size() == 66 && HasHexPrefix(s) && HexToBytesExact(s.substr(2), out, 32);
}

bool IsValidChecksumAddress(std::string_view s) noexcept {
    std::uint8_t a[20];
    if (!ParseAddress(s, a)) return false;
    const std::string_view h = s.substr(2);
    bool has_lower = false, has_upper = false;
    for (const char c : h) {
        if (c >= 'a' && c <= 'f') has_lower = true;
        if (c >= 'A' && c <= 'F') has_upper = true;
    }
    if (!(has_lower && has_upper)) return true;  // no checksum declared

    // EIP-55: upper-case letter iff the nibble of the keccak of the lower-case
    // address (as ASCII text) is >= 8.
    char lower[40];
    BytesToHex(a, 20, lower);
    const Hash256 kh = crypto::Keccak256(reinterpret_cast<const std::uint8_t*>(lower), 40);
    for (std::size_t i = 0; i < 40; ++i) {
        const char c = h[i];
        if (c >= '0' && c <= '9') continue;
        const std::uint8_t nibble = (i % 2 == 0) ? static_cast<std::uint8_t>(kh[i / 2] >> 4)
                                                 : static_cast<std::uint8_t>(kh[i / 2] & 0x0F);
        const bool upper = (c >= 'A' && c <= 'F');
        if (upper != (nibble >= 8)) return false;
    }
    return true;
}

}  // namespace abi

// ---------------------------------------------------------------------------
//  Exchange table (Polygon, chainId 137)
// ---------------------------------------------------------------------------
// Source: docs.polymarket.com (contracts, v2 migration) and the official V2 SDKs.
//  - CtfExchange / NegRiskCtfExchange: CLOB V2, domain version "2".
//  - ExchangeV3 ("Protocol V2" proxy): domain version "3", same name.
//    The Order struct is the same as V2 (same ORDER_TYPE_STRING in the SDKs
//    that support it); for this exchange there are no official vectors,
//    only the independent reference computed with eth-account (selftest).
// The order of the rows MUST follow the Exchange enum (checked below).
namespace {

constexpr ExchangeSpec kSpecs[kExchangeCount] = {
    {Exchange::CtfExchange, "Polymarket CTF Exchange", "2", 137,
     "0xE111180000d2663C0091e4f400237545B87B996B", kOrderTypeV2},
    {Exchange::NegRiskCtfExchange, "Polymarket CTF Exchange", "2", 137,
     "0xe2222d279d744050d28e00520010520000310F59", kOrderTypeV2},
    {Exchange::ExchangeV3, "Polymarket CTF Exchange", "3", 137,
     "0xe3333700cA9d93003F00f0F71f8515005F6c00Aa", kOrderTypeV2},
};

constexpr bool TableMatchesEnum() {
    for (std::size_t i = 0; i < kExchangeCount; ++i)
        if (static_cast<std::size_t>(kSpecs[i].id) != i) return false;
    return true;
}
static_assert(TableMatchesEnum(), "kSpecs not aligned with the Exchange enum");

constexpr ExchangeSpec kInvalidSpec{Exchange::CtfExchange, nullptr, nullptr, 0, nullptr,
                                    nullptr};

// ERC-7739 (deposit wallet, type 3): nested type signed by the OWNER.
constexpr char kTypedDataSignPrefix[] =
    "TypedDataSign(Order contents,string name,string version,uint256 chainId,"
    "address verifyingContract,bytes32 salt)";
constexpr char kDepositWalletDomainName[] = "DepositWallet";
constexpr char kDepositWalletDomainVersion[] = "1";

constexpr char kDomainType[] =
    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)";

// --- parsing the type string ------------------------------------------------
struct FieldName_ {
    std::string_view name;
    Field field;
};
constexpr FieldName_ kFieldNames[] = {
    {"salt", Field::Salt},
    {"maker", Field::Maker},
    {"signer", Field::Signer},
    {"taker", Field::Taker},
    {"tokenId", Field::TokenId},
    {"makerAmount", Field::MakerAmount},
    {"takerAmount", Field::TakerAmount},
    {"expiration", Field::Expiration},
    {"nonce", Field::Nonce},
    {"feeRateBps", Field::FeeRateBps},
    {"side", Field::Side},
    {"signatureType", Field::SignatureType},
    {"timestamp", Field::Timestamp},
    {"metadata", Field::Metadata},
    {"builder", Field::Builder},
};
static_assert(sizeof(kFieldNames) / sizeof(kFieldNames[0]) == 15, "field table");

inline bool IsIdentStart(char c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}
inline bool IsIdentChar(char c) noexcept {
    return IsIdentStart(c) || (c >= '0' && c <= '9');
}
bool IsIdentifier(std::string_view s) noexcept {
    if (s.empty() || !IsIdentStart(s[0])) return false;
    for (const char c : s)
        if (!IsIdentChar(c)) return false;
    return true;
}

// "uintN" with N a multiple of 8 in [8, 256], no leading zeros.
bool ParseUintBits(std::string_view t, std::uint16_t* bits) noexcept {
    if (t.size() < 5 || t.substr(0, 4) != "uint") return false;
    const std::string_view n = t.substr(4);
    if (n.size() > 3 || n[0] == '0') return false;
    unsigned v = 0;
    for (const char c : n) {
        if (c < '0' || c > '9') return false;
        v = v * 10 + static_cast<unsigned>(c - '0');
    }
    if (v < 8 || v > 256 || v % 8 != 0) return false;
    *bits = static_cast<std::uint16_t>(v);
    return true;
}

AbiKind KindFor(Field f) noexcept {
    switch (f) {
        case Field::Maker:
        case Field::Signer:
        case Field::Taker:
            return AbiKind::Address;
        case Field::Metadata:
        case Field::Builder:
            return AbiKind::Bytes32;
        default:
            return AbiKind::Uint;
    }
}

// The type string must be EXACTLY the canonical EIP-712 one (encodeType):
// the typehash is the keccak of these bytes, so one extra space changes the
// signature and the CLOB only answers "invalid signature". That is why
// anything non-canonical is rejected here instead of being normalized.
const char* ParseOrderType(std::string_view t, Eip712Constants* c) noexcept {
    const std::size_t open = t.find('(');
    if (open == std::string_view::npos || !IsIdentifier(t.substr(0, open)))
        return "Order type: need 'Name(' with a valid identifier";
    const std::size_t close = t.find(')');
    if (close == std::string_view::npos || t.back() != ')')
        return "Order type: missing closing ')'";
    if (close != t.size() - 1)
        return "Order type: nested/referenced types not supported";
    std::string_view inner = t.substr(open + 1, close - open - 1);
    if (inner.empty()) return "Order type: no fields";

    std::uint32_t seen = 0;
    std::uint8_t n = 0;
    while (true) {
        const std::size_t comma = inner.find(',');
        const std::string_view m = inner.substr(0, comma);
        const std::size_t sp = m.find(' ');
        if (sp == std::string_view::npos)
            return "Order type: member without 'type name'";
        const std::string_view type = m.substr(0, sp);
        const std::string_view name = m.substr(sp + 1);
        if (!IsIdentifier(type) || !IsIdentifier(name))
            return "Order type: non-canonical member (extra spaces are forbidden)";

        const FieldName_* hit = nullptr;
        for (const auto& fn : kFieldNames)
            if (fn.name == name) hit = &fn;
        if (hit == nullptr) return "Order type: unknown field (no member of pm::Order)";
        const std::uint32_t bit = 1u << static_cast<unsigned>(hit->field);
        if (seen & bit) return "Order type: repeated field";
        seen |= bit;

        FieldSlot slot;
        slot.field = hit->field;
        slot.kind = KindFor(hit->field);
        switch (slot.kind) {
            case AbiKind::Address:
                if (type != "address") return "Order type: maker/signer/taker must be address";
                slot.bits = 160;
                break;
            case AbiKind::Bytes32:
                if (type != "bytes32") return "Order type: metadata/builder must be bytes32";
                slot.bits = 256;
                break;
            case AbiKind::Uint:
                if (!ParseUintBits(type, &slot.bits))
                    return "Order type: numeric field with a non-uintN type (N=8..256, multiple of 8)";
                break;
        }
        if (n >= kMaxOrderFields) return "Order type: too many fields";
        c->fields[n++] = slot;

        if (comma == std::string_view::npos) break;
        inner.remove_prefix(comma + 1);
    }
    c->field_count = n;
    return nullptr;
}

// --- value sources ------------------------------------------------------------
const std::string* SourceOf(const Order& o, Field f) noexcept {
    switch (f) {
        case Field::Salt: return &o.salt;
        case Field::Maker: return &o.maker;
        case Field::Signer: return &o.signer;
        case Field::Taker: return &o.taker;
        case Field::TokenId: return &o.token_id;
        case Field::MakerAmount: return &o.maker_amount;
        case Field::TakerAmount: return &o.taker_amount;
        case Field::Expiration: return &o.expiration;
        case Field::Nonce: return &o.nonce;
        case Field::FeeRateBps: return &o.fee_rate_bps;
        case Field::Timestamp: return &o.timestamp;
        case Field::Metadata: return &o.metadata;
        case Field::Builder: return &o.builder;
        case Field::Side:
        case Field::SignatureType:
            return nullptr;  // enum members, not strings
    }
    return nullptr;
}

// Core of the hot path. bad_field valid only if *has_field.
bool DigestImpl(const Order& o, const Eip712Constants& c, Hash256* struct_hash,
                Hash256* digest, const char** error, Field* bad_field,
                bool* has_field) noexcept {
    *has_field = false;
    if (!c.ok) {
        *error = c.error ? c.error : "invalid EIP-712 constants";
        return false;
    }

    const auto fail = [&](Field f, const char* e) noexcept {
        *error = e;
        *bad_field = f;
        *has_field = true;
        return false;
    };

    // Enum values are always validated, even if the type does not name them:
    // an order with side=7 is an upstream bug, better stopped here.
    const auto side = static_cast<std::uint8_t>(o.side);
    if (side > 1) return fail(Field::Side, "must be 0 (BUY) or 1 (SELL)");
    const auto sig_type = static_cast<std::uint8_t>(o.signature_type);
    if (sig_type > 3) return fail(Field::SignatureType, "must be 0, 1, 2 or 3");

    // typehash + one word per field, all on the stack.
    std::uint8_t buf[32 * (1 + kMaxOrderFields)];
    std::memcpy(buf, c.order_typehash.data(), 32);
    std::size_t off = 32;

    for (std::uint8_t i = 0; i < c.field_count; ++i) {
        const FieldSlot& slot = c.fields[i];
        std::uint8_t* w = buf + off;
        off += 32;

        if (slot.field == Field::Side) {
            abi::PutUint8(w, side);  // in any uintN the value sits in the last byte
            continue;
        }
        if (slot.field == Field::SignatureType) {
            abi::PutUint8(w, sig_type);
            continue;
        }

        const std::string& src = *SourceOf(o, slot.field);
        switch (slot.kind) {
            case AbiKind::Address: {
                if (src.empty()) {
                    if (slot.field != Field::Taker) return fail(slot.field, "empty address");
                    std::memset(w, 0, 32);  // empty taker = public order (0x0)
                    break;
                }
                std::uint8_t a[20];
                if (!abi::ParseAddress(src, a))
                    return fail(slot.field, "invalid address (need 0x + 40 hex)");
                abi::PutAddress(w, a);
                break;
            }
            case AbiKind::Bytes32: {
                if (src.empty()) {
                    std::memset(w, 0, 32);  // default CLOB: bytes32 a zero
                    break;
                }
                std::uint8_t b[32];
                if (!abi::ParseBytes32(src, b))
                    return fail(slot.field, "invalid bytes32 (need 0x + 64 hex)");
                abi::PutBytes32(w, b);
                break;
            }
            case AbiKind::Uint: {
                if (src.empty()) return fail(slot.field, "empty numeric value");
                std::uint8_t v[32];
                if (!abi::ParseUint256(src, v))
                    return fail(slot.field, "invalid uint or >= 2^256");
                // uintN with N < 256: the high bytes must be zero.
                const std::size_t hi = 32 - slot.bits / 8;
                for (std::size_t k = 0; k < hi; ++k)
                    if (v[k] != 0) return fail(slot.field, "value exceeds the uintN width");
                abi::PutUint256(w, v);
                break;
            }
        }
    }

    const Hash256 sh = crypto::Keccak256(buf, off);

    std::uint8_t pre[2 + 32 + 32];
    pre[0] = 0x19;
    pre[1] = 0x01;
    std::memcpy(pre + 2, c.domain_separator.data(), 32);
    std::memcpy(pre + 34, sh.data(), 32);
    const Hash256 dg = crypto::Keccak256(pre, sizeof(pre));

    if (struct_hash) *struct_hash = sh;
    if (digest) *digest = dg;
    return true;
}

}  // namespace

const char* FieldName(Field f) noexcept {
    for (const auto& fn : kFieldNames)
        if (fn.field == f) return fn.name.data();  // literals: '\0'-terminated
    return "?";
}

const ExchangeSpec& SpecFor(Exchange e) noexcept {
    const auto i = static_cast<std::size_t>(e);
    return i < kExchangeCount ? kSpecs[i] : kInvalidSpec;
}

// ---------------------------------------------------------------------------
//  Constants
// ---------------------------------------------------------------------------
bool BuildConstants(const ExchangeSpec& spec, Eip712Constants* out) noexcept {
    if (out == nullptr) return false;
    *out = Eip712Constants{};
    out->spec = spec;
    const auto fail = [out](const char* e) noexcept {
        out->ok = false;
        out->error = e;
        return false;
    };

    if (!spec.name || !spec.version || !spec.verifying_contract_hex || !spec.order_type)
        return fail("incomplete ExchangeSpec (null pointers)");
    if (!abi::ParseAddress(spec.verifying_contract_hex, out->verifying_contract.data()))
        return fail("invalid verifyingContract (need 0x + 40 hex)");
    if (!abi::IsValidChecksumAddress(spec.verifying_contract_hex))
        return fail("verifyingContract: wrong EIP-55 checksum (typo in the address?)");

    if (const char* e = ParseOrderType(spec.order_type, out)) return fail(e);
    out->order_typehash = crypto::Keccak256(
        reinterpret_cast<const std::uint8_t*>(spec.order_type), std::strlen(spec.order_type));
    {
        // EIP-712 encodeType of the nested type: primary first, then the
        // referenced ones in alphabetical order (Order only).
        char tds[1024];
        const std::size_t a = sizeof(kTypedDataSignPrefix) - 1, b = std::strlen(spec.order_type);
        if (a + b > sizeof(tds)) return fail("Order type string too long");
        std::memcpy(tds, kTypedDataSignPrefix, a);
        std::memcpy(tds + a, spec.order_type, b);
        out->tds_typehash = crypto::Keccak256(reinterpret_cast<const std::uint8_t*>(tds), a + b);
    }

    // domainSeparator = keccak256(typehash(EIP712Domain) || keccak(name) ||
    //                             keccak(version) || uint256(chainId) || address)
    std::uint8_t dom[5 * 32];
    abi::PutString(dom, kDomainType);
    abi::PutString(dom + 32, spec.name);
    abi::PutString(dom + 64, spec.version);
    abi::PutUint64(dom + 96, spec.chain_id);
    abi::PutAddress(dom + 128, out->verifying_contract.data());
    out->domain_separator = crypto::Keccak256(dom, sizeof(dom));

    out->ok = true;
    out->error = nullptr;
    return true;
}

const Eip712Constants& ConstantsFor(Exchange e) noexcept {
    // Local static: the language guarantees a single initialization even with
    // several threads racing on first use; afterwards it is read-only, no lock.
    static const std::array<Eip712Constants, kExchangeCount> table = [] {
        std::array<Eip712Constants, kExchangeCount> t{};
        for (std::size_t i = 0; i < kExchangeCount; ++i) BuildConstants(kSpecs[i], &t[i]);
        return t;
    }();
    static const Eip712Constants invalid = [] {
        Eip712Constants c;
        c.error = "unknown exchange";
        return c;
    }();
    const auto i = static_cast<std::size_t>(e);
    return i < kExchangeCount ? table[i] : invalid;
}

// ---------------------------------------------------------------------------
//  Digest and signature
// ---------------------------------------------------------------------------
bool ComputeOrderDigest(const Order& o, const Eip712Constants& c, Hash256* struct_hash,
                        Hash256* digest, const char** error, Field* bad_field) noexcept {
    const char* err = nullptr;
    Field f = Field::Salt;
    bool has_field = false;
    const bool ok = DigestImpl(o, c, struct_hash, digest, &err, &f, &has_field);
    if (!ok) {
        if (error) *error = err;
        if (bad_field && has_field) *bad_field = f;
    }
    return ok;
}

void SignOrder(const Order& o, const Eip712Constants& c, const std::uint8_t key[32],
               OrderResult* out) noexcept {
    if (out == nullptr) return;
    out->ok = false;
    out->v = 0;
    out->r.clear();
    out->s.clear();
    out->digest_hex.clear();
    out->error.clear();
    out->wrapped = false;
    out->wrap_type = nullptr;

    Hash256 digest{}, struct_hash{};
    const char* err = nullptr;
    Field bad = Field::Salt;
    bool has_field = false;
    if (!DigestImpl(o, c, &struct_hash, &digest, &err, &bad, &has_field)) {
        // Error path only: allocating is acceptable here.
        if (has_field) {
            out->error.assign(FieldName(bad));
            out->error.append(": ");
        }
        out->error.append(err ? err : "unknown error");
        return;
    }

    // digest_hex written in place: after the first order the capacity is enough.
    out->digest_hex.resize(66);
    out->digest_hex[0] = '0';
    out->digest_hex[1] = 'x';
    BytesToHex(digest.data(), 32, out->digest_hex.data() + 2);

    // Type 3: the OWNER signs TypedDataSign (ERC-7739), not the Order digest;
    // the orderID stays the Order digest (digest_hex above).
    Hash256 to_sign = digest;
    const bool wrap = o.signature_type == SignatureType::Poly1271;
    if (wrap) {
        std::uint8_t wallet[20];
        if (!abi::ParseAddress(o.signer, wallet)) {   // already validated by DigestImpl
            out->error = "signer: invalid address";
            out->digest_hex.clear();
            return;
        }
        std::uint8_t w[7 * 32];
        std::memcpy(w, c.tds_typehash.data(), 32);
        std::memcpy(w + 32, struct_hash.data(), 32);
        abi::PutString(w + 64, kDepositWalletDomainName);
        abi::PutString(w + 96, kDepositWalletDomainVersion);
        abi::PutUint64(w + 128, c.spec.chain_id);
        abi::PutAddress(w + 160, wallet);
        std::memset(w + 192, 0, 32);  // salt bytes32 = 0
        const Hash256 tds = crypto::Keccak256(w, sizeof(w));
        std::uint8_t pre[2 + 32 + 32];
        pre[0] = 0x19;
        pre[1] = 0x01;
        std::memcpy(pre + 2, c.domain_separator.data(), 32);
        std::memcpy(pre + 34, tds.data(), 32);
        to_sign = crypto::Keccak256(pre, sizeof(pre));
    }

    crypto::Signature sig = crypto::SignDigestRaw(key, to_sign);
    if (!sig.ok) {
        out->error = std::move(sig.error);
        return;
    }
    // recid 2/3 (R.x >= n) has probability ~2^-127, but ecrecover only accepts
    // 27/28: an explicit error is better than a puzzling 401.
    if (sig.v != 27 && sig.v != 28) {
        out->error = "recovery id >= 2: signature not usable on Ethereum";
        return;
    }
    out->r = std::move(sig.r);
    out->s = std::move(sig.s);
    out->v = sig.v;
    if (wrap) {
        out->wrapped = true;
        out->wrap_domain = c.domain_separator;
        out->wrap_contents = struct_hash;
        out->wrap_type = c.spec.order_type;
    }
    out->ok = true;
}

OrderResult SignOrder(const Order& o, Exchange ex, const std::uint8_t key[32]) {
    OrderResult res;
    SignOrder(o, ConstantsFor(ex), key, &res);
    return res;
}

bool SignatureHex(const OrderResult& res, std::string* out) noexcept {
    if (out == nullptr || !res.ok || res.r.size() != 66 || res.s.size() != 66 ||
        (res.v != 27 && res.v != 28))
        return false;
    std::size_t tlen = 0;
    if (res.wrapped) {
        if (res.wrap_type == nullptr) return false;
        tlen = std::strlen(res.wrap_type);
        if (tlen > 0xFFFF) return false;
    }
    out->resize(2 + 130 + (res.wrapped ? 2 * (64 + tlen + 2) : 0));
    char* p = out->data();
    p[0] = '0';
    p[1] = 'x';
    std::memcpy(p + 2, res.r.data() + 2, 64);
    std::memcpy(p + 66, res.s.data() + 2, 64);
    const auto v = static_cast<std::uint8_t>(res.v);
    BytesToHex(&v, 1, p + 130);
    if (res.wrapped) {
        // ERC-7739 trailer (the SDK's build_order_signature): domain || contents ||
        // type in ASCII || length as uint16 big-endian.
        char* q = p + 132;
        BytesToHex(res.wrap_domain.data(), 32, q);
        BytesToHex(res.wrap_contents.data(), 32, q + 64);
        BytesToHex(reinterpret_cast<const std::uint8_t*>(res.wrap_type), tlen, q + 128);
        const std::uint8_t len[2] = {static_cast<std::uint8_t>(tlen >> 8),
                                     static_cast<std::uint8_t>(tlen & 0xFF)};
        BytesToHex(len, 2, q + 128 + 2 * tlen);
    }
    return true;
}

// ---------------------------------------------------------------------------
//  Key
// ---------------------------------------------------------------------------
bool DeriveAddress(const std::string& key_hex, std::string* out, std::string* err) {
    return crypto::DeriveAddress(key_hex, out, err);
}

bool KeyFromHex(const std::string& key_hex, std::uint8_t out[32],
                const std::string& expected_address, std::string* err) {
    if (out == nullptr) return false;
    // DeriveAddress also checks the range (0 < k < n): an off-curve key shows up
    // here and not on the first order.
    std::string addr;
    if (!crypto::DeriveAddress(key_hex, &addr, err)) return false;

    std::vector<std::uint8_t> pk;
    const bool parsed = crypto::FromHex(key_hex, &pk) && pk.size() == 32;
    if (parsed) std::memcpy(out, pk.data(), 32);
    if (!pk.empty()) OPENSSL_cleanse(pk.data(), pk.size());
    if (!parsed) {
        if (err) *err = "invalid private key: 32 hex bytes required";
        return false;
    }

    if (!expected_address.empty()) {
        bool same = expected_address.size() == addr.size();
        for (std::size_t i = 0; same && i < addr.size(); ++i) {
            char a = addr[i], b = expected_address[i];
            if (a >= 'A' && a <= 'Z') a = static_cast<char>(a + 32);
            if (b >= 'A' && b <= 'Z') b = static_cast<char>(b + 32);
            same = (a == b);
        }
        if (!same) {
            OPENSSL_cleanse(out, 32);
            if (err) *err = "the key matches " + addr + ", not " + expected_address;
            return false;
        }
    }
    return true;
}

// ---------------------------------------------------------------------------
//  Deposit wallet
// ---------------------------------------------------------------------------
namespace {

std::string ChecksumHex(const std::uint8_t a[20]) {
    char lower[40];
    BytesToHex(a, 20, lower);
    const Hash256 kh = crypto::Keccak256(reinterpret_cast<const std::uint8_t*>(lower), 40);
    std::string out = "0x";
    out.append(lower, 40);
    for (std::size_t i = 0; i < 40; ++i) {
        char& c = out[2 + i];
        if (c < 'a' || c > 'f') continue;
        const std::uint8_t nib = (i % 2 == 0) ? static_cast<std::uint8_t>(kh[i / 2] >> 4)
                                              : static_cast<std::uint8_t>(kh[i / 2] & 0x0F);
        if (nib >= 8) c = static_cast<char>(c - 32);
    }
    return out;
}

// 10-byte LibClone (Solady) prefix: base + (len(args) << 56).
void ClonePrefix(std::uint8_t out[10], const std::uint8_t base[10], std::size_t args_len) {
    std::memcpy(out, base, 10);
    // (n << 56) on an 80-bit integer: n is added to the byte at index 2 (with carry).
    unsigned carry = static_cast<unsigned>(args_len);
    for (int i = 2; i >= 0 && carry != 0; --i) {
        const unsigned v = out[i] + (carry & 0xFF);
        out[i] = static_cast<std::uint8_t>(v & 0xFF);
        carry = (carry >> 8) + (v >> 8);
    }
}

bool DepositWalletImpl(std::string_view owner, std::string_view factory, std::string_view target,
                       bool beacon, std::string* out) {
    std::uint8_t own[20], fac[20], tgt[20];
    if (out == nullptr || !abi::ParseAddress(owner, own) || !abi::ParseAddress(factory, fac) ||
        !abi::ParseAddress(target, tgt))
        return false;
    // args = abi.encode(address factory, bytes32 walletId = owner right-aligned)
    std::uint8_t args[64];
    abi::PutAddress(args, fac);
    abi::PutAddress(args + 32, own);
    const Hash256 salt = crypto::Keccak256(args, sizeof(args));

    static constexpr std::uint8_t kBeaconBase[10] = {0x61, 0x00, 0x52, 0x3D, 0x81, 0x60, 0x23, 0x3D, 0x39, 0x73};
    static constexpr std::uint8_t kUupsBase[10] = {0x61, 0x00, 0x3D, 0x3D, 0x81, 0x60, 0x23, 0x3D, 0x39, 0x73};
    static constexpr std::uint8_t kBeaconC3[23] = {0x60, 0x19, 0x51, 0x55, 0xf3, 0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x36,
                                                   0x3d, 0x60, 0x20, 0x36, 0x60, 0x04, 0x36, 0x63, 0x5c, 0x60, 0xda};
    static constexpr std::uint8_t kBeaconC2[32] = {
        0x1b, 0x60, 0xe0, 0x1b, 0x36, 0x52, 0x7f, 0xa3, 0xf0, 0xad, 0x74, 0xe5, 0x42, 0x3a, 0xeb, 0xfd,
        0x80, 0xd3, 0xef, 0x43, 0x46, 0x57, 0x83, 0x35, 0xa9, 0xa7, 0x2a, 0xea, 0xee, 0x59, 0xff, 0x6c};
    static constexpr std::uint8_t kBeaconC1[32] = {
        0xb3, 0x58, 0x2b, 0x35, 0x13, 0x3d, 0x50, 0x54, 0x5a, 0xfa, 0x50, 0x36, 0x51, 0x5a, 0xf4, 0x3d,
        0x60, 0x00, 0x80, 0x3e, 0x60, 0x4d, 0x57, 0x3d, 0x60, 0x00, 0xfd, 0x5b, 0x3d, 0x60, 0x00, 0xf3};
    static constexpr std::uint8_t kUupsC2[32] = {
        0x51, 0x55, 0xf3, 0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x36, 0x3d, 0x7f, 0x36, 0x08, 0x94, 0xa1,
        0x3b, 0xa1, 0xa3, 0x21, 0x06, 0x67, 0xc8, 0x28, 0x49, 0x2d, 0xb9, 0x8d, 0xca, 0x3e, 0x20, 0x76};
    static constexpr std::uint8_t kUupsC1[32] = {
        0xcc, 0x37, 0x35, 0xa9, 0x20, 0xa3, 0xca, 0x50, 0x5d, 0x38, 0x2b, 0xbc, 0x54, 0x5a, 0xf4, 0x3d,
        0x60, 0x00, 0x80, 0x3e, 0x60, 0x38, 0x57, 0x3d, 0x60, 0x00, 0xfd, 0x5b, 0x3d, 0x60, 0x00, 0xf3};

    std::uint8_t init[10 + 20 + 23 + 32 + 32 + 64];
    std::size_t n = 0;
    ClonePrefix(init, beacon ? kBeaconBase : kUupsBase, sizeof(args));
    n = 10;
    std::memcpy(init + n, tgt, 20);
    n += 20;
    if (beacon) {
        std::memcpy(init + n, kBeaconC3, sizeof(kBeaconC3));
        n += sizeof(kBeaconC3);
        std::memcpy(init + n, kBeaconC2, 32);
        n += 32;
        std::memcpy(init + n, kBeaconC1, 32);
        n += 32;
    } else {
        init[n++] = 0x60;
        init[n++] = 0x09;
        std::memcpy(init + n, kUupsC2, 32);
        n += 32;
        std::memcpy(init + n, kUupsC1, 32);
        n += 32;
    }
    std::memcpy(init + n, args, sizeof(args));
    n += sizeof(args);
    const Hash256 ich = crypto::Keccak256(init, n);

    std::uint8_t c2[1 + 20 + 32 + 32];
    c2[0] = 0xff;
    std::memcpy(c2 + 1, fac, 20);
    std::memcpy(c2 + 21, salt.data(), 32);
    std::memcpy(c2 + 53, ich.data(), 32);
    const Hash256 h = crypto::Keccak256(c2, sizeof(c2));
    *out = ChecksumHex(h.data() + 12);
    return true;
}

}  // namespace

bool DepositWalletBeacon(std::string_view owner, std::string* out, std::string_view factory,
                         std::string_view beacon) {
    return DepositWalletImpl(owner, factory, beacon, true, out);
}

bool DepositWalletUups(std::string_view owner, std::string* out, std::string_view factory,
                       std::string_view impl) {
    return DepositWalletImpl(owner, factory, impl, false, out);
}

bool IsDepositWalletOf(std::string_view wallet, std::string_view owner) {
    std::uint8_t w[20];
    if (!abi::ParseAddress(wallet, w)) return false;
    std::string b, u;
    if (!DepositWalletBeacon(owner, &b) || !DepositWalletUups(owner, &u)) return false;
    std::uint8_t bb[20], uu[20];
    return (abi::ParseAddress(b, bb) && std::memcmp(w, bb, 20) == 0) ||
           (abi::ParseAddress(u, uu) && std::memcmp(w, uu, 20) == 0);
}

}  // namespace pm
