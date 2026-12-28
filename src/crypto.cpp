// ===========================================================================
//  crypto.cpp
//  Keccak-256 and the crypto namespace (ECDSA secp256k1, address
//  derivation), taken unchanged from an earlier in-house connector.
// ===========================================================================
#include "crypto.hpp"

#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/hmac.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>

#if defined(PM_USE_SECP256K1)
#  include <secp256k1.h>
#  include <secp256k1_recovery.h>
#endif

#include <cstring>
#include <memory>

namespace polymarket {
namespace {
std::string Trim(const std::string& s) {
    const auto b = s.find_first_not_of(" \t\r\n");
    if (b == std::string::npos) return "";
    const auto e = s.find_last_not_of(" \t\r\n");
    return s.substr(b, e - b + 1);
}

// ---------------------------------------------------------------------------
//  Keccak-256 (original, 0x01 padding - NOT SHA3-256, which uses 0x06)
// ---------------------------------------------------------------------------
constexpr std::uint64_t kRoundConstants[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};

constexpr int kRotation[24] = {1,  3,  6,  10, 15, 21, 28, 36, 45, 55, 2,  14,
                               27, 41, 56, 8,  25, 43, 62, 18, 39, 61, 20, 44};
constexpr int kPiLane[24] = {10, 7,  11, 17, 18, 3, 5,  16, 8,  21, 24, 4,
                             15, 23, 19, 13, 12, 2, 20, 14, 22, 9,  6,  1};

inline std::uint64_t Rotl64(std::uint64_t x, int n) noexcept {
    return (x << n) | (x >> (64 - n));
}

void KeccakF1600(std::uint64_t st[25]) noexcept {
    std::uint64_t bc[5];
    for (int round = 0; round < 24; ++round) {
        for (int i = 0; i < 5; ++i)
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        for (int i = 0; i < 5; ++i) {
            const std::uint64_t t = bc[(i + 4) % 5] ^ Rotl64(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5) st[j + i] ^= t;
        }
        std::uint64_t t = st[1];
        for (int i = 0; i < 24; ++i) {
            const int j = kPiLane[i];
            const std::uint64_t tmp = st[j];
            st[j] = Rotl64(t, kRotation[i]);
            t = tmp;
        }
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; ++i) bc[i] = st[j + i];
            for (int i = 0; i < 5; ++i)
                st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
        }
        st[0] ^= kRoundConstants[round];
    }
}

}  // namespace

// ---------------------------------------------------------------------------
//  crypto
// ---------------------------------------------------------------------------
namespace crypto {
namespace {

std::uint64_t LoadLe64(const std::uint8_t* p) noexcept {
    std::uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<std::uint64_t>(p[i]) << (8 * i);
    return v;
}

int HexVal(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// Minimal RAII over the OpenSSL objects: without it, every early return in
// SignDigest would leak memory on a hot path.
struct BnFree { void operator()(BIGNUM* p) const noexcept { BN_clear_free(p); } };
struct CtxFree { void operator()(BN_CTX* p) const noexcept { BN_CTX_free(p); } };
struct GroupFree { void operator()(EC_GROUP* p) const noexcept { EC_GROUP_free(p); } };
struct PointFree { void operator()(EC_POINT* p) const noexcept { EC_POINT_free(p); } };
using BnPtr = std::unique_ptr<BIGNUM, BnFree>;
using CtxPtr = std::unique_ptr<BN_CTX, CtxFree>;
using GroupPtr = std::unique_ptr<EC_GROUP, GroupFree>;
using PointPtr = std::unique_ptr<EC_POINT, PointFree>;

void BnToFixed32(const BIGNUM* bn, std::uint8_t out[32]) noexcept {
    std::memset(out, 0, 32);
    BN_bn2binpad(bn, out, 32);
}

void HmacSha256(const std::uint8_t* key, std::size_t key_len,
                const std::uint8_t* data, std::size_t data_len,
                std::uint8_t out[32]) {
    unsigned int len = 32;
    HMAC(EVP_sha256(), key, static_cast<int>(key_len), data, data_len, out, &len);
}

}  // namespace

Hash256 Keccak256(const std::uint8_t* data, std::size_t len) {
    std::uint64_t st[25] = {0};
    constexpr std::size_t kRate = 136;   // 1088 bits for a 256-bit output
    std::uint8_t block[kRate];

    while (len >= kRate) {
        for (std::size_t i = 0; i < kRate / 8; ++i) st[i] ^= LoadLe64(data + i * 8);
        KeccakF1600(st);
        data += kRate;
        len -= kRate;
    }
    std::memset(block, 0, kRate);
    if (len > 0) std::memcpy(block, data, len);
    block[len] = 0x01;            // Keccak padding (SHA3 would use 0x06)
    block[kRate - 1] |= 0x80;
    for (std::size_t i = 0; i < kRate / 8; ++i) st[i] ^= LoadLe64(block + i * 8);
    KeccakF1600(st);

    Hash256 out{};
    for (std::size_t i = 0; i < 32; ++i)
        out[i] = static_cast<std::uint8_t>((st[i / 8] >> (8 * (i % 8))) & 0xFF);
    return out;
}

Hash256 Keccak256(const std::string& data) {
    return Keccak256(reinterpret_cast<const std::uint8_t*>(data.data()), data.size());
}

std::string ToHex(const std::uint8_t* data, std::size_t len, bool prefix) {
    static const char* kDigits = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2 + (prefix ? 2 : 0));
    if (prefix) out += "0x";
    for (std::size_t i = 0; i < len; ++i) {
        out += kDigits[(data[i] >> 4) & 0x0F];
        out += kDigits[data[i] & 0x0F];
    }
    return out;
}

std::string ToHex(const Hash256& h, bool prefix) {
    return ToHex(h.data(), h.size(), prefix);
}

bool FromHex(const std::string& hex, std::vector<std::uint8_t>* out) {
    if (out == nullptr) return false;
    std::string s = Trim(hex);
    if (s.size() >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s = s.substr(2);
    if (s.empty() || (s.size() % 2) != 0) return false;
    out->clear();
    out->reserve(s.size() / 2);
    for (std::size_t i = 0; i < s.size(); i += 2) {
        const int hi = HexVal(s[i]);
        const int lo = HexVal(s[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out->push_back(static_cast<std::uint8_t>((hi << 4) | lo));
    }
    return true;
}

// EIP-55: upper case where the matching nibble of the keccak of the
// lower-case address is >= 8. Without a checksum an address typo goes unseen.
namespace {
std::string ToChecksumAddress(const std::uint8_t addr20[20]) {
    const std::string lower = ToHex(addr20, 20, false);
    const Hash256 h = Keccak256(lower);
    std::string out = "0x";
    for (std::size_t i = 0; i < lower.size(); ++i) {
        const std::uint8_t nibble =
            (i % 2 == 0) ? static_cast<std::uint8_t>(h[i / 2] >> 4)
                         : static_cast<std::uint8_t>(h[i / 2] & 0x0F);
        char c = lower[i];
        if (c >= 'a' && c <= 'f' && nibble >= 8) c = static_cast<char>(c - 32);
        out += c;
    }
    return out;
}
}  // namespace

bool DeriveAddress(const std::string& private_key_hex, std::string* address_out,
                   std::string* error) {
    std::vector<std::uint8_t> pk;
    if (!FromHex(private_key_hex, &pk) || pk.size() != 32) {
        if (error) *error = "invalid private key: 32 hex bytes required";
        return false;
    }
    CtxPtr ctx(BN_CTX_new());
    GroupPtr group(EC_GROUP_new_by_curve_name(NID_secp256k1));
    if (!ctx || !group) {
        if (error) *error = "OpenSSL: secp256k1 not available";
        return false;
    }
    BnPtr order(BN_new());
    EC_GROUP_get_order(group.get(), order.get(), ctx.get());
    BnPtr priv(BN_bin2bn(pk.data(), 32, nullptr));
    OPENSSL_cleanse(pk.data(), pk.size());
    if (!priv || BN_is_zero(priv.get()) || BN_cmp(priv.get(), order.get()) >= 0) {
        if (error) *error = "private key outside the curve range";
        return false;
    }
    PointPtr pub(EC_POINT_new(group.get()));
    if (!EC_POINT_mul(group.get(), pub.get(), priv.get(), nullptr, nullptr, ctx.get())) {
        if (error) *error = "OpenSSL: scalar multiplication failed";
        return false;
    }
    BnPtr x(BN_new()), y(BN_new());
    if (!EC_POINT_get_affine_coordinates(group.get(), pub.get(), x.get(), y.get(),
                                         ctx.get())) {
        if (error) *error = "OpenSSL: affine coordinates not available";
        return false;
    }
    std::uint8_t xy[64];
    BnToFixed32(x.get(), xy);
    BnToFixed32(y.get(), xy + 32);
    const Hash256 h = Keccak256(xy, 64);   // no 0x04 prefix
    if (address_out) *address_out = ToChecksumAddress(h.data() + 12);
    return true;
}

// OpenSSL backend: RFC 6979 written by hand on BIGNUM. It stays as the
// reference and the fallback when libsecp256k1 is not available.
Signature SignDigestOpenSSL(const std::uint8_t key[32], const Hash256& digest) {
    Signature sig;
    std::array<std::uint8_t, 32> pk{};
    std::memcpy(pk.data(), key, 32);

    CtxPtr ctx(BN_CTX_new());
    GroupPtr group(EC_GROUP_new_by_curve_name(NID_secp256k1));
    if (!ctx || !group) {
        sig.error = "OpenSSL: secp256k1 not available";
        return sig;
    }
    BnPtr order(BN_new());
    EC_GROUP_get_order(group.get(), order.get(), ctx.get());
    BnPtr priv(BN_bin2bn(pk.data(), 32, nullptr));
    if (!priv || BN_is_zero(priv.get()) || BN_cmp(priv.get(), order.get()) >= 0) {
        OPENSSL_cleanse(pk.data(), pk.size());
        sig.error = "private key out of range";
        return sig;
    }

    // e = digest mod n. The digest is already 256 bits like the order, so
    // bits2int reduces to a modular reduction.
    BnPtr e(BN_new());
    {
        BnPtr h(BN_bin2bn(digest.data(), 32, nullptr));
        BN_mod(e.get(), h.get(), order.get(), ctx.get());
    }

    // --- RFC 6979: k deterministico ---------------------------------------
    std::uint8_t x_oct[32], h1_oct[32];
    BnToFixed32(priv.get(), x_oct);
    BnToFixed32(e.get(), h1_oct);

    std::uint8_t V[32], K[32], T[32];
    std::memset(V, 0x01, sizeof(V));
    std::memset(K, 0x00, sizeof(K));
    {
        std::vector<std::uint8_t> buf;
        buf.reserve(32 + 1 + 32 + 32);
        auto build = [&](std::uint8_t sep) {
            buf.assign(V, V + 32);
            buf.push_back(sep);
            buf.insert(buf.end(), x_oct, x_oct + 32);
            buf.insert(buf.end(), h1_oct, h1_oct + 32);
        };
        build(0x00);
        HmacSha256(K, 32, buf.data(), buf.size(), K);
        HmacSha256(K, 32, V, 32, V);
        build(0x01);
        HmacSha256(K, 32, buf.data(), buf.size(), K);
        HmacSha256(K, 32, V, 32, V);
    }

    BnPtr r(BN_new()), s(BN_new()), k(BN_new());
    BnPtr rx(BN_new()), ry(BN_new()), tmp(BN_new()), kinv(BN_new());
    PointPtr R(EC_POINT_new(group.get()));
    int recid = -1;

    for (int attempt = 0; attempt < 64 && recid < 0; ++attempt) {
        HmacSha256(K, 32, V, 32, V);
        std::memcpy(T, V, 32);
        BN_bin2bn(T, 32, k.get());
        if (BN_is_zero(k.get()) || BN_cmp(k.get(), order.get()) >= 0) {
            std::vector<std::uint8_t> buf(V, V + 32);
            buf.push_back(0x00);
            HmacSha256(K, 32, buf.data(), buf.size(), K);
            HmacSha256(K, 32, V, 32, V);
            continue;
        }
        if (!EC_POINT_mul(group.get(), R.get(), k.get(), nullptr, nullptr, ctx.get()) ||
            !EC_POINT_get_affine_coordinates(group.get(), R.get(), rx.get(), ry.get(),
                                             ctx.get())) {
            sig.error = "OpenSSL: computing R failed";
            break;
        }
        BN_mod(r.get(), rx.get(), order.get(), ctx.get());
        if (BN_is_zero(r.get())) continue;

        // s = k^-1 (e + r*x) mod n
        BN_mod_mul(tmp.get(), r.get(), priv.get(), order.get(), ctx.get());
        BN_mod_add(tmp.get(), tmp.get(), e.get(), order.get(), ctx.get());
        if (BN_mod_inverse(kinv.get(), k.get(), order.get(), ctx.get()) == nullptr) continue;
        BN_mod_mul(s.get(), kinv.get(), tmp.get(), order.get(), ctx.get());
        if (BN_is_zero(s.get())) continue;

        // recid: parity of R.y, plus the overflow bit if R.x >= n.
        recid = (BN_is_odd(ry.get()) ? 1 : 0) |
                ((BN_cmp(rx.get(), order.get()) >= 0) ? 2 : 0);

        // Low s (EIP-2): Ethereum rejects the high one. Negating s flips the
        // parity of the recovered point, hence recid too.
        BnPtr half(BN_new());
        BN_rshift1(half.get(), order.get());
        if (BN_cmp(s.get(), half.get()) > 0) {
            BN_sub(s.get(), order.get(), s.get());
            recid ^= 1;
        }
    }

    OPENSSL_cleanse(pk.data(), pk.size());
    OPENSSL_cleanse(x_oct, sizeof(x_oct));
    OPENSSL_cleanse(K, sizeof(K));
    OPENSSL_cleanse(V, sizeof(V));

    if (recid < 0) {
        if (sig.error.empty()) sig.error = "unable to produce a valid signature";
        return sig;
    }
    std::uint8_t rb[32], sb[32];
    BnToFixed32(r.get(), rb);
    BnToFixed32(s.get(), sb);
    sig.r = ToHex(rb, 32, true);
    sig.s = ToHex(sb, 32, true);
    sig.v = 27 + recid;
    sig.ok = true;
    return sig;
}

#if defined(PM_USE_SECP256K1)
namespace {
bool g_secp_blinded = false;
// Context created once and randomized (blinding against side channels).
// Signing uses it read-only: shareable across threads without a lock.
// Randomization does not change the output, RFC 6979 stays deterministic.
const secp256k1_context* SecpContext() {
    static secp256k1_context* ctx = [] {
        secp256k1_context* c = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
        unsigned char seed[32];
        // If blinding fails the signature is still correct and identical: only the
        // extra side-channel protection is lost. That is no reason not to sign, but
        // we do not pretend it worked either.
        g_secp_blinded = (RAND_bytes(seed, sizeof(seed)) == 1) &&
                         (secp256k1_context_randomize(c, seed) == 1);
        OPENSSL_cleanse(seed, sizeof(seed));
        return c;
    }();
    return ctx;
}
}  // namespace
#endif

Signature SignDigestRaw(const std::uint8_t key[32], const Hash256& digest) {
#if defined(PM_USE_SECP256K1)
    Signature sig;
    const secp256k1_context* ctx = SecpContext();
    secp256k1_ecdsa_recoverable_signature rs;
    // rfc6979 without extra data: same k as the OpenSSL backend, hence the
    // same signature. Low s is guaranteed by the library.
    if (secp256k1_ecdsa_sign_recoverable(ctx, &rs, digest.data(), key,
                                         secp256k1_nonce_function_rfc6979,
                                         nullptr) != 1) {
        sig.error = "libsecp256k1: signature rejected (key out of range?)";
        return sig;
    }
    unsigned char compact[64];
    int recid = -1;
    secp256k1_ecdsa_recoverable_signature_serialize_compact(ctx, compact, &recid, &rs);
    if (recid < 0 || recid > 3) {
        sig.error = "libsecp256k1: invalid recovery id";
        return sig;
    }
    sig.r = ToHex(compact, 32, true);
    sig.s = ToHex(compact + 32, 32, true);
    sig.v = 27 + recid;
    sig.ok = true;
    return sig;
#else
    return SignDigestOpenSSL(key, digest);
#endif
}

const char* SignerBackend() noexcept {
#if defined(PM_USE_SECP256K1)
    (void)SecpContext();
    return g_secp_blinded ? "libsecp256k1 (blinded context)"
                          : "libsecp256k1 (BLINDING FAILED)";
#else
    return "OpenSSL (slow: install libsecp256k1-dev)";
#endif
}

Signature SignDigest(const std::string& private_key_hex, const Hash256& digest) {
    std::vector<std::uint8_t> pk;
    if (!FromHex(private_key_hex, &pk) || pk.size() != 32) {
        Signature sig;
        sig.error = "invalid private key";
        return sig;
    }
    Signature sig = SignDigestRaw(pk.data(), digest);
    OPENSSL_cleanse(pk.data(), pk.size());
    return sig;
}

}  // namespace crypto
}  // namespace polymarket