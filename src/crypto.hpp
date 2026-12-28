// ===========================================================================
//  crypto.hpp
//  Keccak-256 and secp256k1 signing, taken unchanged from an earlier
//  in-house connector.
// ===========================================================================
#ifndef PM_CRYPTO_HPP
#define PM_CRYPTO_HPP

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace polymarket {
// ---------------------------------------------------------------------------
//  Crypto: exposed because it is the only part that cannot be tested by
//  watching the exchange's behaviour (a bug here only shows up as a 401).
// ---------------------------------------------------------------------------
namespace crypto {

using Hash256 = std::array<std::uint8_t, 32>;

Hash256 Keccak256(const std::uint8_t* data, std::size_t len);
Hash256 Keccak256(const std::string& data);
std::string ToHex(const std::uint8_t* data, std::size_t len, bool prefix = true);
std::string ToHex(const Hash256& h, bool prefix = true);
bool FromHex(const std::string& hex, std::vector<std::uint8_t>* out);

struct Signature {
    std::string r;      // "0x" + 32 byte
    std::string s;
    int v{0};           // 27 or 28
    bool ok{false};
    std::string error;
};

// EIP-55 address (mixed-case checksum) derived from the private key. Used
// at startup to check that the configured key belongs to the expected wallet:
// a wrong key signs just fine and is only rejected by the node.
bool DeriveAddress(const std::string& private_key_hex, std::string* address_out,
                   std::string* error);

// ECDSA secp256k1 with deterministic k (RFC 6979, HMAC-SHA256), low s and
// recovery id. Deterministic on purpose: the same action yields the same
// signature, so an audit log is reproducible and a weak k cannot leak the
// key.
Signature SignDigest(const std::string& private_key_hex, const Hash256& digest);

// Same signature on an already decoded key: no hex parsing and no vector
// per order. This is the one the gateway uses.
Signature SignDigestRaw(const std::uint8_t key[32], const Hash256& digest);

// Active backend. OpenSSL 3 has no dedicated secp256k1 implementation and
// uses generic prime-field arithmetic: ~390 us per signature, and neither the
// group cache nor the generator table changes that (measured). libsecp256k1
// produces the same signature in ~31 us. Both use RFC 6979: the signatures
// are IDENTICAL byte for byte, and a test checks it.
const char* SignerBackend() noexcept;
// Always compiled: it is the reference for the equivalence test.
Signature SignDigestOpenSSL(const std::uint8_t key[32], const Hash256& digest);

}  // namespace crypto
}  // namespace polymarket

#endif  // PM_CRYPTO_HPP