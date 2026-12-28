// ===========================================================================
//  auth.hpp
//  Polymarket CLOB connector: L1/L2 authentication.
//
//  L1 (private key): EIP-712 "ClobAuth" signature -> headers POLY_ADDRESS,
//      POLY_SIGNATURE, POLY_TIMESTAMP, POLY_NONCE. Only used to create or
//      derive the API credentials (/auth/api-key, /auth/derive-api-key).
//  L2 (API credentials): HMAC-SHA256 of timestamp+method+path+body with the
//      base64-decoded secret -> headers POLY_ADDRESS, POLY_SIGNATURE,
//      POLY_TIMESTAMP, POLY_API_KEY, POLY_PASSPHRASE. Used for orders and
//      cancels.
//
//  Signed values checked against py-clob-client 0.34.6 and
//  py-clob-client-v2 1.2.3 (identical for authentication): see the selftest.
//  The HTTP transport is injected: no network and no libcurl here.
// ===========================================================================
#ifndef PM_AUTH_HPP
#define PM_AUTH_HPP

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <string_view>

#include "base64.hpp"
#include "order.hpp"

namespace pm {

// ---------------------------------------------------------------------------
//  HMAC-SHA256 (OpenSSL). false only if OpenSSL fails: in that case out is
//  zeroed, so an ignored error does not produce a plausible signature.
// ---------------------------------------------------------------------------
bool HmacSha256(const std::uint8_t* key, std::size_t key_len, const std::uint8_t* data,
                std::size_t data_len, std::uint8_t out[32]) noexcept;

// ---------------------------------------------------------------------------
//  ClobAuth EIP-712
//    ClobAuth(address address,string timestamp,uint256 nonce,string message)
//    domain { name "ClobAuthDomain", version "1", chainId } WITHOUT
//    verifyingContract (unlike the Order).
// ---------------------------------------------------------------------------
inline constexpr char kClobAuthMessage[] =
    "This message attests that I control the given wallet";  // the SDK's MSG_TO_SIGN
inline constexpr std::uint64_t kClobAuthNonce = 0;            // the SDK's default
inline constexpr std::uint64_t kPolygonChainId = 137;

struct ClobAuth {
    std::string address;    // EIP-55 (or lower-case)
    std::string timestamp;  // unix seconds, signed as a STRING (keccak of the bytes)
    std::string nonce;      // uint256, decimal
    std::string message;    // normally kClobAuthMessage
};

// Digest on Polygon (domain precomputed once, local static).
// Zero allocations. On error false and a static reason in *error.
bool ComputeClobAuthDigest(const ClobAuth& a, Hash256* digest,
                           const char** error = nullptr) noexcept;
// Same digest on an arbitrary chainId (Amoy 80002 for tests): the
// domainSeparator is recomputed on every call (one extra keccak).
bool ComputeClobAuthDigestForChain(const ClobAuth& a, std::uint64_t chain_id, Hash256* digest,
                                   const char** error = nullptr) noexcept;

// Signature (Polygon). Result in pm::OrderResult; the L1 POLY_SIGNATURE is
// obtained with pm::SignatureHex. noexcept like SignOrder: a bad_alloc inside
// the crypto terminates the process.
void SignClobAuth(const ClobAuth& a, const std::uint8_t key[32], OrderResult* out) noexcept;
void SignClobAuthForChain(const ClobAuth& a, std::uint64_t chain_id,
                          const std::uint8_t key[32], OrderResult* out) noexcept;

// ---------------------------------------------------------------------------
//  Credentials and transport
// ---------------------------------------------------------------------------
struct Credentials {
    std::string api_key;
    std::string secret;      // base64 (URL-safe or standard)
    std::string passphrase;
    bool complete() const noexcept { return !api_key.empty() && !secret.empty(); }
};

// Returns 0 if the request got through and a response was read (any HTTP
// status), otherwise a transport error code (e.g. a CURLcode). method in
// upper case.
using Transport = int (*)(const std::string& url, const std::string& method,
                          const std::string& body,
                          const std::map<std::string, std::string>& headers,
                          std::string* out_body, long* out_status);

struct AuthResult {
    bool ok{false};
    Credentials creds;
    std::string error;
    long http_status{0};
    std::string raw_response;
};

inline constexpr char kPathCreateApiKey[] = "/auth/api-key";
inline constexpr char kPathDeriveApiKey[] = "/auth/derive-api-key";

// Complete L1 headers for a given timestamp (empty = now). Checks that
// signer_address is the key's address: a wrong key signs just fine and the
// CLOB only answers 401.
bool BuildL1Headers(const std::string& signer_address, const std::uint8_t key[32],
                    std::uint64_t nonce, const std::string& message, std::string timestamp,
                    std::map<std::string, std::string>* out, std::string* error);

// GET /auth/derive-api-key: existing credentials for (address, nonce).
// POST /auth/api-key: new credentials (empty body, like the SDK).
// Official values: nonce = kClobAuthNonce, message = kClobAuthMessage.
// host without a trailing path, e.g. "https://clob.polymarket.com".
AuthResult DeriveApiKey(Transport t, std::string_view host, const std::string& signer_address,
                        const std::uint8_t key[32], std::uint64_t nonce,
                        const std::string& message);
AuthResult CreateApiKey(Transport t, std::string_view host, const std::string& signer_address,
                        const std::uint8_t key[32], std::uint64_t nonce,
                        const std::string& message);

// Parses {"apiKey":..,"secret":..,"passphrase":..}. Exposed for the tests.
bool ParseCredentials(std::string_view json, Credentials* out, std::string* error);

// ---------------------------------------------------------------------------
//  Header L2
// ---------------------------------------------------------------------------
struct L2Headers {
    std::string address, api_key, passphrase, signature, timestamp;
};

// signature = Base64UrlEncode(HMAC-SHA256(Base64Decode(secret),
//                                         timestamp + method + path + body))
// EXACT concatenation, no separators; the body bytes must be identical to
// the ones sent. method in upper case, path without host (the signed path
// does not include the query string). Empty timestamp = current unix seconds.
// Note: the Python SDK replaces ' with " in the body before signing; with a
// correctly serialized JSON body (double quotes) nothing changes.
bool BuildL2Headers(const Credentials& creds, std::string_view address,
                    std::string_view method, std::string_view path, std::string_view body,
                    std::string timestamp, L2Headers* out, std::string* error);

// Handy for the transport: L2 headers as a map with the POLY_* names.
void L2HeadersToMap(const L2Headers& h, std::map<std::string, std::string>* out);

// Current unix seconds as a decimal string (std::to_chars).
std::string UnixSecondsNow();

}  // namespace pm

#endif  // PM_AUTH_HPP
