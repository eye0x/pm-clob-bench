// ===========================================================================
//  order.hpp
//  Polymarket CLOB connector: EIP-712 order signing (Polygon).
//
//  What is here:
//    - pm::abi    static ABI encoder (32-byte words, big-endian, left-pad)
//                 and allocation-free parsers for uint256/address/bytes32;
//    - pm         exchange table, EIP-712 constants precomputed once per
//                 exchange, Order, SignOrder.
//
//  The crypto (Keccak-256, ECDSA secp256k1, EIP-55) is NOT reimplemented:
//  the crypto namespace from crypto.hpp is used as is.
//
//  The order's EIP-712 type is a PARAMETER (the type string): the list of
//  fields to encode is derived from the string itself, so typehash and
//  encoding cannot diverge. Going from V1 to V2/V3 = changing the string.
// ===========================================================================
#ifndef PM_ORDER_HPP
#define PM_ORDER_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "crypto.hpp"

namespace pm {

using Hash256 = polymarket::crypto::Hash256;

// ---------------------------------------------------------------------------
//  ABI encoder (abi.encode of the static EIP-712 types)
//  Every value takes a 32-byte word, big-endian, right-aligned:
//    uint256 : 32 bytes MSB-first
//    address : 12 bytes 0x00 + 20 bytes  -> address in [12..31]
//    uint8   : 31 bytes 0x00 + 1 byte    -> value in [31]
//    bytes32 : 32 bytes as they are
//    string  : keccak256(bytes(string))  (dynamic type -> hash)
//  All on caller buffers: no allocation, no exception.
// ---------------------------------------------------------------------------
namespace abi {

void PutUint256(std::uint8_t out[32], const std::uint8_t v[32]) noexcept;  // plain big-endian
void PutAddress(std::uint8_t out[32], const std::uint8_t a20[20]) noexcept;
void PutUint8(std::uint8_t out[32], std::uint8_t u) noexcept;
void PutBytes32(std::uint8_t out[32], const std::uint8_t v[32]) noexcept;
// Helpers: chainId and the like (uint64 -> uint256) and dynamic strings.
void PutUint64(std::uint8_t out[32], std::uint64_t u) noexcept;
void PutString(std::uint8_t out[32], std::string_view s) noexcept;

// Allocation-free parsers. They return false on non-canonical input; in
// that case the content of out is meaningless.
//   ParseUint256: decimal ("12345") or hex ("0x3039", 1..64 digits).
//                 Rejects empty, signs, spaces and values >= 2^256.
//   ParseAddress: "0x" + exactly 40 hex digits. The EIP-55 checksum is NOT
//                 checked here (it costs a keccak): it is checked once at
//                 configuration time with IsValidChecksumAddress.
//   ParseBytes32: "0x" + exactly 64 hex digits.
bool ParseUint256(std::string_view s, std::uint8_t out[32]) noexcept;
bool ParseAddress(std::string_view s, std::uint8_t out[20]) noexcept;
bool ParseBytes32(std::string_view s, std::uint8_t out[32]) noexcept;

// true if the address is well formed and, when it is mixed case, follows
// EIP-55. All lower case or all upper case is accepted (no checksum
// declared). Off the hot path.
bool IsValidChecksumAddress(std::string_view s) noexcept;

}  // namespace abi

// ---------------------------------------------------------------------------
//  Order EIP-712 types
// ---------------------------------------------------------------------------
// V1 (CLOB v1, retired in April 2026): historical REFERENCE. Contracts
// 0x4bFb41d5... / 0xC5d563A3..., domain version "1". Still useful to check
// the encoder against known vectors and for any legacy flow.
inline constexpr const char kOrderTypeV1[] =
    "Order(uint256 salt,address maker,address signer,address taker,uint256 tokenId,"
    "uint256 makerAmount,uint256 takerAmount,uint256 expiration,uint256 nonce,"
    "uint256 feeRateBps,uint8 side,uint8 signatureType)";

// V2 (current CLOB, exchanges with domain "2" and "3"): compared with V1,
// taker, expiration, nonce and feeRateBps are gone; timestamp (ms), metadata
// and builder (bytes32) are added. expiration stays in the POST /order body
// but is NOT signed. Checked against the py_clob_client_v2 parity vectors
// (selftest).
inline constexpr const char kOrderTypeV2[] =
    "Order(uint256 salt,address maker,address signer,uint256 tokenId,"
    "uint256 makerAmount,uint256 takerAmount,uint8 side,uint8 signatureType,"
    "uint256 timestamp,bytes32 metadata,bytes32 builder)";

// ---------------------------------------------------------------------------
//  Exchange
// ---------------------------------------------------------------------------
enum class Exchange : std::uint8_t { CtfExchange, NegRiskCtfExchange, ExchangeV3 };
inline constexpr std::size_t kExchangeCount = 3;

// All pointers must have static storage duration (literals or globals): the
// precomputed constants keep them without copying.
struct ExchangeSpec {
    Exchange id;
    const char* name;                    // EIP712Domain.name
    const char* version;                 // EIP712Domain.version
    std::uint64_t chain_id;              // EIP712Domain.chainId
    const char* verifying_contract_hex;  // EIP712Domain.verifyingContract (EIP-55)
    const char* order_type;              // Order type string (typehash + layout)
};

// Precomputed table (Polygon, chainId 137).
const ExchangeSpec& SpecFor(Exchange e) noexcept;

// ---------------------------------------------------------------------------
//  Order
// ---------------------------------------------------------------------------
enum class Side : std::uint8_t { Buy = 0, Sell = 1 };
enum class SignatureType : std::uint8_t {
    Eoa = 0,             // wallet EOA: maker == signer
    PolyProxy = 1,       // proxy Polymarket (login email/Magic)
    PolyGnosisSafe = 2,  // Gnosis Safe
    Poly1271 = 3,        // V2 deposit wallet (EIP-1271 + ERC-7739): maker ==
                         // signer == deposit wallet; the OWNER EOA signs
                         // TypedDataSign; signature = 65 bytes + tail (see SignOrder).
    DepositWallet = Poly1271,  // alias: name used in the docs/unified SDK
};

// Union of the V1 and V2 fields. Which ones are signed, and in what order, is
// decided by the exchange's type string: fields it does not name are ignored.
// Values as canonical strings (see abi::Parse*). Reusing the same Order from
// one order to the next (assign) avoids reallocating: tokenIds have ~77 digits
// and do not fit in the SSO.
struct Order {
    // --- common V1/V2 -------------------------------------------------------
    std::string salt;          // uint256
    std::string maker;         // address: who provides the funds
    std::string signer;        // address: who signs (== maker for an EOA)
    std::string token_id;      // uint256 (ERC1155 id of the outcome)
    std::string maker_amount;  // uint256, 6 decimals
    std::string taker_amount;  // uint256, 6 decimals
    Side side{Side::Buy};                              // uint8: 0=BUY 1=SELL
    SignatureType signature_type{SignatureType::Eoa};  // uint8
    // --- V1 only (reference) -----------------------------------------------
    std::string taker;         // address; empty = 0x000..0 (public order)
    std::string expiration;    // uint256 (signed in V1; in V2 only in the POST body)
    std::string nonce;         // uint256
    std::string fee_rate_bps;  // uint256
    // --- V2/V3 only ---------------------------------------------------------
    std::string timestamp;     // uint256, milliseconds (uniqueness per address)
    std::string metadata;      // bytes32; empty = 32 zero bytes (CLOB default)
    std::string builder;       // bytes32 builder code; empty = zero
};

// Fields a type string can name (EIP-712 names in parentheses).
enum class Field : std::uint8_t {
    Salt,           // salt
    Maker,          // maker
    Signer,         // signer
    Taker,          // taker
    TokenId,        // tokenId
    MakerAmount,    // makerAmount
    TakerAmount,    // takerAmount
    Expiration,     // expiration
    Nonce,          // nonce
    FeeRateBps,     // feeRateBps
    Side,           // side
    SignatureType,  // signatureType
    Timestamp,      // timestamp
    Metadata,       // metadata
    Builder,        // builder
};
const char* FieldName(Field f) noexcept;

enum class AbiKind : std::uint8_t { Uint, Address, Bytes32 };

struct FieldSlot {
    Field field{Field::Salt};
    AbiKind kind{AbiKind::Uint};
    std::uint16_t bits{256};  // Uint only: 8..256
};

inline constexpr std::size_t kMaxOrderFields = 16;

// ---------------------------------------------------------------------------
//  Precomputed EIP-712 constants (once per exchange)
// ---------------------------------------------------------------------------
// Trivially copyable, no allocating member: it can be kept by value next to
// the key in the sending thread.
struct Eip712Constants {
    ExchangeSpec spec{};
    Hash256 domain_separator{};
    Hash256 order_typehash{};
    Hash256 tds_typehash{};   // TypedDataSign(Order contents,...)Order(...) (type 3)
    std::array<std::uint8_t, 20> verifying_contract{};
    std::array<FieldSlot, kMaxOrderFields> fields{};  // order = order of the type
    std::uint8_t field_count{0};
    bool ok{false};
    const char* error{nullptr};  // static, valid only if !ok
};

// Builds the constants from an arbitrary spec (future exchanges, a different
// type, tests). Validates the type string (canonical: no spaces after commas,
// no nested types, known and non-repeated fields, compatible types) and the
// EIP-55 checksum of the verifying contract. Call it at startup.
bool BuildConstants(const ExchangeSpec& spec, Eip712Constants* out) noexcept;

// Constants of the precompiled table. Computed on first use (local static:
// thread-safe initialization guaranteed by the language), then read-only and
// shared across threads. Call it at startup so the first order does not pay
// for the computation, and to check .ok.
const Eip712Constants& ConstantsFor(Exchange e) noexcept;

// ---------------------------------------------------------------------------
//  Digest and signature
// ---------------------------------------------------------------------------
// structHash = keccak256(order_typehash || abi.encode(fields in type order))
// digest     = keccak256(0x19 0x01 || domainSeparator || structHash)
// Zero allocations, zero exceptions. On error returns false and, if the
// pointers are not null, the reason (static string) and the offending field.
bool ComputeOrderDigest(const Order& o, const Eip712Constants& c, Hash256* struct_hash,
                        Hash256* digest, const char** error = nullptr,
                        Field* bad_field = nullptr) noexcept;

struct OrderResult {
    bool ok{false};
    std::string r;           // "0x" + 32 byte
    std::string s;           // "0x" + 32 bytes, low s (EIP-2)
    int v{0};                // 27 or 28
    std::string digest_hex;  // "0x" + 32 bytes: digest of the Order (= expected orderID),
                             // also for type 3 (NOT the signed TypedDataSign hash)
    std::string error;
    // Type 3 only (ERC-7739, like build_order_signature of the unified SDK):
    // signature tail = appDomainSeparator || contentsHash(=Order structHash)
    // || contentsType (Order type string) || uint16 BE of its length.
    bool wrapped{false};
    Hash256 wrap_domain{};
    Hash256 wrap_contents{};
    const char* wrap_type{nullptr};  // static (the exchange's type string)
};

// Type 3 (deposit wallet, polymarket-client 0.24.0 orders/typed_data.py):
//   tds    = hashStruct(TypedDataSign{contents: Order, name: "DepositWallet",
//            version: "1", chainId, verifyingContract: order.signer, salt: 0})
//            with typehash = keccak("TypedDataSign(Order contents,string name,
//            string version,uint256 chainId,address verifyingContract,bytes32
//            salt)" + Order type string)
//   signed = keccak(0x19 0x01 || domainSeparator(exchange) || tds)
// key = key of the wallet's OWNER EOA (NOT the order.signer address).
// Simple API: constants from the table, result by value.
OrderResult SignOrder(const Order& o, Exchange ex, const std::uint8_t key[32]);

// Steady-state variant: reuses the strings of *out (digest_hex written in
// place, no allocation after the first call). The only remaining allocations
// are the two r/s strings that crypto::SignDigestRaw returns (ToHex): they
// cannot be removed without touching crypto.*. Only the error path allocates
// the message. noexcept: a bad_alloc inside the crypto terminates the process.
void SignOrder(const Order& o, const Eip712Constants& c, const std::uint8_t key[32],
               OrderResult* out) noexcept;

// Signature in the CLOB body format: "0x" + r(32) + s(32) + v(1); for type 3
// the ERC-7739 tail follows (65 + 32 + 32 + len(type) + 2 bytes in total).
// Writes into *out reusing its capacity. false if res is not a valid signature.
bool SignatureHex(const OrderResult& res, std::string* out) noexcept;

// ---------------------------------------------------------------------------
//  Key
// ---------------------------------------------------------------------------
// EIP-55 address of the key (delegates to crypto::DeriveAddress).
bool DeriveAddress(const std::string& key_hex, std::string* out, std::string* err);

// Decodes the key once at startup (SignOrder wants 32 raw bytes). The
// temporary buffer is zeroed. If expected_address is not empty, checks that
// the key matches it (case-insensitive comparison): a wrong key signs just
// fine and only the CLOB rejects it.
bool KeyFromHex(const std::string& key_hex, std::uint8_t out[32],
                const std::string& expected_address, std::string* err);

// ---------------------------------------------------------------------------
//  Deposit wallet (deterministic address, CREATE2 from the factory)
// ---------------------------------------------------------------------------
// Like derive.py of py-builder-relayer-client 0.0.3 / wallet.py of
// polymarket-client 0.24.0. Two forms: beacon (current factory, wallets from
// 29/06/2026) and UUPS (earlier wallets, legacy implementation).
inline constexpr char kDepositWalletFactory[] = "0x00000000000Fb5C9ADea0298D729A0CB3823Cc07";
inline constexpr char kDepositWalletBeacon[] = "0x7A18EDfe055488A3128f01F563e5B479D92ffc3a";
inline constexpr char kDepositWalletLegacyImpl[] = "0x58CA52ebe0DadfdF531Cde7062e76746de4Db1eB";

// EIP-55 address. false if owner/factory/beacon|impl are not addresses.
bool DepositWalletBeacon(std::string_view owner, std::string* out,
                         std::string_view factory = kDepositWalletFactory,
                         std::string_view beacon = kDepositWalletBeacon);
bool DepositWalletUups(std::string_view owner, std::string* out,
                       std::string_view factory = kDepositWalletFactory,
                       std::string_view impl = kDepositWalletLegacyImpl);
// true if wallet is one of owner's two deposit wallets (case-insensitive).
// This is the check that makes it safe to sign as OWNER.
bool IsDepositWalletOf(std::string_view wallet, std::string_view owner);

}  // namespace pm

#endif  // PM_ORDER_HPP
