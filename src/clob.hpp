// ===========================================================================
//  clob.hpp
//  Polymarket CLOB connector: REST gateway for orders.
//
//    - CurlTransport : real libcurl transport (thread_local handle, reused).
//    - V2 body serialization identical to py-clob-client-v2 1.2.3
//      (order_to_json_v2 + json.dumps(separators=(",",":"))): same key
//      order, same types (salt as a number, amounts as strings, side
//      "BUY"/"SELL", signatureType as an integer). Checked byte for byte in
//      the selftest against the SDK output.
//    - ClobGateway   : POST /order, POST /orders (1..15), DELETE /order, with
//      EIP-712 signing (order.hpp) and L2 headers (auth.hpp). dry-run by
//      default.
//    - Management endpoints over CurlTransportEx, with RateMeta from the
//      response headers: DELETE /orders, /cancel-market-orders, /cancel-all,
//      POST /v1/heartbeats, GET /data/orders, /data/order/{id},
//      /balance-allowance, /v1/user/rate-limit-tier. Bodies and HMACs
//      checked against the SDK.
//
//  Why the body is written by hand and not with nlohmann: the L2 HMAC covers
//  the exact bytes of the body, and the server recomputes the EIP-712
//  signature from the values. Controlling every byte (key order, number vs
//  string, no spaces) is simpler with append than with a generic serializer.
//  nlohmann is only used to READ responses (without exceptions).
// ===========================================================================
#ifndef PM_CLOB_HPP
#define PM_CLOB_HPP

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "auth.hpp"
#include "order.hpp"

namespace pm {

// ---------------------------------------------------------------------------
//  libcurl transport
// ---------------------------------------------------------------------------
// Signature compatible with pm::Transport. One CURL handle per thread, reused
// with curl_easy_reset() (which keeps live connections, DNS cache and TLS
// sessions). Returns 0 if a response arrived (any HTTP status), otherwise the
// CURLcode (>0) or -1 for invalid arguments (e.g. CR/LF in a header).
int CurlTransport(const std::string& url, const std::string& method, const std::string& body,
                  const std::map<std::string, std::string>& headers, std::string* out_body,
                  long* out_status);

// Total and connect timeouts for CurlTransport (ms). Global, atomic: they
// apply to the following calls of every thread.
void SetCurlTimeouts(long total_ms, long connect_ms) noexcept;
// Calling thread only (e.g. a heartbeat thread): replaces the global
// timeouts for THIS thread's requests. 0 = back to the global ones.
void SetThreadCurlTimeouts(long total_ms, long connect_ms) noexcept;

inline constexpr char kUserAgent[] = "hft-polymarket/1.0";

// ---------------------------------------------------------------------------
//  Rate limit per signer
// ---------------------------------------------------------------------------
// From the response headers only. "Trading rate limits" docs: two token
// buckets per signer (order and cancel); Remaining/Reset/Tier when the
// limiter evaluates the request, Retry-After only on 429s, Warning only in
// warning mode. A missing header leaves the field at zero.
struct RateMeta {
    bool valid{false};               // at least one of the 5 headers present
    bool cancel_bucket{false};       // true = cancel bucket, false = order bucket (the caller knows)
    double remaining{0};             // Poly-RateLimit-Remaining (can be < 0 after cancel-all)
    std::uint64_t reset_s{0};        // Poly-RateLimit-Reset (unix seconds)
    std::uint32_t retry_after_s{0};  // Retry-After (only on 429)
    bool warning{false};             // Poly-RateLimit-Warning == "true"
    char tier[16]{0};                // Poly-RateLimit-Tier (truncated, 0-terminated)
};

// One header line ("Name: value", CRLF allowed). If it is one of the 5
// headers it is written into *m (valid=true) and true is returned; names are
// case-insensitive (HTTP/2 sends them in lower case). Exposed for the tests.
bool ParseRateHeaderLine(std::string_view line, RateMeta* m) noexcept;

// EXTENDED transport: like pm::Transport plus RateMeta. pm::Transport stays
// unchanged.
using TransportEx = int (*)(const std::string& url, const std::string& method,
                            const std::string& body,
                            const std::map<std::string, std::string>& headers,
                            std::string* out_body, long* out_status, RateMeta* meta);

// Like CurlTransport, same thread_local handle (same connection pool).
// CURLOPT_HEADERFUNCTION reads only the 5 rate-limit headers of the FINAL
// response (a new "HTTP/..." block resets *meta).
// *meta is reset at the start; null meta = no reading.
int CurlTransportEx(const std::string& url, const std::string& method, const std::string& body,
                    const std::map<std::string, std::string>& headers, std::string* out_body,
                    long* out_status, RateMeta* meta);

// ---------------------------------------------------------------------------
//  Serializzazione
// ---------------------------------------------------------------------------
inline constexpr char kPathPostOrder[] = "/order";
inline constexpr char kPathPostOrders[] = "/orders";
inline constexpr char kPathCancelOrder[] = "/order";
inline constexpr std::size_t kMaxBatchOrders = 15;
inline constexpr char kPathCancelOrders[] = "/orders";              // DELETE, body ["id",...]
inline constexpr char kPathCancelMarketOrders[] = "/cancel-market-orders";
inline constexpr char kPathCancelAll[] = "/cancel-all";
inline constexpr char kPathHeartbeat[] = "/v1/heartbeats";
inline constexpr char kPathOpenOrders[] = "/data/orders";
inline constexpr char kPathGetOrder[] = "/data/order/";              // + id
inline constexpr char kPathBalanceAllowance[] = "/balance-allowance";
inline constexpr char kPathBalanceAllowanceUpdate[] = "/balance-allowance/update";
inline constexpr char kPathRateLimitTier[] = "/v1/user/rate-limit-tier";
inline constexpr char kPathRewardsUser[] = "/rewards/user";                 // L2, ?date=YYYY-MM-DD
inline constexpr char kPathRewardsUserPct[] = "/rewards/user/percentages";  // L2
inline constexpr char kPathClobMarkets[] = "/clob-markets/";                // + condition_id, public
inline constexpr char kInitialCursor[] = "MA==";   // SDK constants
inline constexpr char kEndCursor[] = "LTE=";
inline constexpr std::size_t kMaxOrderPages = 50;  // cap on /data/orders pagination

// Envelope options. order_type: "GTC" | "GTD" | "FOK" | "FAK".
// post_only is allowed only with GTC/GTD (as in the SDK).
struct OrderOptions {
    std::string_view order_type{"GTC"};
    bool post_only{false};
    bool defer_exec{false};
};

// Appends the "order" object (without envelope) to *out:
//   {"salt":N,"maker":"..","signer":"..","tokenId":"..","makerAmount":"..",
//    "takerAmount":"..","side":"BUY","expiration":"0","signatureType":0,
//    "timestamp":"..","metadata":"0x..","builder":"0x..","signature":"0x.."}
// Rules (= SDK): salt as a JSON number without leading zeros (the SDK's
// int()), <= 2^53-1 like the salt the SDK generates; tokenId/amounts/
// timestamp/expiration as digit-only strings (no "0x": the server reads them
// as decimal); empty expiration = "0"; empty metadata/builder = zero bytes32.
// Never taker/nonce/feeRateBps (V1 fields). false + *error if a field is bad.
bool AppendOrderJson(const Order& o, std::string_view signature_hex, std::string* out,
                     std::string* error);

// Full envelope: {"order":{..},"owner":"<apiKey>","orderType":"GTC",
// "deferExec":false,"postOnly":false}.
bool AppendOrderEnvelope(const Order& o, std::string_view signature_hex, std::string_view owner,
                         const OrderOptions& opt, std::string* out, std::string* error);

// ---------------------------------------------------------------------------
//  Results
// ---------------------------------------------------------------------------
// Result of a single order (SendOrderResponse).
struct OrderAck {
    bool ok{false};       // success && non-empty orderID && accepted status
    bool success{false};
    std::string order_id;
    std::string status;   // "live" | "matched" | "delayed" (| "unmatched")
    std::string making_amount;
    std::string taking_amount;
    std::string error_msg;
};

// An order from /data/orders or /data/order/{id} (OpenOrder). Strings as the
// server sends them: the caller converts to micro-units (ParseDecimalE6), so
// this module does not depend on amounts.
struct OpenOrderInfo {
    std::string id, status, market, asset_id, side;
    std::string original_size, size_matched, price;
    std::string order_type, expiration, outcome, owner, maker_address;
    std::uint64_t created_at{0};
};

struct BalanceAllowance {
    bool valid{false};
    std::string balance;   // micro-units as a string ("1000000" = 1)
    // V2: "allowances": {spender: amount}. With the old form
    // ("allowance": "...") there is a single element with an empty spender.
    std::vector<std::pair<std::string, std::string>> allowances;
};

// GET /v1/user/rate-limit-tier. The limits are the EFFECTIVE ones
// (effective_limits, after the multiplier) when present, otherwise those of
// tier_details.
struct RateTier {
    bool valid{false};
    std::string tier;
    std::uint32_t period_days{0};
    std::uint32_t order_rate_per_sec{0}, order_burst{0};
    std::uint32_t cancel_rate_per_sec{0}, cancel_burst{0};
    bool allow_negative{false};
    double multiplier{1.0};
    bool effective{false};   // true = limits from effective_limits
};

// Rewards earned per market and day (GET /rewards/user). earnings in the
// currency of asset_address (pUSD); asset_rate = exchange rate, if present.
struct RewardEarning {
    std::string date, condition_id, asset_address, maker_address;
    double earnings{0}, asset_rate{0};
    bool has_rate{false};
};

// Market fees (GET /clob-markets/{condition_id}, public). Changelog of
// 9/12/2026: fee_rate_bps (trades, WS trade/last_trade_price events,
// maker_orders) and the base fees (GET /fee-rate "base_fee", mbf/tbf...) are
// DEPRECATED: always 0/empty, or a 1000/0 flag that is not the rate. Valid
// source: "fd" {r: rate, e: exponent, to: taker-only}; no fd = market without
// fees (same as Gamma's feesEnabled false). Documented formula:
// fee = C x r x p x (1-p).
struct MarketFees {
    bool enabled{false};          // fd present
    double rate{0};               // fd.r
    double exponent{1};           // fd.e (1 if missing)
    bool exponent_known{false};
    bool taker_only{true};        // fd.to (true if missing: "only takers pay fees")
    bool taker_only_known{false};
};
// Reads "fd" from the /clob-markets/{cid} response. false + *error if the
// response is not an object or fd is unreadable. Without fd: true, enabled=false.
bool ParseMarketFees(std::string_view json, MarketFees* out, std::string* error);

struct ClobResult {
    bool ok{false};
    std::string order_id;      // first (single) order or canceled id
    std::string status;
    std::string error;
    long http_status{0};
    std::string raw_response;
    std::string request_body;  // exact bytes signed with HMAC (and sent)
    std::uint64_t latency_us{0};  // from start to response (or until ready, in dry-run)
    std::uint64_t sign_us{0};     // EIP-712 signatures only
    // Batch: one result per order, in request order (also for a single order:
    // one element). Overall ok = all ok.
    std::vector<OrderAck> acks;
    // Request headers, POLY_* included: they CONTAIN the api key and the
    // passphrase. For tests; never write them to logs as they are.
    std::map<std::string, std::string> request_headers;

    // --- gateway v2 -----------------------------------------------------------
    RateMeta rl;                                   // only from the TransportEx methods
    std::vector<std::string> canceled;             // multiple cancels
    std::vector<std::pair<std::string, std::string>> not_canceled;   // id -> reason
    std::vector<OpenOrderInfo> orders;             // /data/orders, /data/order/{id}
    BalanceAllowance balance;
    RateTier tier;
    std::vector<RewardEarning> earnings;                         // /rewards/user
    std::vector<std::pair<std::string, double>> reward_pct;      // /rewards/user/percentages: condition_id -> %
    std::string request_path;                      // path + query of the request (last page)
};

// CLOB maintenance window (docs "Matching engine restarts"): 425 Too Early
// during the restart (with Retry-After when available), 503
// {"error":"trading is disabled"} while trading is suspended (cancel-only or
// off). The 2-minute post-only mode after the restart (503 code
// "post_only_mode") is NOT maintenance for post-only GTC orders. Pure, for
// heartbeat handling and logs.
bool IsMaintenanceResponse(long http_status, std::string_view body) noexcept;

// Parses a SendOrderResponse (object). Exposed for the tests.
// ok = success && non-empty orderID && status not in {"not live","unmatched"}.
bool ParseOrderAck(std::string_view json, OrderAck* out, std::string* error);

// ---------------------------------------------------------------------------
//  Gateway
// ---------------------------------------------------------------------------
// One gateway per sending thread: it reuses internal buffers (signing), so it
// must not be shared across threads without a lock. CurlTransport is already
// per-thread.
struct ClobGateway {
    // host without a trailing path ("https://clob.polymarket.com");
    // signer_address is POLY_ADDRESS and must match Order::signer (as in the SDK).
    ClobGateway(std::string host, Credentials creds, std::string signer_address);

    void set_dry_run(bool on) noexcept { dry_run_ = on; }
    bool dry_run() const noexcept { return dry_run_; }
    void SetTransport(Transport t) noexcept { transport_ = t; }

    // Call at startup: does the key match signer_address? A wrong key signs just
    // fine and the CLOB only answers 400/401.
    bool CheckKey(const std::uint8_t key[32], std::string* error) const;

    // POST /order. Dry-run: the whole path (signature, body, L2 headers) but
    // nothing is sent; ok=false, error="dry-run (not sent)".
    ClobResult PlaceOrder(const Order& o, Exchange ex, const std::uint8_t key[32],
                          const OrderOptions& opt = {});

    // POST /orders with 1..15 orders, same options for all. A single HMAC over
    // the whole array. acks[i] = result of order i.
    ClobResult PlaceOrders(const Order* o, std::size_t n, Exchange ex, const std::uint8_t key[32],
                           const OrderOptions& opt = {});

    // DELETE /order with body {"orderID":"<id>"}. ok if the id is in "canceled";
    // if it is in "not_canceled" the reason goes into error.
    ClobResult CancelOrder(std::string_view order_id);

    // ---------------------------------------------------------------------
    //  Management endpoints. They use TransportEx and fill res.rl; L2 signature
    //  on the path WITHOUT the query, like the SDK. Buckets: cancel for DELETEs,
    //  order for the rest.
    //  dry-run: DELETEs and the heartbeat are NOT sent (body and headers ready,
    //  error="dry-run (not sent)"); GETs are sent, because they change no state
    //  and a dry run needs them (balances, open orders, tier).
    //  Ids (orders, assets, markets, heartbeat) cannot contain quotes,
    //  backslashes, spaces or '/?#': they are rejected before sending.
    // ---------------------------------------------------------------------
    void SetTransportEx(TransportEx t) noexcept { transport_ex_ = t; }
    // signature_type of the account (0 EOA, 1 proxy, 2 safe, 3 deposit wallet):
    // only used by /balance-allowance[/update], as in the SDK. Default EOA. The
    // type of the ORDERS is order.signature_type; for type 3 PlaceOrders requires
    // maker == signer == a deposit wallet derived from signer_address (the
    // POLY_ADDRESS EOA, which signs as OWNER; see pm::IsDepositWalletOf).
    void set_signature_type(SignatureType t) noexcept { signature_type_ = t; }

    // DELETE /orders, body = bare JSON array ["id1","id2"] (SDK cancel_orders;
    // NOT {"orderIDs":[...]}). ok if ALL ids are in canceled; the reasons for the
    // rejected ones in not_canceled.
    ClobResult CancelOrders(const std::string_view* ids, std::size_t n);
    // DELETE /cancel-market-orders, body {"market":..,"asset_id":..} with only
    // the non-empty fields, in this order (SDK). At least one of the two.
    // ok if the response is valid and not_canceled is empty.
    ClobResult CancelMarketOrders(std::string_view asset_id, std::string_view market = {});
    // DELETE /cancel-all, no body (HMAC without body, like the SDK).
    ClobResult CancelAll();
    // POST /v1/heartbeats, body {"heartbeat_id":"<id>"} (SDK post_heartbeat).
    // *next_id = "heartbeat_id" of the response, "" if absent.
    ClobResult PostHeartbeat(std::string_view hb_id, std::string* next_id);
    // GET /data/orders?market=..&asset_id=..&next_cursor=.. (market required:
    // with NEX, asset_id alone -> 400 "asset_id requires market"; empty asset_id
    // omitted). HTTP error (400 included) -> ok=false: for the caller the state
    // is UNKNOWN, never "no orders".
    // Follows next_cursor up to "LTE=" (at
    // most kMaxOrderPages pages): all orders in res.orders.
    ClobResult GetOpenOrders(std::string_view market, std::string_view asset_id);
    // GET /data/order/{id}: the order in res.orders[0].
    ClobResult GetOrder(std::string_view order_id);
    // GET /balance-allowance?signature_type=N&asset_type=CONDITIONAL|COLLATERAL
    // [&token_id=..]. conditional requires token_id.
    ClobResult GetBalanceAllowance(bool conditional, std::string_view token_id);
    // GET /balance-allowance/update?asset_type=COLLATERAL&signature_type=N
    // (L2 headers, HMAC on the path without the query), then
    // GetBalanceAllowance(false, "") to read the balance again: the result is
    // that of the second call. Call it at startup and after a wrap/deposit (the
    // CLOB keeps a cache). Also sent in dry-run (GET with no effect on funds).
    ClobResult GetBalanceAllowanceUpdate();
    // GET /v1/user/rate-limit-tier (not in SDK 1.2.3: from the
    // documentation). Result in res.tier.
    ClobResult GetRateLimitTier();
    // Rewards earned (documentation, not in the Python SDK): GET /rewards/user
    // ?date=YYYY-MM-DD&signature_type=N&maker_address=..&next_cursor=.., all
    // pages (up to "LTE=", at most kMaxOrderPages). The documentation lists
    // signature_type only as 0..2: with send_sig_type=false it is omitted and
    // the address is maker_address (for the deposit wallet, type 3).
    // The documentation does not say when the day's values are updated.
    ClobResult GetRewardEarnings(std::string_view date, std::string_view maker_address, bool send_sig_type = true);
    // GET /rewards/user/percentages?signature_type=N&maker_address=..: share
    // (%) of the rewards the user is earning NOW, per market.
    ClobResult GetRewardPercentages(std::string_view maker_address, bool send_sig_type = true);

    // Variants of PlaceOrder/PlaceOrders/CancelOrder on TransportEx (same path,
    // same logic; plus res.rl). The originals stay on Transport.
    ClobResult PlaceOrderEx(const Order& o, Exchange ex, const std::uint8_t key[32],
                            const OrderOptions& opt = {});
    ClobResult PlaceOrdersEx(const Order* o, std::size_t n, Exchange ex,
                             const std::uint8_t key[32], const OrderOptions& opt = {});
    ClobResult CancelOrderEx(std::string_view order_id);

    const std::string& host() const noexcept { return host_; }
    const std::string& signer_address() const noexcept { return signer_address_; }

  private:
    ClobResult Send(const char* method, const char* path, std::string body,
                    std::uint64_t t0_us, ClobResult res);
    // Like Send but on TransportEx: query appended to the URL and NOT signed;
    // allow_dry_run = the request is sent even in dry-run (GET only).
    ClobResult SendEx(const char* method, std::string_view path, std::string_view query,
                      std::string body, bool allow_dry_run, std::uint64_t t0_us, ClobResult res);
    ClobResult CancelResponse(ClobResult res, const std::string_view* ids, std::size_t n);
    bool IsOwnDepositWallet(std::string_view wallet);

    std::string host_;
    Credentials creds_;
    std::string signer_address_;
    Transport transport_{&CurlTransport};
    TransportEx transport_ex_{&CurlTransportEx};
    bool route_ex_{false};    // Send goes through TransportEx (*Ex variants)
    SignatureType signature_type_{SignatureType::Eoa};
    bool dry_run_{true};
    std::string dw_owner_, dw_beacon_, dw_uups_;  // cache of signer_address_'s deposit wallets
    std::string sig_hex_;     // buffers reused from one order to the next
    OrderResult sign_res_;
};

}  // namespace pm

#endif  // PM_CLOB_HPP
