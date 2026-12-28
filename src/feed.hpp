// ===========================================================================
//  feed.hpp
//  Polymarket CLOB connector: public "market" WebSocket feed.
//
//  wss://ws-subscriptions-clob.polymarket.com/ws/market, one asset per
//  instance. WsClient IO thread -> zero-allocation jscan parse -> working
//  PmBook -> mm::SeqlockBox (readers never block).
//
//  FORMAT (docs.polymarket.com, market channel asyncapi, December 2026)
//  --------------------------------------------------------------------
//  Subscription: {"assets_ids":[..],"type":"market","initial_dump":true}
//  (initial_dump is a documented field, default true). Keepalive: the
//  client sends "PING" every ~10 s, the server answers "PONG".
//  Events (discriminator "event_type"; "type" as a fallback):
//    book             asset_id, market, bids/asks [{price,size}], timestamp,
//                     hash [+ epoch, seq after the NEX cutover]
//    price_change     market, timestamp, price_changes [{asset_id, price,
//                     size, side, hash, best_bid, best_ask [+ epoch, seq]}]
//                     Legacy schema still accepted: asset_id and hash at the
//                     root, "changes" array [{price,size,side}].
//    tick_size_change asset_id, market, old_tick_size, new_tick_size, timestamp
//    last_trade_price asset_id (not guaranteed: see below), price, size, side,
//                     timestamp -> PmBook::last_trade_price/size.
//    best_bid_ask, new_market, market_resolved: counted and ignored.
//  last_trade_price: if asset_id is present and belongs to another asset the
//  event is dropped (foreign_asset); if it is missing the event is accepted,
//  because we are subscribed to a single asset. This is an INFERENCE: the
//  real format might always carry it, or never.
//  A frame can be an object or a top-level array of objects.
//  The order of the levels in the snapshot is not documented (the official
//  example has ascending bids): here they are always sorted.
//
//  CONTINUITY AND RESYNC
//  ---------------------
//  "hash" is NOT a chain: in the snapshot it is the hash of the book content,
//  in price_change the hash of the order that caused the change, and it is
//  DEPRECATED (empty after the NEX cutover). An empty hash therefore does NOT
//  trigger a resync: with that rule the feed would resync all the time.
//  Rules applied, strongest first:
//    1. seq/epoch (official): seq per asset, contiguous within an epoch. seq
//       <= last applied -> duplicate, skipped; seq > last+1 -> gap; different
//       epoch -> publisher restarted. Snapshot without seq: accepted, a gap is
//       detected from the first numbered change. Once the sequence is locked:
//       a change without seq -> rebuild; a snapshot of the same epoch older
//       than the last applied seq -> dropped (NEX docs, "Market Feed
//       Sequencing").
//    2. best_bid/best_ask (in every change of the new schema): after applying
//       the changes of a message, our top must match the one of the last
//       change for our asset. Can be disabled with set_verify_top(false).
//    3. unreadable data in a change, crossed book, truncated side emptied.
//  Resync = book invalidated and published with valid=false, then (from the
//  IO thread, in OnTick) "unsubscribe" + "subscribe" of the asset, as the docs
//  say; changes until the new snapshot are dropped. If the snapshot does not
//  arrive within kResyncTimeoutUs, RequestReconnect().
// ===========================================================================
#ifndef PM_FEED_HPP
#define PM_FEED_HPP

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

#include "WsClient.hpp"
#include "SeqlockBox.hpp"
#include "book.hpp"

namespace pm {

inline constexpr char kMarketWsUrl[] = "wss://ws-subscriptions-clob.polymarket.com/ws/market";

class MarketFeed final : public polymarket::ws::WsHandler {
public:
    static constexpr std::uint64_t kPingEveryUs = 10'000'000;      // "PING" every 10 s
    static constexpr std::uint64_t kResyncTimeoutUs = 5'000'000;   // snapshot expected within 5 s

    MarketFeed(std::string asset_id, std::string ws_url = kMarketWsUrl);
    ~MarketFeed() override;
    MarketFeed(const MarketFeed&) = delete;
    MarketFeed& operator=(const MarketFeed&) = delete;

    // false if asset_id is not a decimal token id or the URL is not ws(s)://.
    bool Start();
    void Stop();

    // Readers (any thread): copy of the published book. false if nothing was
    // ever published. Always check out->valid.
    bool Book(PmBook* out) const { return box_.Load(out); }
    std::uint64_t version() const noexcept { return box_.version(); }

    // Tap of the raw frames ARRIVING from the network (not those from
    // InjectText), called on the IO thread after parsing. Lets a recorder see
    // the frames without making this module depend on it. Must be fast and
    // non-blocking. Set it BEFORE Start(); null = off.
    using RawTap = void (*)(void* arg, const char* data, std::size_t len) noexcept;
    void SetRawTap(RawTap fn, void* arg) noexcept {
        tap_fn_ = fn;
        tap_arg_ = arg;
    }

    // Callback called by the IO thread on every Publish() (every version
    // bump): must be non-blocking, allocation-free and async-signal-safe (it
    // runs on the IO thread). Call SetWake BEFORE Start().
    // Typical use: write 8 bytes to the consumer's eventfd.
    void SetWake(void (*fn)(void*) noexcept, void* arg) noexcept {
        wake_fn_ = fn;
        wake_arg_ = arg;
    }

    // Checks the top against the best_bid/best_ask of price_change (default on).
    void set_verify_top(bool on) noexcept { verify_top_.store(on, std::memory_order_relaxed); }

    // Statistics (monotonic counters, relaxed reads).
    struct Stats {
        std::atomic<std::uint64_t> frames{0};
        std::atomic<std::uint64_t> book_updates{0};       // snapshots applied
        std::atomic<std::uint64_t> price_changes{0};      // changes applied to the book
        std::atomic<std::uint64_t> tick_changes{0};
        std::atomic<std::uint64_t> last_trades{0};        // last_trade_price applied
        std::atomic<std::uint64_t> other_events{0};       // best_bid_ask, new_market, ...
        std::atomic<std::uint64_t> foreign_asset{0};      // events/changes of other assets
        std::atomic<std::uint64_t> parse_errors{0};
        std::atomic<std::uint64_t> pongs{0};
        std::atomic<std::uint64_t> duplicates{0};         // seq already applied
        std::atomic<std::uint64_t> gaps{0};               // seq skipped / epoch changed
        std::atomic<std::uint64_t> top_mismatches{0};
        std::atomic<std::uint64_t> discarded{0};          // changes dropped while the book is invalid
        std::atomic<std::uint64_t> resyncs{0};            // requests for a new snapshot
        std::atomic<std::uint64_t> reconnects{0};         // connections opened after the first
        std::atomic<std::uint64_t> last_msg_us{0};        // MonoMicros of the last frame
    };
    const Stats& stats() const noexcept { return stats_; }
    bool resync_pending() const noexcept { return resync_pending_.load(std::memory_order_relaxed); }

    // WsHandler (thread IO).
    void OnOpen(polymarket::ws::WsClient& ws) override;
    void OnText(polymarket::ws::WsClient& ws, const char* data, std::size_t len) override;
    void OnClose(polymarket::ws::WsClient& ws, const char* reason) override;
    void OnTick(polymarket::ws::WsClient& ws, std::uint64_t now_us) override;

    // Test: same parser as OnText, without network. Call it from the thread
    // that would act as the IO thread (single writer of the seqlock).
    void InjectText(const char* data, std::size_t len) noexcept { Process(data, len); }

private:
    struct Fields;   // members of an event, collected in a single pass
    void Process(const char* data, std::size_t len) noexcept;
    void HandleEvent(std::string_view ev) noexcept;
    void HandleBook(const Fields& f) noexcept;
    void HandlePriceChange(const Fields& f) noexcept;
    void HandleTickSize(const Fields& f) noexcept;
    void HandleLastTradePrice(const Fields& f) noexcept;
    void Invalidate(const char* why) noexcept;   // invalid book + resync
    void Publish() noexcept;

    std::string asset_id_;
    std::string url_;
    // Messages prepared in Start/constructor: the hot path does not allocate.
    std::string sub_msg_;
    std::string unsub_msg_;
    std::string resub_msg_;
    std::unique_ptr<polymarket::ws::WsClient> ws_;

    PmBook work_{};      // working state: IO thread only
    PmBook scratch_{};   // snapshot being built (does not touch work_ until it is valid)
    mm::SeqlockBox<PmBook> box_;
    Stats stats_;

    std::atomic<bool> verify_top_{true};
    std::atomic<bool> resync_pending_{false};   // to be sent in OnTick
    bool awaiting_snapshot_{false};
    std::uint64_t awaiting_since_us_{0};
    std::uint64_t last_ping_us_{0};
    void (*wake_fn_)(void*) noexcept {nullptr};   // SetWake: set before Start()
    RawTap tap_fn_{nullptr};                      // SetRawTap: set before Start()
    void* tap_arg_{nullptr};
    void* wake_arg_{nullptr};
};

}  // namespace pm

#endif  // PM_FEED_HPP
