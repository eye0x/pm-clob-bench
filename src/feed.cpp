// ===========================================================================
//  feed.cpp
//  Polymarket "market" WebSocket feed. See feed.hpp for format and rules.
//
//  Hot path (OnText -> Process -> Handle* -> Publish): only string_views into
//  the frame buffer (jscan), fixed PmBook arrays, atomic counters. No
//  allocation: the messages to send are prepared in the constructor, and the
//  logs (LogLine, stack buffer) run only on resyncs.
// ===========================================================================
#include "feed.hpp"

#include <cmath>
#include <cstring>

#include "JsonScan.hpp"

namespace pm {

using polymarket::ws::LogLine;
using polymarket::ws::MonoMicros;

namespace {

inline std::string_view TrimLeft(std::string_view s) noexcept {
    std::size_t i = 0;
    while (i < s.size() && (s[i] == ' ' || s[i] == '\n' || s[i] == '\r' || s[i] == '\t')) ++i;
    return s.substr(i);
}

inline std::string_view Trim(std::string_view s) noexcept {
    s = TrimLeft(s);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\n' || s.back() == '\r' || s.back() == '\t'))
        s.remove_suffix(1);
    return s;
}

// FNV-1a 64: compact fingerprint of hash/epoch (0 reserved for "absent").
std::uint64_t Fnv64(std::string_view s) noexcept {
    if (s.empty()) return 0;
    std::uint64_t h = 0xcbf29ce484222325ULL;
    for (const char c : s) {
        h ^= static_cast<unsigned char>(c);
        h *= 0x100000001b3ULL;
    }
    return h ? h : 1;
}

// JSON string (no unescape: ids, prices and hashes carry no escapes).
inline bool Str(std::string_view v, std::string_view* out) noexcept {
    return !v.empty() && jscan::AsString(v, out);
}

// Price > 0 and size >= 0, finite. Accepts "0.5", ".5" and bare numbers.
bool ParseLevel(std::string_view obj, double* price, double* size) noexcept {
    std::size_t pos = 0;
    std::string_view k, v, pv, sv;
    while (jscan::NextMember(obj, &pos, &k, &v)) {
        if (k == "price") pv = v;
        else if (k == "size") sv = v;
    }
    if (pv.empty() || sv.empty()) return false;
    if (!jscan::AsDouble(pv, price) || !jscan::AsDouble(sv, size)) return false;
    return std::isfinite(*price) && std::isfinite(*size) && *price > 0 && *size >= 0;
}

// Inserts/updates/removes a level keeping the order (bids
// descending, asks ascending) and only the kMaxLevels best. size == 0 removes.
void ApplyLevel(PmLevel* lv, std::uint32_t* n, bool* truncated, bool is_bid, double price,
                double size) noexcept {
    constexpr std::uint32_t cap = PmBook::kMaxLevels;
    std::uint32_t i = 0;
    // first level not better than the given price
    while (i < *n && (is_bid ? lv[i].price > price : lv[i].price < price)) ++i;
    const bool found = (i < *n && lv[i].price == price);
    if (size == 0) {
        if (found) {
            std::memmove(lv + i, lv + i + 1, (*n - i - 1) * sizeof(PmLevel));
            --*n;
        }
        return;
    }
    if (found) {
        lv[i].size = size;
        return;
    }
    if (i >= cap) {  // worse than every level kept, side full
        *truncated = true;
        return;
    }
    std::uint32_t last = *n;
    if (*n == cap) {  // the worst level is dropped
        *truncated = true;
        last = cap - 1;
    } else {
        ++*n;
    }
    std::memmove(lv + i + 1, lv + i, (last - i) * sizeof(PmLevel));
    lv[i] = PmLevel{price, size};
}

void RecomputeTop(PmBook* b) noexcept {
    b->bid = b->bid_levels ? b->bids[0].price : 0;
    b->bid_size = b->bid_levels ? b->bids[0].size : 0;
    b->ask = b->ask_levels ? b->asks[0].price : 0;
    b->ask_size = b->ask_levels ? b->asks[0].size : 0;
}

inline bool Crossed(const PmBook& b) noexcept {
    return b.bid_levels && b.ask_levels && b.bid >= b.ask;
}

bool IsDigits(std::string_view s) noexcept {
    if (s.empty()) return false;
    for (const char c : s)
        if (c < '0' || c > '9') return false;
    return true;
}

}  // namespace

// Members of interest, collected with a single NextMember pass over the object.
struct MarketFeed::Fields {
    std::string_view event_type, asset_id, bids, asks, timestamp, hash, price_changes, changes,
        new_tick_size, epoch, seq;
    std::string_view price, size, side;   // last_trade_price
};

// ---------------------------------------------------------------------------
//  Lifecycle
// ---------------------------------------------------------------------------
MarketFeed::MarketFeed(std::string asset_id, std::string ws_url)
    : asset_id_(std::move(asset_id)), url_(std::move(ws_url)) {
    sub_msg_ = "{\"assets_ids\":[\"" + asset_id_ + "\"],\"type\":\"market\",\"initial_dump\":true}";
    unsub_msg_ = "{\"operation\":\"unsubscribe\",\"assets_ids\":[\"" + asset_id_ + "\"]}";
    resub_msg_ = "{\"operation\":\"subscribe\",\"assets_ids\":[\"" + asset_id_ + "\"]}";
}

MarketFeed::~MarketFeed() { Stop(); }

bool MarketFeed::Start() {
    if (ws_) return true;
    if (!IsDigits(asset_id_)) {
        LogLine("[pm-market] invalid asset_id: decimal token id required");
        return false;
    }
    if (url_.rfind("wss://", 0) != 0 && url_.rfind("ws://", 0) != 0) {
        LogLine("[pm-market] invalid URL: %s", url_.c_str());
        return false;
    }
    polymarket::ws::WsConfig cfg;
    cfg.url = url_;
    cfg.ping_text = "PING";
    cfg.ping_idle_ms = 10000;
    cfg.name = "pm-market";
    ws_ = std::make_unique<polymarket::ws::WsClient>(std::move(cfg), this);
    ws_->Start();
    return true;
}

void MarketFeed::Stop() {
    if (ws_) {
        ws_->Stop();
        ws_.reset();
    }
}

// ---------------------------------------------------------------------------
//  IO thread callbacks
// ---------------------------------------------------------------------------
void MarketFeed::OnOpen(polymarket::ws::WsClient& ws) {
    if (ws.connects() > 1) stats_.reconnects.fetch_add(1, std::memory_order_relaxed);
    // Every connection starts again from a snapshot: no stale state.
    work_.valid = false;
    work_.seq_known = false;
    work_.bid_levels = work_.ask_levels = 0;
    work_.bids_truncated = work_.asks_truncated = false;
    RecomputeTop(&work_);
    Publish();
    resync_pending_.store(false, std::memory_order_relaxed);
    awaiting_snapshot_ = true;
    awaiting_since_us_ = last_ping_us_ = MonoMicros();
    if (!ws.SendText(sub_msg_)) {
        LogLine("[pm-market] subscription send failed");
        ws.RequestReconnect();
    }
}

void MarketFeed::OnText(polymarket::ws::WsClient& ws, const char* data, std::size_t len) {
    (void)ws;
    Process(data, len);
    if (tap_fn_) tap_fn_(tap_arg_, data, len);   // after parsing: recording does not delay the book
}

void MarketFeed::OnClose(polymarket::ws::WsClient& ws, const char* reason) {
    (void)ws;
    (void)reason;
    // Readers must not quote on a book that is no longer updated.
    work_.valid = false;
    work_.seq_known = false;
    Publish();
    awaiting_snapshot_ = false;
    resync_pending_.store(false, std::memory_order_relaxed);
}

void MarketFeed::OnTick(polymarket::ws::WsClient& ws, std::uint64_t now_wall_us) {
    (void)now_wall_us;
    const std::uint64_t now = MonoMicros();
    // Application keepalive: "PING" every 10 s even with traffic (docs).
    if (now - last_ping_us_ >= kPingEveryUs) {
        last_ping_us_ = now;
        if (!ws.SendText("PING", 4)) {
            ws.RequestReconnect();
            return;
        }
    }
    // Resync: unsubscribe + subscribe -> the server sends the snapshot again.
    if (resync_pending_.exchange(false, std::memory_order_relaxed)) {
        awaiting_snapshot_ = true;
        awaiting_since_us_ = now;
        if (!ws.SendText(unsub_msg_) || !ws.SendText(resub_msg_)) {
            LogLine("[pm-market] resubscription send failed: reconnecting");
            ws.RequestReconnect();
            return;
        }
    }
    if (awaiting_snapshot_ && now - awaiting_since_us_ > kResyncTimeoutUs) {
        LogLine("[pm-market] snapshot not received within %llu ms: reconnecting",
                static_cast<unsigned long long>(kResyncTimeoutUs / 1000));
        awaiting_snapshot_ = false;
        ws.RequestReconnect();
    }
}

// ---------------------------------------------------------------------------
//  Parse
// ---------------------------------------------------------------------------
void MarketFeed::Process(const char* data, std::size_t len) noexcept {
    stats_.frames.fetch_add(1, std::memory_order_relaxed);
    stats_.last_msg_us.store(MonoMicros(), std::memory_order_relaxed);
    const std::string_view s = TrimLeft(std::string_view(data, len));
    if (s.empty()) {
        stats_.parse_errors.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    if (s.front() == '[') {
        // Batch: all events are applied, in the order of the frame.
        std::size_t pos = 0;
        std::string_view ev;
        while (jscan::NextElement(s, &pos, &ev)) HandleEvent(ev);
        if (pos == std::string_view::npos) stats_.parse_errors.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    if (s.front() == '{') {
        HandleEvent(s);
        return;
    }
    const std::string_view t = Trim(s);
    if (t == "PONG" || t == "pong") {
        stats_.pongs.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    stats_.parse_errors.fetch_add(1, std::memory_order_relaxed);
}

void MarketFeed::HandleEvent(std::string_view ev) noexcept {
    Fields f;
    std::string_view type_fallback;
    std::size_t pos = 0;
    std::string_view k, v;
    while (jscan::NextMember(ev, &pos, &k, &v)) {
        if (k == "event_type") f.event_type = v;
        else if (k == "type") type_fallback = v;
        else if (k == "asset_id") f.asset_id = v;
        else if (k == "bids") f.bids = v;
        else if (k == "asks") f.asks = v;
        else if (k == "timestamp") f.timestamp = v;
        else if (k == "hash") f.hash = v;
        else if (k == "price_changes") f.price_changes = v;
        else if (k == "changes") f.changes = v;
        else if (k == "new_tick_size") f.new_tick_size = v;
        else if (k == "epoch") f.epoch = v;
        else if (k == "seq") f.seq = v;
        else if (k == "price") f.price = v;
        else if (k == "size") f.size = v;
        else if (k == "side") f.side = v;
    }
    std::string_view type;
    if (!Str(f.event_type.empty() ? type_fallback : f.event_type, &type)) {
        stats_.parse_errors.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    if (type == "book") HandleBook(f);
    else if (type == "price_change") HandlePriceChange(f);
    else if (type == "tick_size_change") HandleTickSize(f);
    else if (type == "last_trade_price") HandleLastTradePrice(f);
    else stats_.other_events.fetch_add(1, std::memory_order_relaxed);
}

void MarketFeed::HandleBook(const Fields& f) noexcept {
    std::string_view id;
    if (!Str(f.asset_id, &id)) {
        stats_.parse_errors.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    if (id != asset_id_) {
        stats_.foreign_asset.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    // Built in scratch_: work_ changes only if the snapshot is intact.
    scratch_.bid_levels = scratch_.ask_levels = 0;
    scratch_.bids_truncated = scratch_.asks_truncated = false;
    const auto fill = [this](std::string_view arr, bool is_bid) noexcept {
        std::size_t pos = 0;
        std::string_view el;
        double price = 0, size = 0;
        while (jscan::NextElement(arr, &pos, &el)) {
            if (!ParseLevel(el, &price, &size)) return false;
            if (size == 0) continue;
            if (is_bid)
                ApplyLevel(scratch_.bids, &scratch_.bid_levels, &scratch_.bids_truncated, true, price, size);
            else
                ApplyLevel(scratch_.asks, &scratch_.ask_levels, &scratch_.asks_truncated, false, price, size);
        }
        return pos != std::string_view::npos;
    };
    if (f.bids.empty() || f.asks.empty() || !fill(f.bids, true) || !fill(f.asks, false)) {
        stats_.parse_errors.fetch_add(1, std::memory_order_relaxed);
        Invalidate("unreadable snapshot");
        return;
    }
    RecomputeTop(&scratch_);
    if (Crossed(scratch_)) {
        Invalidate("crossed snapshot");
        return;
    }

    std::string_view h, e;
    const std::uint64_t snap_epoch = Str(f.epoch, &e) ? Fnv64(e) : 0;
    std::uint64_t seq = 0;
    const bool snap_seq = jscan::AsUint64(f.seq, &seq);   // "seq": 41 or "41"
    // NEX: "a full snapshot replaces the book unless it is older than your
    // current position". A snapshot of the same epoch with seq < last applied
    // (e.g. a late answer to a resubscription) is dropped. With an invalid book
    // (resync) seq_known is false and the snapshot always goes through.
    if (work_.valid && work_.seq_known && snap_seq && snap_epoch == work_.epoch_fnv && seq < work_.seq) {
        stats_.duplicates.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    // The snapshot goes into work_ only after the check above.
    std::memcpy(work_.bids, scratch_.bids, scratch_.bid_levels * sizeof(PmLevel));
    std::memcpy(work_.asks, scratch_.asks, scratch_.ask_levels * sizeof(PmLevel));
    work_.bid_levels = scratch_.bid_levels;
    work_.ask_levels = scratch_.ask_levels;
    work_.bids_truncated = scratch_.bids_truncated;
    work_.asks_truncated = scratch_.asks_truncated;
    RecomputeTop(&work_);
    std::uint64_t ts = 0;
    if (jscan::AsUint64(f.timestamp, &ts)) work_.exchange_ts_ms = ts;
    work_.hash_fnv = Str(f.hash, &h) ? Fnv64(h) : 0;   // informational only: never compared
    work_.epoch_fnv = snap_epoch;
    work_.seq_known = snap_seq;
    work_.seq = snap_seq ? seq : 0;
    work_.valid = true;
    awaiting_snapshot_ = false;
    resync_pending_.store(false, std::memory_order_relaxed);
    stats_.book_updates.fetch_add(1, std::memory_order_relaxed);
    Publish();
}

void MarketFeed::HandlePriceChange(const Fields& f) noexcept {
    std::uint32_t applied = 0;
    bool have_best = false;
    std::string_view best_bid, best_ask;

    // Applies a change already filtered on the asset. false = book invalidated.
    const auto apply = [&](std::string_view price_v, std::string_view size_v,
                           std::string_view side_v, std::string_view hash_v) noexcept {
        double price = 0, size = 0;
        std::string_view side;
        if (!jscan::AsDouble(price_v, &price) || !jscan::AsDouble(size_v, &size) ||
            !std::isfinite(price) || !std::isfinite(size) || price <= 0 || size < 0 ||
            !Str(side_v, &side) || (side != "BUY" && side != "SELL")) {
            stats_.parse_errors.fetch_add(1, std::memory_order_relaxed);
            Invalidate("unreadable change");
            return false;
        }
        if (side == "BUY")
            ApplyLevel(work_.bids, &work_.bid_levels, &work_.bids_truncated, true, price, size);
        else
            ApplyLevel(work_.asks, &work_.ask_levels, &work_.asks_truncated, false, price, size);
        std::string_view h;
        work_.hash_fnv = Str(hash_v, &h) ? Fnv64(h) : 0;
        ++applied;
        return true;
    };

    if (!f.price_changes.empty()) {
        // Current schema: asset_id/hash/best_* /seq inside each change. The same
        // message often also carries the mirrored outcome (the other asset).
        std::size_t pos = 0;
        std::string_view el;
        while (jscan::NextElement(f.price_changes, &pos, &el)) {
            std::string_view asset, price_v, size_v, side_v, hash_v, bb, ba, epoch_v, seq_v;
            std::size_t mp = 0;
            std::string_view k, v;
            while (jscan::NextMember(el, &mp, &k, &v)) {
                if (k == "asset_id") asset = v;
                else if (k == "price") price_v = v;
                else if (k == "size") size_v = v;
                else if (k == "side") side_v = v;
                else if (k == "hash") hash_v = v;
                else if (k == "best_bid") bb = v;
                else if (k == "best_ask") ba = v;
                else if (k == "epoch") epoch_v = v;
                else if (k == "seq") seq_v = v;
            }
            std::string_view id;
            if (!Str(asset, &id)) {
                stats_.parse_errors.fetch_add(1, std::memory_order_relaxed);
                continue;
            }
            if (id != asset_id_) {
                stats_.foreign_asset.fetch_add(1, std::memory_order_relaxed);
                continue;
            }
            if (!work_.valid) {
                stats_.discarded.fetch_add(1, std::memory_order_relaxed);
                continue;
            }
            std::uint64_t seq = 0;
            const bool has_seq = jscan::AsUint64(seq_v, &seq);
            std::string_view ep;
            const std::uint64_t epoch = Str(epoch_v, &ep) ? Fnv64(ep) : 0;
            if (has_seq && work_.seq_known) {
                if (epoch != work_.epoch_fnv) {
                    stats_.gaps.fetch_add(1, std::memory_order_relaxed);
                    Invalidate("epoch changed (publisher restarted)");
                    return;
                }
                if (seq <= work_.seq) {
                    stats_.duplicates.fetch_add(1, std::memory_order_relaxed);
                    continue;
                }
                if (seq != work_.seq + 1) {
                    stats_.gaps.fetch_add(1, std::memory_order_relaxed);
                    Invalidate("sequence gap (seq)");
                    return;
                }
            } else if (!has_seq && work_.seq_known) {
                // NEX: a change without a number, once the sequence is locked,
                // cannot be placed -> rebuild.
                stats_.gaps.fetch_add(1, std::memory_order_relaxed);
                Invalidate("change without seq");
                return;
            }
            if (!apply(price_v, size_v, side_v, hash_v)) return;
            if (has_seq) {
                work_.seq = seq;
                work_.seq_known = true;
                work_.epoch_fnv = epoch;
            }
            have_best = !bb.empty() && !ba.empty();
            best_bid = bb;
            best_ask = ba;
        }
        if (pos == std::string_view::npos) {
            stats_.parse_errors.fetch_add(1, std::memory_order_relaxed);
            if (applied) Invalidate("unreadable price_changes");
            return;
        }
    } else if (!f.changes.empty()) {
        // Legacy schema: asset_id and hash at the root, no best_*.
        std::string_view id;
        if (!Str(f.asset_id, &id)) {
            stats_.parse_errors.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        if (id != asset_id_) {
            stats_.foreign_asset.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        if (!work_.valid) {
            stats_.discarded.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        if (work_.seq_known) {
            // Legacy schema without seq once the sequence is locked: as above.
            stats_.gaps.fetch_add(1, std::memory_order_relaxed);
            Invalidate("change without seq");
            return;
        }
        std::size_t pos = 0;
        std::string_view el;
        while (jscan::NextElement(f.changes, &pos, &el)) {
            std::string_view price_v, size_v, side_v;
            std::size_t mp = 0;
            std::string_view k, v;
            while (jscan::NextMember(el, &mp, &k, &v)) {
                if (k == "price") price_v = v;
                else if (k == "size") size_v = v;
                else if (k == "side") side_v = v;
            }
            if (!apply(price_v, size_v, side_v, f.hash)) return;
        }
        if (pos == std::string_view::npos) {
            stats_.parse_errors.fetch_add(1, std::memory_order_relaxed);
            if (applied) Invalidate("unreadable changes");
            return;
        }
    } else {
        stats_.parse_errors.fetch_add(1, std::memory_order_relaxed);
        return;
    }

    if (applied == 0) return;   // nothing of ours: no publication
    RecomputeTop(&work_);
    std::uint64_t ts = 0;
    if (jscan::AsUint64(f.timestamp, &ts)) work_.exchange_ts_ms = ts;
    stats_.price_changes.fetch_add(applied, std::memory_order_relaxed);

    if (Crossed(work_)) {
        Invalidate("book crossed after a change");
        return;
    }
    if ((work_.bids_truncated && work_.bid_levels == 0) ||
        (work_.asks_truncated && work_.ask_levels == 0)) {
        Invalidate("truncated side emptied: deeper levels unknown");
        return;
    }
    // Server top after the last change for our asset in the message.
    // Message convention: empty side = best_bid "0" / best_ask "1".
    if (have_best && verify_top_.load(std::memory_order_relaxed)) {
        double bb = 0, ba = 0;
        if (!jscan::AsDouble(best_bid, &bb) || !jscan::AsDouble(best_ask, &ba)) {
            stats_.parse_errors.fetch_add(1, std::memory_order_relaxed);
            Invalidate("unreadable best_bid/best_ask");
            return;
        }
        const bool bid_ok = (bb <= 0) ? work_.bid_levels == 0
                                      : (work_.bid_levels > 0 && work_.bid == bb);
        const bool ask_ok = (ba <= 0 || ba >= 1) ? work_.ask_levels == 0
                                                 : (work_.ask_levels > 0 && work_.ask == ba);
        if (!bid_ok || !ask_ok) {
            stats_.top_mismatches.fetch_add(1, std::memory_order_relaxed);
            Invalidate("top differs from the server's best_bid/best_ask");
            return;
        }
    }
    Publish();
}

void MarketFeed::HandleTickSize(const Fields& f) noexcept {
    std::string_view id;
    if (!Str(f.asset_id, &id)) {
        stats_.parse_errors.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    if (id != asset_id_) {
        stats_.foreign_asset.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    double t = 0;
    if (!jscan::AsDouble(f.new_tick_size, &t) || !std::isfinite(t) || t <= 0) {
        stats_.parse_errors.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    work_.tick_size = t;
    std::uint64_t ts = 0;
    if (jscan::AsUint64(f.timestamp, &ts)) work_.exchange_ts_ms = ts;
    stats_.tick_changes.fetch_add(1, std::memory_order_relaxed);
    Publish();
}

// Last trade of the market. Does not touch validity or levels: it is
// published even with an invalid book (the last trade price is still true).
void MarketFeed::HandleLastTradePrice(const Fields& f) noexcept {
    if (!f.asset_id.empty()) {
        std::string_view id;
        if (!Str(f.asset_id, &id)) {
            stats_.parse_errors.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        if (id != asset_id_) {
            stats_.foreign_asset.fetch_add(1, std::memory_order_relaxed);
            return;
        }
    }
    double price = 0, size = 0;
    if (!jscan::AsDouble(f.price, &price) || !jscan::AsDouble(f.size, &size) || !std::isfinite(price) ||
        !std::isfinite(size) || price <= 0 || size < 0) {
        stats_.parse_errors.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    work_.last_trade_price = price;
    work_.last_trade_size = size;
    std::uint64_t ts = 0;
    if (jscan::AsUint64(f.timestamp, &ts)) work_.exchange_ts_ms = ts;
    stats_.last_trades.fetch_add(1, std::memory_order_relaxed);
    Publish();
}

// ---------------------------------------------------------------------------
//  State
// ---------------------------------------------------------------------------
void MarketFeed::Invalidate(const char* why) noexcept {
    work_.valid = false;
    work_.seq_known = false;
    // One resync at a time: if a snapshot is already expected, wait for it (or
    // for the timeout in OnTick) instead of asking for another one.
    if (!awaiting_snapshot_ && !resync_pending_.load(std::memory_order_relaxed)) {
        resync_pending_.store(true, std::memory_order_relaxed);
        stats_.resyncs.fetch_add(1, std::memory_order_relaxed);
        LogLine("[pm-market] book invalidated (%s): new snapshot requested", why);
    }
    Publish();
}

void MarketFeed::Publish() noexcept {
    work_.local_ts_us = MonoMicros();
    box_.Store(work_);
    if (wake_fn_) wake_fn_(wake_arg_);   // after the Store: whoever wakes up already sees the new version
}

}  // namespace pm
