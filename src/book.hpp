// ===========================================================================
//  book.hpp
//  L2 book of ONE Polymarket asset, published through mm::SeqlockBox.
//
//  "Top first, levels after" layout: a reader that only needs the top finds
//  prices, sizes, timestamps and state in the first cache lines; the 2 x 40
//  levels follow. Trivially copyable (static_assert): no std::string or
//  string_view inside.
//
//  Limited depth: the kMaxLevels BEST levels per side are kept. If the real
//  book has more, the side is "truncated": the top stays exact, but when
//  levels are removed from the top the deeper ones we never saw do not
//  reappear. That is why the feed checks the top against the messages'
//  best_bid/best_ask and asks for a new snapshot if a truncated side empties.
// ===========================================================================
#ifndef PM_BOOK_HPP
#define PM_BOOK_HPP

#include <cstddef>
#include <cstdint>
#include <type_traits>

namespace pm {

struct PmLevel {
    double price;
    double size;
};

struct PmBook {
    static constexpr std::size_t kMaxLevels = 40;

    // --- header ------------------------------------------------------------
    double bid{0}, ask{0};            // 0 if the side is empty (see *_levels)
    double bid_size{0}, ask_size{0};
    std::uint64_t exchange_ts_ms{0};  // "timestamp" of the last applied event
    std::uint64_t local_ts_us{0};     // MonoMicros() at publication
    double tick_size{0};              // from tick_size_change (0 = never received)
    // Diagnostics: 64-bit FNV-1a of the last "hash" received (0 = empty).
    // NOT used for continuity: "hash" is not a chain (see feed.hpp).
    std::uint64_t hash_fnv{0};
    // Official continuity (NEX sequencing): epoch (FNV-1a of the string,
    // 0 = absent) and last seq applied for this asset.
    std::uint64_t epoch_fnv{0};
    std::uint64_t seq{0};
    // Last last_trade_price of our asset (0 = never seen). Its timestamp goes
    // into exchange_ts_ms, as for the other events.
    double last_trade_price{0};
    double last_trade_size{0};
    std::uint32_t bid_levels{0}, ask_levels{0};
    bool valid{false};                // false: do NOT quote on it
    bool seq_known{false};            // seq valid (numbered snapshot or changes)
    bool bids_truncated{false};       // the real side has more levels than these
    bool asks_truncated{false};

    // --- levels ------------------------------------------------------------
    PmLevel bids[kMaxLevels]{};       // DESCENDING prices
    PmLevel asks[kMaxLevels]{};       // ASCENDING prices
};

static_assert(std::is_trivially_copyable_v<PmBook>, "PmBook must stay trivially copyable");
static_assert(offsetof(PmBook, bid) == 0, "the header must be at the start");
static_assert(offsetof(PmBook, bids) < 128, "the header must fit in two cache lines");

}  // namespace pm

#endif  // PM_BOOK_HPP
