// ===========================================================================
//  amounts.hpp
//  Price, size and amount arithmetic in int64 micro-units (1e-6): the CTF
//  token and the collateral have 6 decimals, so 1 share = 1'000'000 and
//  0.52 USD = 520'000. No doubles for prices and sizes.
//
//  RULES (py-clob-client-v2 1.2.3, order_builder/builder.py)
//  ---------------------------------------------------------
//  ROUNDING_CONFIG per tick (price, size, amount decimals):
//      0.1 -> 1,2,3   0.01 -> 2,2,4   0.005 -> 3,2,5
//      0.0025 -> 4,2,6   0.001 -> 3,2,5   0.0001 -> 4,2,6
//  get_order_amounts (limit order):
//    BUY : taker(shares) = floor(size, size_dec)
//          maker(coll.)  = taker*price; if it has more than amount_dec
//                          decimals: ceil to amount_dec+4, then floor to amount_dec
//    SELL: mirrored (maker = shares, taker = collateral)
//
//  INTENTIONAL DIFFERENCES FROM THE SDK
//  ------------------------------------
//  1. The tick is a property of the MARKET (/tick-size, tick_size_change),
//     it is not derived from the price: TickSpecFor(tick_e6) instead of
//     TickFor(px).
//  2. The SDK computes in floating point: floor(0.29*100) = 28 -> size 0.28,
//     and likewise 1.15 -> 1.14. Here the arithmetic is exact decimal.
//     Measured over 25'194 combinations: all 1'292 differences are of this
//     kind (sizes 0.29 and 1.15), none on the amounts. The selftest checks it.
//  3. The price must already be on the tick grid: ComputeAmounts does not
//     round silently (the SDK does round_normal, which with the 0.005 tick at
//     3 decimals does not even guarantee a multiple of 0.005). RoundPrice
//     puts a price on the grid, with an explicit direction.
// ===========================================================================
#ifndef PM_AMOUNTS_HPP
#define PM_AMOUNTS_HPP

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "order.hpp"

namespace pm {

inline constexpr std::int64_t kE6 = 1'000'000;            // 1 share, 1 unit of collateral
inline constexpr std::uint64_t kMaxSafeSalt = 9007199254740991ULL;   // 2^53-1 (body JSON V2)

// How an order is expressed relative to the YES token.
//   BuyYes  : buy YES at price p                     -> bid side of the YES book
//   SellNo  : sell NO at 1-p      (= YES bid at p)   -> bid side
//   SellYes : sell YES at price p                    -> ask side
//   BuyNo   : buy NO at 1-p       (= YES ask at p)   -> ask side
enum class Leg : std::uint8_t { BuyYes, SellYes, BuyNo, SellNo };

constexpr bool LegIsBuy(Leg l) noexcept { return l == Leg::BuyYes || l == Leg::BuyNo; }
constexpr bool LegIsYesToken(Leg l) noexcept { return l == Leg::BuyYes || l == Leg::SellYes; }
// true = the leg is on the bid side of the YES book (BuyYes, SellNo).
constexpr bool LegIsBidYes(Leg l) noexcept { return l == Leg::BuyYes || l == Leg::SellNo; }
const char* LegName(Leg l) noexcept;

struct TickSpec {
    std::int64_t tick_e6;
    int price_dec, size_dec, amount_dec;
};

// The table row for that tick, nullptr if the tick is not in the table
// (an unknown tick is a configuration error: it is not guessed).
const TickSpec* TickSpecFor(std::int64_t tick_e6) noexcept;
// From the numeric value (PmBook::tick_size, /tick-size response). false if,
// rounded to the micro, it is not one of the tabulated ticks.
bool TickE6FromDouble(double tick, std::int64_t* out_e6) noexcept;

// Multiple of the tick and inside [tick, 1 - tick] (the SDK's price_valid).
bool IsValidPrice(std::int64_t px_e6, const TickSpec& t) noexcept;

// Puts a raw price on the grid in the PASSIVE direction: buy -> down, sell
// -> up (a bid does not go up, an ask does not go down). false if the result
// falls outside [tick, 1 - tick].
bool RoundPrice(std::int64_t raw_e6, const TickSpec& t, bool buy, std::int64_t* out_e6) noexcept;
// floor to size_dec decimals (like the SDK's round_down, but exact). false if 0.
bool RoundSize(std::int64_t raw_e6, const TickSpec& t, std::int64_t* out_e6) noexcept;

// Price of the token the leg actually trades, given the YES price: for the
// legs on NO it is 1 - p. On the grid if p is (1 is a multiple of every
// tabulated tick).
constexpr std::int64_t LegTokenPrice(Leg l, std::int64_t px_yes_e6) noexcept {
    return LegIsYesToken(l) ? px_yes_e6 : kE6 - px_yes_e6;
}

// makerAmount / takerAmount of the order (1e-6 units). px_leg_e6 is the
// price of the LEG'S TOKEN (see LegTokenPrice) and must be valid; the size
// is truncated to size_dec. false on invalid input or zero size.
bool ComputeAmounts(Leg leg, std::int64_t px_leg_e6, std::int64_t size_e6, const TickSpec& t,
                    std::int64_t* maker_e6, std::int64_t* taker_e6) noexcept;

// Collateral a BUY order commits (= makerAmount), 0 for SELLs. For SELLs the
// commitment is in tokens: the truncated size, see ComputeAmounts.
std::int64_t CollateralFor(Leg leg, std::int64_t px_leg_e6, std::int64_t size_e6,
                           const TickSpec& t) noexcept;

// Fills *out (reusable: assigns into already allocated strings, no
// allocation in steady state) with the fields that depend on the order:
// salt, maker, signer, token_id (YES or NO depending on the leg),
// maker/taker amount, side, timestamp. Does NOT touch signature_type,
// expiration, metadata, builder or the V1 fields: the caller sets them once.
// px_leg_e6 as above. salt <= 2^53-1 (constraint of the V2 JSON body). On
// error *err (allocates: only on the error path).
bool BuildOrder(Leg leg, std::int64_t px_leg_e6, std::int64_t size_e6, const TickSpec& t,
                std::string_view maker, std::string_view signer, std::string_view token_yes,
                std::string_view token_no, std::uint64_t salt, std::uint64_t ts_ms, Order* out,
                std::string* err);

// Decimal (string) -> micro-units, exact. Accepts "10", "0.57", ".5",
// "100.250000"; rejects signs, exponents, spaces and more than 6 non-zero
// decimals (a new format should be noticed, not rounded). Zero allocations.
bool ParseDecimalE6(std::string_view s, std::int64_t* out_e6) noexcept;

}  // namespace pm

#endif  // PM_AMOUNTS_HPP
