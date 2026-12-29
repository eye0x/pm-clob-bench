// ===========================================================================
//  amounts.cpp
//  See amounts.hpp. Products in __int128: size x price reaches 1e-12 and an
//  int64 is enough only up to ~9.2 million shares.
// ===========================================================================
#include "amounts.hpp"

#include <charconv>
#include <cmath>

namespace pm {
namespace {

__extension__ typedef __int128 I128;

constexpr TickSpec kTicks[] = {
    {100'000, 1, 2, 3},   // 0.1
    {10'000, 2, 2, 4},    // 0.01
    {5'000, 3, 2, 5},     // 0.005
    {2'500, 4, 2, 6},     // 0.0025
    {1'000, 3, 2, 5},     // 0.001
    {100, 4, 2, 6},       // 0.0001
};

constexpr std::int64_t Pow10(int n) noexcept {
    std::int64_t v = 1;
    for (int i = 0; i < n; ++i) v *= 10;
    return v;
}

// floor/ceil for positive divisors, even with a negative dividend.
constexpr I128 FloorDiv(I128 a, I128 b) noexcept {
    const I128 q = a / b;
    return (a % b != 0 && a < 0) ? q - 1 : q;
}
constexpr I128 CeilDiv(I128 a, I128 b) noexcept {
    const I128 q = a / b;
    return (a % b != 0 && a > 0) ? q + 1 : q;
}

inline void AssignU64(std::string* s, std::uint64_t v) {
    char buf[24];
    const auto r = std::to_chars(buf, buf + sizeof(buf), v);
    s->assign(buf, static_cast<std::size_t>(r.ptr - buf));
}

// "0x" + 40 hex digits. Local rather than abi::ParseAddress: this module uses
// only declarations from order.hpp (Order, Side), no link to order.cpp.
bool IsHexAddress(std::string_view s) noexcept {
    if (s.size() != 42 || s[0] != '0' || (s[1] != 'x' && s[1] != 'X')) return false;
    for (std::size_t i = 2; i < s.size(); ++i) {
        const char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
    }
    return true;
}

bool IsDigits(std::string_view s) noexcept {
    if (s.empty()) return false;
    for (const char c : s)
        if (c < '0' || c > '9') return false;
    return true;
}

}  // namespace

const char* LegName(Leg l) noexcept {
    switch (l) {
        case Leg::BuyYes: return "BuyYes";
        case Leg::SellYes: return "SellYes";
        case Leg::BuyNo: return "BuyNo";
        case Leg::SellNo: return "SellNo";
    }
    return "?";
}

const TickSpec* TickSpecFor(std::int64_t tick_e6) noexcept {
    for (const auto& t : kTicks)
        if (t.tick_e6 == tick_e6) return &t;
    return nullptr;
}

bool TickE6FromDouble(double tick, std::int64_t* out_e6) noexcept {
    if (out_e6 == nullptr || !std::isfinite(tick) || tick <= 0 || tick >= 1) return false;
    const std::int64_t e6 = std::llround(tick * 1e6);
    if (TickSpecFor(e6) == nullptr) return false;
    *out_e6 = e6;
    return true;
}

bool IsValidPrice(std::int64_t px_e6, const TickSpec& t) noexcept {
    return t.tick_e6 > 0 && px_e6 % t.tick_e6 == 0 && px_e6 >= t.tick_e6 &&
           px_e6 <= kE6 - t.tick_e6;
}

bool RoundPrice(std::int64_t raw_e6, const TickSpec& t, bool buy, std::int64_t* out_e6) noexcept {
    if (out_e6 == nullptr || t.tick_e6 <= 0) return false;
    const I128 q = buy ? FloorDiv(raw_e6, t.tick_e6) : CeilDiv(raw_e6, t.tick_e6);
    const I128 px = q * t.tick_e6;
    if (px < t.tick_e6 || px > kE6 - t.tick_e6) return false;
    *out_e6 = static_cast<std::int64_t>(px);
    return true;
}

bool RoundSize(std::int64_t raw_e6, const TickSpec& t, std::int64_t* out_e6) noexcept {
    if (out_e6 == nullptr || raw_e6 <= 0 || t.size_dec < 0 || t.size_dec > 6) return false;
    const std::int64_t step = Pow10(6 - t.size_dec);
    const std::int64_t s = (raw_e6 / step) * step;
    if (s <= 0) return false;
    *out_e6 = s;
    return true;
}

bool ComputeAmounts(Leg leg, std::int64_t px_leg_e6, std::int64_t size_e6, const TickSpec& t,
                    std::int64_t* maker_e6, std::int64_t* taker_e6) noexcept {
    if (maker_e6 == nullptr || taker_e6 == nullptr || !IsValidPrice(px_leg_e6, t)) return false;
    if (t.amount_dec < 0 || t.amount_dec > 6) return false;
    std::int64_t shares = 0;
    if (!RoundSize(size_e6, t, &shares)) return false;

    // Exact collateral in 1e-12 units, then the SDK rule: ceil to amount+4
    // decimals, floor to amount decimals (only when needed). With 2-decimal
    // sizes and a price on the grid the product ALWAYS fits in amount_dec
    // decimals (for every tick in the table): the branch stays as a safety net
    // in case the table changes. In the SDK it only triggers because of
    // floating-point error.
    const I128 num = static_cast<I128>(shares) * px_leg_e6;
    const I128 step_a = Pow10(12 - t.amount_dec);
    I128 v = num;
    if (num % step_a != 0) {
        const int a4 = t.amount_dec + 4;
        if (a4 < 12) {
            const I128 step_a4 = Pow10(12 - a4);
            v = CeilDiv(v, step_a4) * step_a4;
        }
        v = FloorDiv(v, step_a) * step_a;
    }
    const I128 coll = v / kE6;   // amount_dec <= 6: exact division
    if (coll <= 0 || coll > INT64_MAX) return false;

    if (LegIsBuy(leg)) {
        *maker_e6 = static_cast<std::int64_t>(coll);   // pays collateral
        *taker_e6 = shares;                             // receives tokens
    } else {
        *maker_e6 = shares;                             // gives tokens
        *taker_e6 = static_cast<std::int64_t>(coll);    // receives collateral
    }
    return true;
}

std::int64_t CollateralFor(Leg leg, std::int64_t px_leg_e6, std::int64_t size_e6,
                           const TickSpec& t) noexcept {
    if (!LegIsBuy(leg)) return 0;
    std::int64_t m = 0, k = 0;
    return ComputeAmounts(leg, px_leg_e6, size_e6, t, &m, &k) ? m : 0;
}

bool BuildOrder(Leg leg, std::int64_t px_leg_e6, std::int64_t size_e6, const TickSpec& t,
                std::string_view maker, std::string_view signer, std::string_view token_yes,
                std::string_view token_no, std::uint64_t salt, std::uint64_t ts_ms, Order* out,
                std::string* err) {
    const auto fail = [err](const char* e) {
        if (err) *err = e;
        return false;
    };
    if (out == nullptr) return fail("null output");
    if (!IsHexAddress(maker)) return fail("maker: invalid address");
    if (!IsHexAddress(signer)) return fail("signer: invalid address");
    const std::string_view token = LegIsYesToken(leg) ? token_yes : token_no;
    if (!IsDigits(token)) return fail("leg token: decimal digits required");
    if (salt == 0 || salt > kMaxSafeSalt) return fail("salt outside 1..2^53-1");
    if (ts_ms == 0) return fail("null timestamp");
    std::int64_t m = 0, k = 0;
    if (!ComputeAmounts(leg, px_leg_e6, size_e6, t, &m, &k))
        return fail("amounts: price off grid/out of range or zero size");

    AssignU64(&out->salt, salt);
    out->maker.assign(maker);
    out->signer.assign(signer);
    out->token_id.assign(token);
    AssignU64(&out->maker_amount, static_cast<std::uint64_t>(m));
    AssignU64(&out->taker_amount, static_cast<std::uint64_t>(k));
    out->side = LegIsBuy(leg) ? Side::Buy : Side::Sell;
    AssignU64(&out->timestamp, ts_ms);
    return true;
}

bool ParseDecimalE6(std::string_view s, std::int64_t* out_e6) noexcept {
    if (out_e6 == nullptr || s.empty()) return false;
    const std::size_t dot = s.find('.');
    const std::string_view ip = s.substr(0, dot);
    const std::string_view fp = (dot == std::string_view::npos) ? std::string_view() : s.substr(dot + 1);
    if (ip.empty() && fp.empty()) return false;
    if (dot != std::string_view::npos && fp.empty()) return false;   // "10." not canonical
    if (!ip.empty() && !IsDigits(ip)) return false;
    if (!fp.empty() && !IsDigits(fp)) return false;
    if (ip.size() > 12) return false;   // > 1e12 units: out of range

    std::int64_t v = 0;
    for (const char c : ip) v = v * 10 + (c - '0');
    std::int64_t f = 0;
    for (std::size_t i = 0; i < fp.size(); ++i) {
        if (i < 6) f = f * 10 + (fp[i] - '0');
        else if (fp[i] != '0') return false;   // beyond the micro: unexpected format
    }
    for (std::size_t i = fp.size(); i < 6; ++i) f *= 10;
    *out_e6 = v * kE6 + f;
    return true;
}

}  // namespace pm
