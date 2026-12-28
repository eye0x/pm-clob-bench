// ===========================================================================
//  pm/base64.cpp
// ===========================================================================
#include "base64.hpp"

namespace pm {
namespace {

constexpr char kUrlAlphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

// 6-bit value of the character in either alphabet, -1 if foreign.
inline int Sextet(char c) noexcept {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+' || c == '-') return 62;
    if (c == '/' || c == '_') return 63;
    return -1;
}

}  // namespace

bool Base64Decode(std::string_view s, std::vector<std::uint8_t>* out) noexcept {
    if (out == nullptr) return false;
    out->clear();

    // Padding: only at the end, at most 2, and with a length multiple of 4.
    std::size_t pad = 0;
    while (pad < s.size() && s[s.size() - 1 - pad] == '=') ++pad;
    if (pad > 2) return false;
    if (pad > 0 && s.size() % 4 != 0) return false;
    const std::string_view body = s.substr(0, s.size() - pad);
    const std::size_t rem = body.size() % 4;
    if (rem == 1) return false;                   // 6 bits do not make a byte
    if (pad > 0 && rem + pad != 4) return false;  // e.g. "Zm9v==" or "Zg="

    out->reserve(body.size() / 4 * 3 + (rem ? rem - 1 : 0));
    std::uint32_t acc = 0;
    int bits = 0;
    for (const char c : body) {
        const int v = Sextet(c);
        if (v < 0) {
            out->clear();
            return false;
        }
        acc = (acc << 6) | static_cast<std::uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out->push_back(static_cast<std::uint8_t>((acc >> bits) & 0xFF));
        }
    }
    // Leftover tail bits (non-zero in a non-canonical encoding) are ignored,
    // like Python's urlsafe_b64decode used by the SDK.
    return true;
}

std::string Base64UrlEncode(const std::uint8_t* data, std::size_t len) {
    std::string out;
    out.resize((len + 2) / 3 * 4);
    std::size_t o = 0, i = 0;
    for (; i + 3 <= len; i += 3) {
        const std::uint32_t v = (std::uint32_t{data[i]} << 16) |
                                (std::uint32_t{data[i + 1]} << 8) | data[i + 2];
        out[o++] = kUrlAlphabet[(v >> 18) & 63];
        out[o++] = kUrlAlphabet[(v >> 12) & 63];
        out[o++] = kUrlAlphabet[(v >> 6) & 63];
        out[o++] = kUrlAlphabet[v & 63];
    }
    if (len - i == 1) {
        const std::uint32_t v = std::uint32_t{data[i]} << 16;
        out[o++] = kUrlAlphabet[(v >> 18) & 63];
        out[o++] = kUrlAlphabet[(v >> 12) & 63];
        out[o++] = '=';
        out[o++] = '=';
    } else if (len - i == 2) {
        const std::uint32_t v = (std::uint32_t{data[i]} << 16) | (std::uint32_t{data[i + 1]} << 8);
        out[o++] = kUrlAlphabet[(v >> 18) & 63];
        out[o++] = kUrlAlphabet[(v >> 12) & 63];
        out[o++] = kUrlAlphabet[(v >> 6) & 63];
        out[o++] = '=';
    }
    return out;
}

}  // namespace pm
