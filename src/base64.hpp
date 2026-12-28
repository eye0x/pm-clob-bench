// ===========================================================================
//  base64.hpp
//  Base64 for Polymarket CLOB L2 authentication.
//    - Base64Decode     : decodes the API key secret. Accepts the standard
//                         (+/) and URL-safe (-_) alphabets, optional padding.
//    - Base64UrlEncode  : encodes the HMAC signature for POLY_SIGNATURE
//                         (URL-safe WITH padding, like urlsafe_b64encode).
//  Not on the per-tick path: it runs once per authenticated request.
// ===========================================================================
#ifndef PM_BASE64_HPP
#define PM_BASE64_HPP

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace pm {

// Decodes into *out (overwritten; capacity reused). Lenient about the
// forms the CLOB might return, strict about what is certainly wrong:
//   - each character may come from either alphabet (+/ or -_);
//   - '=' only at the end, at most 2, and when present the total length
//     must be a multiple of 4; without '=' the missing tail is rebuilt;
//   - rejects spaces, newlines, foreign characters and impossible lengths
//     (remainder 1 modulo 4).
// On error returns false and clears *out.
bool Base64Decode(std::string_view s, std::vector<std::uint8_t>* out) noexcept;

// URL-safe (A-Z a-z 0-9 - _) with '=' padding.
std::string Base64UrlEncode(const std::uint8_t* data, std::size_t len);

}  // namespace pm

#endif  // PM_BASE64_HPP
